// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::sync::Arc;

use chrono::{Datelike, Timelike, Utc};
use lorica_config::ConfigStore;
use tokio::sync::Mutex as TokioMutex;
use tracing::{error, info, warn};

use crate::load_test::{self, LoadTestEngine, SafeLimits};

/// The five cron fields in order, with the values each one admits.
/// Day of week takes 0 to 7, both of 0 and 7 meaning Sunday.
const CRON_FIELDS: [(&str, u32, u32); 5] = [
    ("minute", 0, 59),
    ("hour", 0, 23),
    ("day of month", 1, 31),
    ("month", 1, 12),
    ("day of week", 0, 7),
];

/// A parsed 5-field schedule (`min hour dom month dow`), evaluated in
/// UTC.
///
/// Each field is a comma-separated list of `*`, `N`, `A-B`, `*/S`,
/// `A-B/S` or `N/S` (from N to the field's end, every S). A time
/// matches when every field matches it, the day of month and the day of
/// week included: unlike Vixie cron, two restricted day fields are not
/// ORed.
///
/// ```
/// use lorica_bench::scheduler::CronSchedule;
/// let every_five = CronSchedule::parse("*/5 * * * *").unwrap();
/// assert!(every_five.matches(10, 3, 1, 1, 0));
/// assert!(!every_five.matches(11, 3, 1, 1, 0));
/// assert!(CronSchedule::parse("0 3 * *").is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronSchedule {
    /// One bit per admitted value, per field, in [`CRON_FIELDS`] order.
    masks: [u64; 5],
}

impl CronSchedule {
    /// Parse `expr`.
    ///
    /// # Errors
    ///
    /// A message naming the field and the part it cannot read.
    pub fn parse(expr: &str) -> Result<Self, String> {
        let fields: Vec<&str> = expr.split_whitespace().collect();
        if fields.len() != CRON_FIELDS.len() {
            return Err(format!(
                "a schedule has {} fields (min hour dom month dow), got {}",
                CRON_FIELDS.len(),
                fields.len()
            ));
        }
        let mut masks = [0u64; 5];
        for (index, (field, (name, min, max))) in fields.iter().zip(CRON_FIELDS).enumerate() {
            masks[index] = field_mask(field, name, min, max)?;
        }
        // Sunday is both 0 and 7.
        if masks[4] & (1 << 7) != 0 {
            masks[4] |= 1;
        }
        Ok(Self { masks })
    }

    /// Whether the schedule fires at this minute; `dow` counts from
    /// Sunday = 0.
    pub fn matches(&self, minute: u32, hour: u32, dom: u32, month: u32, dow: u32) -> bool {
        [minute, hour, dom, month, dow]
            .iter()
            .zip(self.masks)
            .all(|(value, mask)| *value < 64 && mask & (1 << value) != 0)
    }
}

/// The bit mask of the values `field` admits within `min..=max`.
fn field_mask(field: &str, name: &str, min: u32, max: u32) -> Result<u64, String> {
    let number = |text: &str| {
        text.parse::<u32>()
            .map_err(|_| format!("{name}: `{text}` is not a number"))
    };
    let mut mask = 0u64;
    for part in field.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((range, step)) => match number(step)? {
                0 => return Err(format!("{name}: a step of 0 in `{part}`")),
                step => (range, step),
            },
            None => (part, 1),
        };
        let stepped = part.contains('/');
        let (low, high) = if range == "*" {
            (min, max)
        } else if let Some((low, high)) = range.split_once('-') {
            (number(low)?, number(high)?)
        } else {
            let value = number(range)?;
            (value, if stepped { max } else { value })
        };
        if low < min || high > max || low > high {
            return Err(format!("{name}: `{part}` is outside {min}-{max}"));
        }
        for value in (low..=high).step_by(step as usize) {
            mask |= 1 << value;
        }
    }
    Ok(mask)
}

/// Whether `expr` fires at the current minute, in UTC. An expression
/// that does not parse never fires.
pub fn cron_matches_now(expr: &str) -> bool {
    let now = Utc::now();
    CronSchedule::parse(expr).is_ok_and(|schedule| {
        schedule.matches(
            now.minute(),
            now.hour(),
            now.day(),
            now.month(),
            now.weekday().num_days_from_sunday(),
        )
    })
}

/// What the scheduler does with one configuration at a tick.
#[derive(Debug, PartialEq)]
enum ScheduledRun {
    /// Not scheduled, disabled, or not due this minute.
    NotDue,
    /// Due, but beyond the safe limits: a scheduled run has nobody to
    /// confirm it, so it does not start. Carries the limits exceeded.
    BeyondSafeLimits(Vec<String>),
    /// Due and within the safe limits.
    Start,
}

/// The decision for `config` at a tick where `due` says whether its
/// schedule fires.
fn scheduled_run(
    config: &lorica_config::models::LoadTestConfig,
    due: impl Fn(&str) -> bool,
    limits: &SafeLimits,
) -> ScheduledRun {
    let scheduled = config
        .schedule_cron
        .as_deref()
        .filter(|cron| !cron.is_empty());
    match scheduled {
        Some(cron) if config.enabled && due(cron) => {
            if load_test::exceeds_safe_limits(config, limits) {
                ScheduledRun::BeyondSafeLimits(load_test::describe_exceeded_limits(config, limits))
            } else {
                ScheduledRun::Start
            }
        }
        _ => ScheduledRun::NotDue,
    }
}

/// Start the load test scheduler background task.
/// Checks every 60 seconds if any scheduled tests need to run, until
/// `stop` resolves; a test it already started runs on.
///
/// A due test beyond the safe limits of the global settings is skipped
/// with a warning, as the manual start would ask for a confirmation
/// nobody is there to give. A due test while another runs is skipped.
pub fn start_scheduler(
    store: Arc<TokioMutex<ConfigStore>>,
    engine: Arc<LoadTestEngine>,
    stop: impl std::future::Future<Output = ()> + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        tokio::pin!(stop);
        loop {
            tokio::select! {
                biased;
                _ = &mut stop => return,
                _ = interval.tick() => {}
            }

            let (configs, limits) = {
                let s = store.lock().await;
                let configs = match s.list_load_test_configs() {
                    Ok(c) => c,
                    Err(e) => {
                        error!(error = %e, "scheduler: failed to list load test configs");
                        continue;
                    }
                };
                let limits = s
                    .get_global_settings()
                    .map(|settings| SafeLimits::from_settings(&settings))
                    .unwrap_or_default();
                (configs, limits)
            };

            for config in configs {
                match scheduled_run(&config, cron_matches_now, &limits) {
                    ScheduledRun::NotDue => continue,
                    ScheduledRun::BeyondSafeLimits(exceeded) => {
                        warn!(
                            config_id = %config.id,
                            exceeded = %exceeded.join("; "),
                            "scheduler: skipping scheduled test beyond the safe limits"
                        );
                        continue;
                    }
                    ScheduledRun::Start => {}
                }

                // Claimed here, so a manual start cannot slip in between.
                let Some(claim) = engine.try_claim(&config).await else {
                    warn!(
                        config_id = %config.id,
                        "scheduler: skipping scheduled test, another test is running"
                    );
                    continue;
                };

                info!(
                    config_id = %config.id,
                    name = %config.name,
                    "scheduler: starting scheduled load test"
                );

                let engine = Arc::clone(&engine);
                let store = Arc::clone(&store);
                tokio::spawn(async move {
                    engine.run(claim, &config, &store).await;
                });
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_scheduler_ends_on_its_stop() {
        let store = Arc::new(TokioMutex::new(
            ConfigStore::open_in_memory().expect("test setup: open in-memory store"),
        ));
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = start_scheduler(store, Arc::new(LoadTestEngine::new()), async move {
            let _ = stopped.await;
        });

        stop.send(()).expect("the scheduler listens");

        tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .expect("the scheduler ends on its stop")
            .expect("the scheduler does not panic");
    }

    fn cron_matches(expr: &str, minute: u32, hour: u32, dom: u32, month: u32, dow: u32) -> bool {
        CronSchedule::parse(expr).is_ok_and(|s| s.matches(minute, hour, dom, month, dow))
    }

    #[test]
    fn test_cron_matches_daily_3am() {
        assert!(cron_matches("0 3 * * *", 0, 3, 15, 6, 1));
        assert!(!cron_matches("0 3 * * *", 0, 4, 15, 6, 1));
        assert!(!cron_matches("0 3 * * *", 30, 3, 15, 6, 1));
    }

    #[test]
    fn test_cron_matches_every_hour_at_30() {
        assert!(cron_matches("30 * * * *", 30, 0, 1, 1, 0));
        assert!(cron_matches("30 * * * *", 30, 23, 28, 12, 6));
        assert!(!cron_matches("30 * * * *", 0, 0, 1, 1, 0));
    }

    #[test]
    fn test_cron_matches_weekday_only() {
        assert!(cron_matches("0 9 * * 1-5", 0, 9, 15, 6, 1));
        assert!(cron_matches("0 9 * * 1-5", 0, 9, 15, 6, 5));
        assert!(!cron_matches("0 9 * * 1-5", 0, 9, 15, 6, 0));
        assert!(!cron_matches("0 9 * * 1-5", 0, 9, 15, 6, 6));
    }

    #[test]
    fn test_cron_mixed_range_and_list() {
        assert!(cron_matches("0,30 9-17 * * 1-5", 0, 9, 1, 1, 1));
        assert!(cron_matches("0,30 9-17 * * 1-5", 30, 12, 15, 6, 3));
        assert!(cron_matches("0,30 9-17 * * 1-5", 0, 17, 1, 1, 5));
        assert!(!cron_matches("0,30 9-17 * * 1-5", 15, 12, 1, 1, 3));
        assert!(!cron_matches("0,30 9-17 * * 1-5", 0, 18, 1, 1, 3));
        assert!(!cron_matches("0,30 9-17 * * 1-5", 0, 12, 1, 1, 0));
    }

    #[test]
    fn test_cron_specific_dom_and_month() {
        assert!(cron_matches("0 0 25 12 *", 0, 0, 25, 12, 3));
        assert!(!cron_matches("0 0 25 12 *", 0, 0, 24, 12, 2));
        assert!(!cron_matches("0 0 25 12 *", 0, 0, 25, 11, 3));
    }

    #[test]
    fn test_cron_all_stars() {
        assert!(cron_matches("* * * * *", 0, 0, 1, 1, 0));
        assert!(cron_matches("* * * * *", 59, 23, 31, 12, 6));
    }

    /// `*/5` used to be accepted on save and never match.
    #[test]
    fn a_step_matches_every_nth_value() {
        for minute in 0..60 {
            assert_eq!(
                cron_matches("*/5 * * * *", minute, 0, 1, 1, 0),
                minute % 5 == 0,
                "minute {minute}"
            );
        }
        assert!(cron_matches("0 8-18/2 * * *", 0, 10, 1, 1, 0));
        assert!(!cron_matches("0 8-18/2 * * *", 0, 11, 1, 1, 0));
        assert!(cron_matches("15/20 * * * *", 55, 0, 1, 1, 0));
        assert!(!cron_matches("15/20 * * * *", 5, 0, 1, 1, 0));
    }

    #[test]
    fn sunday_is_both_0_and_7() {
        assert!(cron_matches("0 0 * * 7", 0, 0, 1, 1, 0));
        assert!(cron_matches("0 0 * * 0", 0, 0, 1, 1, 0));
    }

    #[test]
    fn a_schedule_that_cannot_fire_as_written_is_refused() {
        for (expr, names) in [
            ("invalid", "fields"),
            ("* *", "fields"),
            ("", "fields"),
            ("* * * * * *", "fields"),
            ("60 * * * *", "minute"),
            ("* 24 * * *", "hour"),
            ("* * 0 * *", "day of month"),
            ("* * * 13 *", "month"),
            ("* * * * 8", "day of week"),
            ("*/0 * * * *", "minute"),
            ("a-z * * * *", "minute"),
            ("1-abc * * * *", "minute"),
            ("5-1 * * * *", "minute"),
            ("@daily * * * *", "minute"),
        ] {
            let refusal = CronSchedule::parse(expr).expect_err(expr);
            assert!(refusal.contains(names), "{expr}: {refusal}");
            assert!(!cron_matches_now(expr), "{expr}");
        }
    }

    fn config(cron: Option<&str>, concurrency: i32) -> lorica_config::models::LoadTestConfig {
        let now = Utc::now();
        lorica_config::models::LoadTestConfig {
            id: "lt1".to_string(),
            name: "Nightly".to_string(),
            target_url: "http://127.0.0.1:8080/".to_string(),
            method: "GET".to_string(),
            headers: std::collections::HashMap::new(),
            body: None,
            concurrency,
            requests_per_second: 10,
            duration_s: 5,
            error_threshold_pct: 10.0,
            schedule_cron: cron.map(str::to_string),
            enabled: true,
            created_at: now,
            updated_at: now,
        }
    }

    /// A scheduled run used to start whatever its size: the safe limits
    /// were only checked by the manual start.
    #[test]
    fn a_due_run_beyond_the_safe_limits_does_not_start() {
        let limits = SafeLimits::default();
        let always = |_: &str| true;
        assert_eq!(
            scheduled_run(&config(Some("* * * * *"), 1), always, &limits),
            ScheduledRun::Start
        );
        let ScheduledRun::BeyondSafeLimits(exceeded) = scheduled_run(
            &config(Some("* * * * *"), limits.max_concurrency + 1),
            always,
            &limits,
        ) else {
            panic!("a run beyond the limits is held back");
        };
        assert!(exceeded[0].contains("concurrency"), "{exceeded:?}");
    }

    #[test]
    fn a_run_not_due_disabled_or_unscheduled_does_not_start() {
        let limits = SafeLimits::default();
        assert_eq!(
            scheduled_run(&config(Some("* * * * *"), 1), |_| false, &limits),
            ScheduledRun::NotDue
        );
        assert_eq!(
            scheduled_run(&config(None, 1), |_| true, &limits),
            ScheduledRun::NotDue
        );
        assert_eq!(
            scheduled_run(&config(Some(""), 1), |_| true, &limits),
            ScheduledRun::NotDue
        );
        let mut disabled = config(Some("* * * * *"), 1);
        disabled.enabled = false;
        assert_eq!(
            scheduled_run(&disabled, |_| true, &limits),
            ScheduledRun::NotDue
        );
    }
}
