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

//! `GET /api/v1/traffic/history`: the stored rows added up over the
//! intervals the caller asks for.

use std::collections::{BTreeMap, BTreeSet};

use axum::extract::Extension;
use axum::Json;
use lorica_config::models::NodeStatus;
use serde::{Deserialize, Serialize};

use super::store::{unix_now, NodeBucket, NodeFilter, Recorded, TrafficHistoryStore, SPANS};
use super::{Column, Counts, Latency, LOCAL_NODE};
use crate::cluster::ClusterRuntime;
use crate::db::db_blocking;
use crate::error::{json_data, ApiError};
use crate::extract::QueryParams;
use crate::server::AppState;

/// The most intervals one answer holds.
const INTERVALS_MAX: usize = 200;

const MINUTE: i64 = 60;
const DAY: i64 = 24 * 3600;

/// How long "recent" is.
const RECENT_S: i64 = 5 * MINUTE;

/// How long the pace is measured over.
const PACE_S: i64 = 15 * MINUTE;

/// How far behind the others a node may be and still be waited for.
const LATE_S: i64 = 3 * MINUTE;

/// The query string of [`get_traffic_history`].
#[derive(Debug, Deserialize)]
pub struct HistoryParams {
    /// Unix seconds, comma separated, ascending.
    edges: String,
    /// Where the totals stop.
    until: Option<i64>,
    /// One route, or the label of the requests that matched none.
    route: Option<String>,
    /// `all`, [`LOCAL_NODE`] or a node id.
    node: Option<String>,
}

/// A node of the cluster, as the answer names it.
#[derive(Debug, Clone)]
struct Member {
    node_id: String,
    name: Option<String>,
    /// Whether it is one now, or only was when it recorded.
    current: bool,
}

/// A checked request.
#[derive(Debug)]
struct Request {
    edges: Vec<i64>,
    until: i64,
    span: i64,
    /// Where `until` cuts an interval short: the part before it, and the
    /// span that part is read by.
    cut: Option<Cut>,
    route_id: Option<String>,
    node: NodeFilter,
    members: Vec<Member>,
}

/// The start of an interval that `until` cuts, up to `until`.
#[derive(Debug, Clone, Copy)]
struct Cut {
    from: i64,
    span: i64,
}

impl Request {
    /// Where the totals stop taking whole intervals.
    fn whole_until(&self) -> i64 {
        self.cut.map_or(self.until, |cut| cut.from)
    }

    fn includes(&self, node_id: &str) -> bool {
        match &self.node {
            NodeFilter::All => true,
            NodeFilter::One(one) => one == node_id,
        }
    }
}

/// The counts under the names the contract gives them.
#[derive(Debug, Serialize)]
struct CountsView {
    requests: u64,
    status_2xx: u64,
    status_3xx: u64,
    status_4xx: u64,
    status_5xx: u64,
    status_500: u64,
    status_502: u64,
    status_503: u64,
    status_504: u64,
    blocked: BlockedView,
    bytes_sent: u64,
    cache_lookups: u64,
    cache_hits: u64,
    sla_judged: u64,
    sla_met: u64,
    latency: Option<Latency>,
}

/// What security refused, by feature.
#[derive(Debug, Serialize)]
struct BlockedView {
    total: u64,
    waf: u64,
    rate_limit: u64,
    banned_ip: u64,
    ip_list: u64,
    country: u64,
    ai_crawler: u64,
    slow_request: u64,
}

impl From<&Counts> for CountsView {
    fn from(counts: &Counts) -> Self {
        let get = |column: Column| counts.get(column);
        let mut blocked = BlockedView {
            total: 0,
            waf: get(Column::BlockedWaf),
            rate_limit: get(Column::BlockedRateLimit),
            banned_ip: get(Column::BlockedBannedIp),
            ip_list: get(Column::BlockedIpList),
            country: get(Column::BlockedCountry),
            ai_crawler: get(Column::BlockedAiCrawler),
            slow_request: get(Column::BlockedSlowRequest),
        };
        blocked.total = blocked.waf
            + blocked.rate_limit
            + blocked.banned_ip
            + blocked.ip_list
            + blocked.country
            + blocked.ai_crawler
            + blocked.slow_request;
        Self {
            requests: get(Column::Requests),
            status_2xx: get(Column::Status2xx),
            status_3xx: get(Column::Status3xx),
            status_4xx: get(Column::Status4xx),
            status_5xx: get(Column::Status5xx),
            status_500: get(Column::Status500),
            status_502: get(Column::Status502),
            status_503: get(Column::Status503),
            status_504: get(Column::Status504),
            blocked,
            bytes_sent: get(Column::BytesSent),
            cache_lookups: get(Column::CacheLookups),
            cache_hits: get(Column::CacheHits),
            sla_judged: get(Column::SlaJudged),
            sla_met: get(Column::SlaMet),
            latency: counts.latency(),
        }
    }
}

#[derive(Debug, Serialize)]
struct IntervalView {
    start: i64,
    end: i64,
    recorded_minutes: i64,
    nodes: usize,
    #[serde(flatten)]
    counts: CountsView,
}

#[derive(Debug, Serialize)]
struct RouteView {
    route_id: String,
    #[serde(flatten)]
    counts: CountsView,
}

#[derive(Debug, Serialize)]
struct NodeView {
    node_id: String,
    name: Option<String>,
    /// A node that has left the cluster and recorded part of the range.
    removed: bool,
    recorded_from: Option<i64>,
    recorded_until: Option<i64>,
    #[serde(flatten)]
    counts: CountsView,
}

#[derive(Debug, Serialize)]
struct RecentView {
    start: i64,
    end: i64,
    #[serde(flatten)]
    counts: CountsView,
}

#[derive(Debug, Serialize)]
struct PaceView {
    requests: u64,
    requests_yesterday: Option<u64>,
}

/// JSON body of `GET /api/v1/traffic/history`.
#[derive(Debug, Serialize)]
struct HistoryView {
    available: bool,
    recording_since: Option<i64>,
    span_seconds: i64,
    intervals: Vec<IntervalView>,
    total: CountsView,
    routes: Vec<RouteView>,
    nodes: Vec<NodeView>,
    recent: Option<RecentView>,
    pace: Option<PaceView>,
}

/// GET /api/v1/traffic/history - requests, errors, response times and
/// refusals over the intervals `edges` draws, with the totals by route
/// and by node.
///
/// Viewer: these are counts, on every node of the cluster; no client
/// address or URL is recorded here.
pub async fn get_traffic_history(
    Extension(state): Extension<AppState>,
    QueryParams(params): QueryParams<HistoryParams>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let now = unix_now();
    let members = members(&state).await?;
    let store = state.traffic_history.store();
    let known = match (&store, params.node.as_deref()) {
        (_, None | Some("all") | Some(LOCAL_NODE)) => true,
        (_, Some(id)) => members.iter().any(|member| member.node_id == id),
    };
    if !known {
        return Err(ApiError::NotFound("no such node".into()));
    }
    let request = check(params, members, now)?;
    let Some(store) = store else {
        return Ok(json_data(HistoryView {
            available: false,
            recording_since: None,
            span_seconds: request.span,
            intervals: Vec::new(),
            total: CountsView::from(&Counts::default()),
            routes: Vec::new(),
            nodes: Vec::new(),
            recent: None,
            pace: None,
        }));
    };
    let answer = tokio::task::spawn_blocking(move || read(&store, &request, now))
        .await
        .map_err(|e| ApiError::Internal(format!("the traffic history read failed: {e}")))?
        .map_err(ApiError::Internal)?;
    Ok(json_data(answer))
}

/// This node, then the nodes of its registry when it is a control plane.
async fn members(state: &AppState) -> Result<Vec<Member>, ApiError> {
    let mut members = vec![Member {
        node_id: LOCAL_NODE.to_string(),
        name: None,
        current: true,
    }];
    if matches!(state.cluster, ClusterRuntime::ControlPlane(_)) {
        let nodes = db_blocking(&state.store, |store| store.list_cluster_nodes()).await?;
        members.extend(nodes.into_iter().map(|node| Member {
            current: node.status == NodeStatus::Active,
            node_id: node.node_id,
            name: Some(node.name),
        }));
    }
    Ok(members)
}

fn check(params: HistoryParams, members: Vec<Member>, now: i64) -> Result<Request, ApiError> {
    let refused = |why: &str| ApiError::BadRequest(format!("edges: {why}"));
    let edges = params
        .edges
        .split(',')
        .map(|edge| edge.trim().parse::<i64>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| refused("unix seconds separated by commas are expected"))?;
    if edges.len() < 2 || edges.len() > INTERVALS_MAX + 1 {
        return Err(refused(&format!(
            "between 2 and {} of them are expected",
            INTERVALS_MAX + 1
        )));
    }
    if !edges.is_sorted_by(|a, b| a < b) {
        return Err(refused("they must ascend"));
    }
    let (first, last) = (edges[0], edges[edges.len() - 1]);
    if first < 0 {
        return Err(refused("they must not be negative"));
    }
    let until = params.until.unwrap_or(last);
    if until < first || until > last {
        return Err(ApiError::BadRequest(
            "until: it must fall within the edges".into(),
        ));
    }
    // The longest span that divides all of `times`: the fewest rows.
    let span_of = |name: &str, times: &[i64]| {
        let divides = |seconds: i64| times.iter().all(|at| at.rem_euclid(seconds) == 0);
        let refused = |why: String| ApiError::BadRequest(format!("{name}: {why}"));
        let Some(span) = SPANS.iter().rev().find(|span| divides(span.seconds)) else {
            return Err(refused("a whole minute is expected".into()));
        };
        if span.seconds == MINUTE && times[0] < now - span.kept {
            return Err(refused(format!(
                "past {} days, a quarter of an hour is expected",
                SPANS[0].kept / DAY
            )));
        }
        Ok(span.seconds)
    };
    let span = span_of("edges", &edges)?;
    // The one interval `until` falls inside is read by a finer span, not
    // the whole period.
    let from = edges[edges.partition_point(|edge| *edge <= until) - 1];
    let cut = if until.rem_euclid(span) == 0 {
        None
    } else {
        Some(Cut {
            from,
            span: span_of("until", &[from, until])?,
        })
    };
    let single = !members.iter().any(|member| member.node_id != LOCAL_NODE);
    let node = match params.node.as_deref() {
        // A node that is not a control plane may hold rows from a time
        // it was one; they are not its own.
        None | Some("all") if single => NodeFilter::One(LOCAL_NODE.to_string()),
        None | Some("all") => NodeFilter::All,
        Some(id) => NodeFilter::One(id.to_string()),
    };
    Ok(Request {
        until,
        span,
        cut,
        edges,
        route_id: params.route.filter(|route| !route.is_empty()),
        node,
        members,
    })
}

/// What an interval gathers before it is shown.
#[derive(Default)]
struct Gathered<'a> {
    counts: Counts,
    minutes: BTreeMap<&'a str, i64>,
}

fn read(store: &TrafficHistoryStore, request: &Request, now: i64) -> Result<HistoryView, String> {
    let edges = &request.edges;
    let (first, last) = (edges[0], edges[edges.len() - 1]);
    let route_id = request.route_id.as_deref();
    let rows = store.node_buckets(request.span, first, last, route_id)?;

    let mut intervals: Vec<Gathered<'_>> = edges.windows(2).map(|_| Gathered::default()).collect();
    let mut total = Counts::default();
    let mut by_node: BTreeMap<&str, Counts> = BTreeMap::new();
    let cut_rows = match request.cut {
        Some(cut) => store.node_buckets(cut.span, cut.from, request.until, route_id)?,
        None => Vec::new(),
    };
    let whole = rows.iter().filter(|row| row.bucket < request.whole_until());
    for row in whole.chain(&cut_rows) {
        by_node.entry(&row.node_id).or_default().add(&row.counts);
        if request.includes(&row.node_id) {
            total.add(&row.counts);
        }
    }
    for row in rows.iter().filter(|row| request.includes(&row.node_id)) {
        let index = edges.partition_point(|edge| *edge <= row.bucket) - 1;
        let interval = &mut intervals[index];
        interval.counts.add(&row.counts);
        *interval.minutes.entry(&row.node_id).or_default() += row.minutes;
    }

    let mut recorded: BTreeMap<String, Recorded> = BTreeMap::new();
    for node_id in store.nodes()? {
        if let Some(bounds) = store.recorded(&node_id, now)? {
            recorded.insert(node_id, bounds);
        }
    }
    let chosen: BTreeMap<&str, Recorded> = recorded
        .iter()
        .filter(|(node_id, _)| request.includes(node_id))
        .map(|(node_id, bounds)| (node_id.as_str(), *bounds))
        .collect();
    let (recent, pace) = latest(store, &chosen, route_id, now)?;

    let mut by_route: BTreeMap<String, Counts> = BTreeMap::new();
    let cut = request.cut.map(|cut| (cut.span, cut.from, request.until));
    for (span, from, until) in [(request.span, first, request.whole_until())]
        .into_iter()
        .chain(cut)
    {
        for (route_id, counts) in store.route_totals(span, from, until, &request.node)? {
            by_route.entry(route_id).or_default().add(&counts);
        }
    }
    let routes = by_route
        .into_iter()
        .map(|(route_id, counts)| RouteView {
            route_id,
            counts: CountsView::from(&counts),
        })
        .collect();

    Ok(HistoryView {
        available: true,
        recording_since: chosen.values().map(|bounds| bounds.from).min(),
        span_seconds: request.span,
        intervals: edges
            .windows(2)
            .zip(&intervals)
            .map(|(edge, gathered)| IntervalView {
                start: edge[0],
                end: edge[1],
                recorded_minutes: gathered.minutes.values().copied().max().unwrap_or(0),
                nodes: gathered.minutes.values().filter(|m| **m > 0).count(),
                counts: CountsView::from(&gathered.counts),
            })
            .collect(),
        total: CountsView::from(&total),
        routes,
        nodes: node_views(request, &by_node, &recorded),
        recent,
        pace,
    })
}

/// The nodes of the cluster, whatever they recorded, then those that
/// left it and recorded part of the range, so that the lines add up to
/// the total.
fn node_views(
    request: &Request,
    by_node: &BTreeMap<&str, Counts>,
    recorded: &BTreeMap<String, Recorded>,
) -> Vec<NodeView> {
    let view = |node_id: &str, name: Option<String>, removed: bool| NodeView {
        name,
        removed,
        recorded_from: recorded.get(node_id).map(|bounds| bounds.from),
        recorded_until: recorded.get(node_id).map(|bounds| bounds.until),
        counts: CountsView::from(&by_node.get(node_id).copied().unwrap_or_default()),
        node_id: node_id.to_string(),
    };
    let mut views: Vec<NodeView> = request
        .members
        .iter()
        .filter(|member| member.current)
        .map(|member| view(&member.node_id, member.name.clone(), false))
        .collect();
    if request.members.len() == 1 {
        return views;
    }
    for (node_id, counts) in by_node {
        let member = request
            .members
            .iter()
            .find(|member| member.node_id == *node_id);
        if member.is_some_and(|member| member.current) || counts.get(Column::Requests) == 0 {
            continue;
        }
        views.push(view(
            node_id,
            member.and_then(|member| member.name.clone()),
            true,
        ));
    }
    views
}

/// The last minutes every chosen node has reported, and how they compare
/// with the same minutes a day before.
fn latest(
    store: &TrafficHistoryStore,
    chosen: &BTreeMap<&str, Recorded>,
    route_id: Option<&str>,
    now: i64,
) -> Result<(Option<RecentView>, Option<PaceView>), String> {
    let on_time = |bounds: &&Recorded| bounds.until >= now - LATE_S;
    let end = chosen
        .values()
        .filter(on_time)
        .map(|bounds| bounds.until)
        .min()
        .or_else(|| chosen.values().map(|bounds| bounds.until).max());
    let Some(end) = end else {
        return Ok((None, None));
    };
    let window = |until: i64| -> Result<Vec<NodeBucket>, String> {
        let mut rows = store.node_buckets(MINUTE, until - PACE_S, until, route_id)?;
        rows.retain(|row| chosen.contains_key(row.node_id.as_str()));
        Ok(rows)
    };
    let today = window(end)?;
    let yesterday = window(end - DAY)?;

    let mut recent = Counts::default();
    for row in today.iter().filter(|row| row.bucket >= end - RECENT_S) {
        recent.add(&row.counts);
    }
    // Only nodes that recorded both windows whole are compared: one that
    // stopped reporting, or joined since, would read as lost or won
    // traffic.
    let whole = |rows: &[NodeBucket]| -> BTreeSet<String> {
        let mut minutes: BTreeMap<&str, i64> = BTreeMap::new();
        for row in rows {
            *minutes.entry(&row.node_id).or_default() += row.minutes;
        }
        minutes
            .into_iter()
            .filter(|(_, minutes)| *minutes == PACE_S / MINUTE)
            .map(|(node_id, _)| node_id.to_string())
            .collect()
    };
    let compared: BTreeSet<String> = whole(&today)
        .intersection(&whole(&yesterday))
        .cloned()
        .collect();
    let requests = |rows: &[NodeBucket], all: bool| -> u64 {
        rows.iter()
            .filter(|row| all || compared.contains(&row.node_id))
            .map(|row| row.counts.get(Column::Requests))
            .sum()
    };
    let comparable = !compared.is_empty();
    Ok((
        Some(RecentView {
            start: end - RECENT_S,
            end,
            counts: CountsView::from(&recent),
        }),
        Some(PaceView {
            requests: requests(&today, !comparable),
            requests_yesterday: comparable.then(|| requests(&yesterday, false)),
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::super::StoredRow;
    use super::*;

    const NODE: &str = "00000000-0000-4000-8000-000000000001";
    const GONE: &str = "00000000-0000-4000-8000-000000000002";
    /// On an hour.
    const T0: i64 = 1_800_000_000;

    fn open() -> (tempfile::TempDir, TrafficHistoryStore) {
        let dir = tempfile::tempdir().expect("a directory");
        let store = TrafficHistoryStore::open(dir.path()).expect("the store opens");
        (dir, store)
    }

    fn requests(count: u64) -> Counts {
        let mut counts = Counts::default();
        counts.bump(Column::Requests, count);
        counts
    }

    fn cluster() -> Vec<Member> {
        [(LOCAL_NODE, None, true), (NODE, Some("web-01"), true)]
            .into_iter()
            .map(|(id, name, current)| Member {
                node_id: id.into(),
                name: name.map(Into::into),
                current,
            })
            .collect()
    }

    fn params(edges: &[i64]) -> HistoryParams {
        HistoryParams {
            edges: edges
                .iter()
                .map(i64::to_string)
                .collect::<Vec<_>>()
                .join(","),
            until: None,
            route: None,
            node: None,
        }
    }

    fn checked(params: HistoryParams, now: i64) -> Request {
        check(params, cluster(), now).expect("a valid request")
    }

    /// `count` requests on route r1 in each minute of `[from, until)`.
    fn local(store: &TrafficHistoryStore, from: i64, until: i64, count: u64) {
        let minutes: Vec<i64> = (from..until).step_by(60).collect();
        let rows: Vec<_> = minutes
            .iter()
            .map(|minute| (*minute, "r1".to_string(), requests(count)))
            .collect();
        store.add_local(&rows, &minutes).expect("write");
    }

    fn follower(store: &TrafficHistoryStore, node: &str, from: i64, until: i64, count: u64) {
        let mut rows = Vec::new();
        for span in SPANS {
            let step = span.seconds;
            for bucket in (from - from.rem_euclid(step)..until).step_by(step as usize) {
                let held = (until.min(bucket + step) - from.max(bucket)) / 60;
                for (route_id, minutes, counts) in [
                    ("r1", 0, requests(count * held as u64)),
                    ("", held, Counts::default()),
                ] {
                    rows.push(StoredRow {
                        seq: 1,
                        span: step,
                        bucket,
                        route_id: route_id.into(),
                        minutes,
                        counts,
                    });
                }
            }
        }
        store.replace_fanned_in(node, &rows, until).expect("store");
    }

    #[test]
    fn malformed_edges_are_refused() {
        let now = T0 + 60;
        let many: Vec<i64> = (0..=INTERVALS_MAX as i64 + 1)
            .map(|i| T0 + i * 60)
            .collect();
        for edges in [
            vec![T0],
            vec![T0, T0],
            vec![T0 + 60, T0],
            vec![T0, T0 + 61],
            vec![-120, -60],
            // Minutes are gone after three days.
            vec![T0 - 4 * DAY, T0 - 4 * DAY + 60],
            many,
        ] {
            assert!(check(params(&edges), cluster(), now).is_err(), "{edges:?}");
        }
        let words = HistoryParams {
            edges: "now,later".into(),
            ..params(&[])
        };
        assert!(check(words, cluster(), now).is_err());
        let outside = HistoryParams {
            until: Some(T0 + 120),
            ..params(&[T0, T0 + 60])
        };
        assert!(check(outside, cluster(), now).is_err());
        // By the minute, where only quarters are left.
        let gone = HistoryParams {
            until: Some(T0 - 4 * DAY + 60),
            ..params(&[T0 - 4 * DAY, T0])
        };
        assert!(check(gone, cluster(), now).is_err());
    }

    #[test]
    fn the_longest_span_that_fits_every_boundary_is_read() {
        let now = T0 + DAY;
        assert_eq!(checked(params(&[T0, T0 + 7200]), now).span, 3600);
        assert_eq!(checked(params(&[T0, T0 + 900]), now).span, 900);
        assert_eq!(checked(params(&[T0, T0 + 60]), now).span, 60);
        let cut = HistoryParams {
            until: Some(T0 + 60),
            ..params(&[T0, T0 + 7200])
        };
        let cut = checked(cut, now);
        assert_eq!(cut.span, 3600, "one interval alone is read by the minute");
        assert_eq!(cut.cut.map(|cut| (cut.from, cut.span)), Some((T0, 60)));
        // Midnight in a zone 5 h 45 min east of UTC.
        let quarter = T0 - 40 * DAY + 900;
        assert_eq!(checked(params(&[quarter, quarter + DAY]), now).span, 900);
    }

    #[test]
    fn every_span_answers_the_same_totals() {
        let (_dir, store) = open();
        local(&store, T0, T0 + 7200, 3);
        follower(&store, NODE, T0, T0 + 7200, 2);
        let now = T0 + 7200;
        for step in [60, 900, 3600] {
            let edges: Vec<i64> = (T0..=T0 + 7200).step_by(step).collect();
            let answer = read(&store, &checked(params(&edges), now), now).expect("read");
            assert_eq!(answer.span_seconds, step as i64);
            assert_eq!(answer.total.requests, 600, "span {step}");
            let summed: u64 = answer.intervals.iter().map(|i| i.counts.requests).sum();
            assert_eq!(summed, 600, "span {step}");
            assert!(answer
                .intervals
                .iter()
                .all(|i| i.recorded_minutes == step as i64 / 60 && i.nodes == 2));
        }
    }

    #[test]
    fn until_cuts_the_totals_and_not_the_intervals() {
        let (_dir, store) = open();
        local(&store, T0, T0 + 600, 1);
        let request = checked(
            HistoryParams {
                until: Some(T0 + 240),
                ..params(&[T0, T0 + 300, T0 + 600])
            },
            T0 + 600,
        );
        let answer = read(&store, &request, T0 + 600).expect("read");
        assert_eq!(answer.total.requests, 4);
        assert_eq!(answer.routes[0].counts.requests, 4);
        assert_eq!(answer.nodes[0].counts.requests, 4);
        assert_eq!(answer.intervals[1].counts.requests, 5);
    }

    /// Wherever `until` falls, on any span, the totals are the minutes
    /// before it.
    #[test]
    fn until_counts_the_same_minutes_on_every_span() {
        let (_dir, store) = open();
        let now = T0 + 4 * 3600;
        local(&store, T0, now, 1);
        follower(&store, NODE, T0, now, 2);
        for step in [60 * 60, 15 * 60, 5 * 60] {
            let edges: Vec<i64> = (T0..=now).step_by(step).collect();
            for minutes in [0, 1, 15, 60, 61, 75, 179, 180, 240] {
                let cut = HistoryParams {
                    until: Some(T0 + minutes * 60),
                    ..params(&edges)
                };
                let answer = read(&store, &checked(cut, now), now).expect("read");
                let expected = 3 * minutes as u64;
                assert_eq!(answer.total.requests, expected, "{step} s, {minutes} min");
                let nodes: u64 = answer.nodes.iter().map(|n| n.counts.requests).sum();
                let routes: u64 = answer.routes.iter().map(|r| r.counts.requests).sum();
                assert_eq!(
                    (nodes, routes),
                    (expected, expected),
                    "{step} s, {minutes} min"
                );
            }
        }
    }

    #[test]
    fn each_table_ignores_the_filter_it_is_picked_from() {
        let (_dir, store) = open();
        store
            .add_local(
                &[
                    (T0, "r1".into(), requests(1)),
                    (T0, "r2".into(), requests(10)),
                ],
                &[T0],
            )
            .expect("write");
        follower(&store, NODE, T0, T0 + 60, 100);
        let request = checked(
            HistoryParams {
                route: Some("r1".into()),
                node: Some(LOCAL_NODE.into()),
                ..params(&[T0, T0 + 60])
            },
            T0 + 60,
        );
        let answer = read(&store, &request, T0 + 60).expect("read");
        assert_eq!(answer.total.requests, 1);
        assert_eq!(answer.intervals[0].counts.requests, 1);
        assert_eq!(answer.intervals[0].nodes, 1);
        let routes: Vec<(&str, u64)> = answer
            .routes
            .iter()
            .map(|route| (route.route_id.as_str(), route.counts.requests))
            .collect();
        assert_eq!(routes, [("r1", 1), ("r2", 10)]);
        let nodes: Vec<(&str, u64)> = answer
            .nodes
            .iter()
            .map(|node| (node.node_id.as_str(), node.counts.requests))
            .collect();
        assert_eq!(nodes, [(LOCAL_NODE, 1), (NODE, 100)]);
    }

    #[test]
    fn a_node_that_left_still_counts_and_is_said_to_have_left() {
        let (_dir, store) = open();
        local(&store, T0, T0 + 60, 1);
        follower(&store, GONE, T0, T0 + 60, 5);
        let request = checked(params(&[T0, T0 + 60]), T0 + 60);
        let answer = read(&store, &request, T0 + 60).expect("read");
        assert_eq!(answer.total.requests, 6);
        let removed: Vec<(&str, bool)> = answer
            .nodes
            .iter()
            .map(|node| (node.node_id.as_str(), node.removed))
            .collect();
        assert_eq!(removed, [(LOCAL_NODE, false), (NODE, false), (GONE, true)]);
        assert_eq!(answer.nodes[1].recorded_until, None);
        // The same rows on a node that is a control plane no more.
        let alone = vec![cluster().remove(0)];
        let request = check(params(&[T0, T0 + 60]), alone, T0 + 60).expect("valid");
        let answer = read(&store, &request, T0 + 60).expect("read");
        assert_eq!((answer.total.requests, answer.nodes.len()), (1, 1));
    }

    #[test]
    fn a_gap_is_not_a_quiet_minute() {
        let (_dir, store) = open();
        store.add_local(&[], &[T0]).expect("write");
        let request = checked(params(&[T0, T0 + 60, T0 + 120]), T0 + 120);
        let answer = read(&store, &request, T0 + 120).expect("read");
        let minutes: Vec<i64> = answer
            .intervals
            .iter()
            .map(|interval| interval.recorded_minutes)
            .collect();
        assert_eq!(minutes, [1, 0]);
        assert_eq!(answer.recording_since, Some(T0));
    }

    #[test]
    fn a_node_that_stopped_reporting_does_not_hold_back_the_others() {
        let (_dir, store) = open();
        let now = T0 + 3600;
        local(&store, T0, now, 1);
        follower(&store, NODE, T0, now - 1800, 50);
        let answer = read(&store, &checked(params(&[T0, now]), now), now).expect("read");
        let recent = answer.recent.expect("recent minutes");
        assert_eq!((recent.end, recent.counts.requests), (now, 5));

        let mut only_it = params(&[T0, now]);
        only_it.node = Some(NODE.into());
        let answer = read(&store, &checked(only_it, now), now).expect("read");
        let recent = answer.recent.expect("its last minutes");
        assert_eq!((recent.end, recent.counts.requests), (now - 1800, 250));
    }

    #[test]
    fn the_pace_compares_nodes_that_recorded_both_days() {
        let (_dir, store) = open();
        let now = T0 + DAY;
        for end in [T0, now] {
            local(&store, end - PACE_S, end, if end == now { 2 } else { 6 });
        }
        // It recorded yesterday and stopped since.
        follower(&store, NODE, T0 - PACE_S, T0, 1000);
        let answer = read(&store, &checked(params(&[T0, now]), now), now).expect("read");
        let pace = answer.pace.expect("a pace");
        assert_eq!((pace.requests, pace.requests_yesterday), (30, Some(90)));

        let (_dir, fresh) = open();
        local(&fresh, now - PACE_S, now, 2);
        let answer = read(&fresh, &checked(params(&[T0, now]), now), now).expect("read");
        let pace = answer.pace.expect("a pace");
        assert_eq!((pace.requests, pace.requests_yesterday), (30, None));
    }

    /// The names `openapi.yaml` publishes are the ones answered.
    #[test]
    fn the_documented_counts_are_the_ones_answered() {
        let spec = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/openapi.yaml"));
        let mut timed = Counts::default();
        timed.time(1_000);
        let view = serde_json::to_value(CountsView::from(&timed)).expect("serializes");
        for (schema, answered) in [
            ("TrafficCounts", &view),
            ("TrafficBlocked", &view["blocked"]),
            ("TrafficLatency", &view["latency"]),
        ] {
            let documented: BTreeSet<&str> = spec
                .lines()
                .skip_while(|line| *line != format!("    {schema}:"))
                .skip(1)
                .take_while(|line| line.starts_with("     "))
                .filter_map(|line| line.strip_prefix("        "))
                .filter(|line| !line.starts_with(' '))
                .filter_map(|line| line.split_once(':').map(|(name, _)| name))
                .collect();
            let answered: BTreeSet<&str> = answered
                .as_object()
                .expect("an object")
                .keys()
                .map(String::as_str)
                .collect();
            assert_eq!(documented, answered, "{schema}");
        }
    }

    #[tokio::test]
    async fn a_viewer_reads_the_history_of_the_node_it_asks() {
        use crate::tests::{body_json, create_user_and_login, send, test_state};
        let (mut state, sessions, limiter) = test_state().await;
        let viewer = create_user_and_login(
            &state,
            &sessions,
            &limiter,
            "viewer-traffic",
            lorica_config::models::Role::Viewer,
        )
        .await;
        let now = unix_now();
        let hour = now - now.rem_euclid(3600);
        let ask = format!("/api/v1/traffic/history?edges={},{hour}", hour - 3600);

        let unopened = send(&state, &sessions, &limiter, "GET", &ask, &viewer, None).await;
        assert_eq!(unopened.status(), axum::http::StatusCode::OK);
        assert_eq!(body_json(unopened).await["data"]["available"], false);

        let (_dir, store) = open();
        local(&store, hour - 3600, hour, 1);
        state.traffic_history = super::super::TrafficHistoryHandle::opened(store);
        let answer = send(&state, &sessions, &limiter, "GET", &ask, &viewer, None).await;
        assert_eq!(answer.status(), axum::http::StatusCode::OK);
        let data = body_json(answer).await["data"].clone();
        assert_eq!(data["available"], true);
        assert_eq!(data["total"]["requests"], 60);
        assert_eq!(data["intervals"][0]["recorded_minutes"], 60);
        assert_eq!(data["nodes"][0]["node_id"], LOCAL_NODE);
        assert_eq!(data["total"]["latency"], serde_json::Value::Null);

        for (query, status) in [
            (format!("{ask}&node={NODE}"), 404),
            ("/api/v1/traffic/history".to_string(), 400),
            ("/api/v1/traffic/history?edges=5,6".to_string(), 400),
        ] {
            let refused = send(&state, &sessions, &limiter, "GET", &query, &viewer, None).await;
            assert_eq!(refused.status().as_u16(), status, "{query}");
        }
    }
}
