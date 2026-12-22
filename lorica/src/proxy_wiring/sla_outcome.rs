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

//! What the passive SLA makes of one finished request.
//!
//! The passive SLA measures the backend as the client saw it. A request
//! the backend failed (refused or timed-out connect, a timeout or a
//! reset while reading, a response the proxy could not parse) is
//! answered with the proxy's own 502 and counts against the SLA. A
//! request the proxy refused itself (WAF, ban, rate limit, a configured
//! status), a 101 upgrade whose duration is the tunnel's, and a request
//! the client or the proxy broke off say nothing about the backend and
//! are left out.

use lorica_error::{Error, ErrorSource};

/// How the passive SLA counts one finished request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlaOutcome {
    /// Judged by its status and latency against the route's SLA config.
    Judged,
    /// The backend failed it: a failure whatever status was written.
    UpstreamFailure,
    /// Not the backend's doing: not counted.
    Excluded,
}

/// The passive SLA's reading of a request that ended with `status`,
/// `refused_by_proxy` when a WAF, ban, rate-limit or configured-status
/// stage answered it, and the error `logging` received, if any.
pub fn sla_outcome(status: u16, refused_by_proxy: bool, error: Option<&Error>) -> SlaOutcome {
    if status == 101 || refused_by_proxy {
        return SlaOutcome::Excluded;
    }
    match error.map(|e| e.esource()) {
        None => SlaOutcome::Judged,
        Some(ErrorSource::Upstream) => SlaOutcome::UpstreamFailure,
        Some(_) => SlaOutcome::Excluded,
    }
}

/// What the circuit breaker makes of a request that reached a backend:
/// whether the backend served it, or `None` when its end says nothing
/// about the backend. The client may have gone away, or the proxy failed
/// on its own: counted as failures, a burst of either would open the
/// breaker of a healthy backend.
pub fn breaker_outcome(status: u16, error: Option<&Error>) -> Option<bool> {
    match error.map(|e| e.esource()) {
        None => Some(status < 500),
        Some(ErrorSource::Upstream) => Some(false),
        Some(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use lorica_error::{Error, ErrorType};

    use super::{breaker_outcome, sla_outcome, SlaOutcome};

    #[test]
    fn only_what_the_backend_did_reaches_its_breaker() {
        for (status, served) in [(200, true), (404, true), (101, true), (500, false)] {
            assert_eq!(breaker_outcome(status, None), Some(served), "{status}");
        }
        let broke_off = upstream(ErrorType::ReadTimedout);
        assert_eq!(breaker_outcome(200, Some(&*broke_off)), Some(false));
        let client_gone = Error::new(ErrorType::ConnectionClosed).into_down();
        assert_eq!(breaker_outcome(0, Some(&*client_gone)), None);
        for own in [
            Error::new(ErrorType::InternalError),
            Error::new(ErrorType::InternalError).into_in(),
        ] {
            assert_eq!(breaker_outcome(500, Some(&*own)), None, "{own}");
        }
    }

    /// An error as the proxy hands it to `logging` once the upstream
    /// leg failed: `proxy_to_upstream` marks a connect error, and every
    /// error of the upstream session, as the upstream's.
    fn upstream(etype: ErrorType) -> Box<Error> {
        Error::new(etype).into_up()
    }

    #[test]
    fn an_upstream_connect_failure_counts_against_the_sla() {
        for etype in [ErrorType::ConnectRefused, ErrorType::ConnectError] {
            let error = upstream(etype.clone());
            assert_eq!(
                sla_outcome(502, false, Some(&*error)),
                SlaOutcome::UpstreamFailure,
                "{etype:?}"
            );
        }
    }

    #[test]
    fn an_upstream_timeout_counts_against_the_sla_even_after_a_status_was_written() {
        for etype in [
            ErrorType::ConnectTimedout,
            ErrorType::ReadTimedout,
            ErrorType::WriteTimedout,
        ] {
            let error = upstream(etype.clone());
            assert_eq!(
                sla_outcome(502, false, Some(&*error)),
                SlaOutcome::UpstreamFailure,
                "{etype:?}"
            );
            // The backend broke off mid-body after a 200 went out.
            assert_eq!(
                sla_outcome(200, false, Some(&*error)),
                SlaOutcome::UpstreamFailure,
                "{etype:?} mid-body"
            );
        }
    }

    #[test]
    fn proxy_refusals_upgrades_and_other_errors_are_left_out() {
        let upstream_error = upstream(ErrorType::ConnectRefused);
        // A WAF or ban block, with or without an upstream error behind it.
        assert_eq!(sla_outcome(403, true, None), SlaOutcome::Excluded);
        assert_eq!(
            sla_outcome(403, true, Some(&*upstream_error)),
            SlaOutcome::Excluded
        );
        // A 101 upgrade, whose duration is the tunnel's.
        assert_eq!(sla_outcome(101, false, None), SlaOutcome::Excluded);
        assert_eq!(
            sla_outcome(101, false, Some(&*upstream_error)),
            SlaOutcome::Excluded
        );
        // The client went away, or the proxy failed on its own.
        let client_gone = Error::new(ErrorType::ConnectionClosed).into_down();
        assert_eq!(
            sla_outcome(0, false, Some(&*client_gone)),
            SlaOutcome::Excluded
        );
        let internal = Error::new(ErrorType::InternalError);
        assert_eq!(
            sla_outcome(500, false, Some(&*internal)),
            SlaOutcome::Excluded
        );
    }

    #[test]
    fn a_completed_response_is_judged_by_its_status_and_latency() {
        for status in [200, 404, 500, 503] {
            assert_eq!(sla_outcome(status, false, None), SlaOutcome::Judged);
        }
    }
}
