// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0

//! OCSP stapling support.
//!
//! Fetches OCSP responses from the CA's OCSP responder and caches them
//! alongside the certificate so rustls can include them in TLS handshakes.
//! This avoids clients having to contact the CA themselves, reducing latency
//! and improving privacy.

use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use log::{debug, warn};
use x509_parser::certificate::X509Certificate;
use x509_parser::der_parser::oid::Oid;

use crate::cert_resolver::LeafFingerprint;
use crate::der::tlv;
use crate::ocsp_verify::{verify_response, CertStatus, VerifiedResponse};
use crate::x509::{certificates_in_pem, first_certificate_in_pem, issuer_among};

/// Per-fetch timeout applied to every OCSP responder request.
const OCSP_FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a staple whose responder gave no nextUpdate is served. RFC
/// 6960 lets a responder leave it out to say newer information is always
/// available; a client then judges the staple by its thisUpdate alone,
/// and a day is what the strictest of them accept.
const LIFETIME_WITHOUT_NEXT_UPDATE: Duration = Duration::from_secs(24 * 60 * 60);

/// A CA certificate is a few KiB and an OCSP response a few more; an
/// answer past this is neither, and is not read to the end.
const MAX_ANSWER_BYTES: usize = 64 * 1024;

/// How many caIssuers URLs of one certificate are tried. A CA lists one
/// or two; the list comes from the certificate, and each URL may cost a
/// full [`OCSP_FETCH_TIMEOUT`], so a certificate listing thousands must
/// not hold the refresh loop for hours.
const MAX_CA_ISSUERS_URLS: usize = 2;

/// A caIssuers URL longer than this is not tried, nor kept as a cache
/// key.
const MAX_CA_ISSUERS_URL_LEN: usize = 2048;

/// The most caIssuers URLs [`ISSUER_CACHE`] remembers; past it the
/// oldest entry goes. The URLs come from certificates, so without a
/// bound an operator rotating them could grow the map for the life of
/// the process.
const ISSUER_CACHE_CAPACITY: usize = 256;

/// How long a downloaded issuer is reused before it is downloaded again.
const ISSUER_CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// How long a caIssuers URL that failed is left alone, and one that
/// served no issuer of a certificate is left alone for that certificate:
/// a reload nudges the refresh loop, and a URL that cannot help must not
/// be downloaded at every one.
const ISSUER_RETRY_AFTER: Duration = Duration::from_secs(60 * 60);

/// How long a failure that keeps repeating unchanged stays at debug level
/// before it is warned about again.
pub const FAILURE_REWARN_AFTER: Duration = Duration::from_secs(24 * 60 * 60);

/// What a caIssuers URL gave, each part with when it was learned.
#[derive(Default)]
struct CachedIssuer {
    /// The last certificate it served that issued a leaf.
    issuer: Option<(Vec<u8>, Instant)>,
    /// The last time it served nothing usable (no answer, an error
    /// status, no certificate), and why: no leaf gets anything from it.
    unreachable: Option<(String, Instant)>,
    /// The leaves it served certificates to, none of which issued them.
    /// By leaf, not by URL: after a CA renews its key under the same
    /// URL, the URL serves the new certificate, which issues the new
    /// leaves and not those of the previous key, and each kind must be
    /// answered without the other being downloaded again.
    not_issuer_of: HashMap<LeafFingerprint, Instant>,
}

impl CachedIssuer {
    /// Forget each part past its time: an issuer after
    /// [`ISSUER_CACHE_TTL`], a failure after [`ISSUER_RETRY_AFTER`].
    fn forget_stale(&mut self, now: Instant) {
        let fresh = |at: &Instant, ttl: Duration| now.saturating_duration_since(*at) < ttl;
        self.issuer = self
            .issuer
            .take()
            .filter(|(_, at)| fresh(at, ISSUER_CACHE_TTL));
        self.unreachable = self
            .unreachable
            .take()
            .filter(|(_, at)| fresh(at, ISSUER_RETRY_AFTER));
        self.not_issuer_of
            .retain(|_, at: &mut Instant| fresh(at, ISSUER_RETRY_AFTER));
    }

    fn is_empty(&self) -> bool {
        self.issuer.is_none() && self.unreachable.is_none() && self.not_issuer_of.is_empty()
    }

    /// When anything was last learned of the URL.
    fn last_learned(&self) -> Option<Instant> {
        self.issuer
            .iter()
            .map(|(_, at)| *at)
            .chain(self.unreachable.iter().map(|(_, at)| *at))
            .chain(self.not_issuer_of.values().copied())
            .max()
    }
}

/// What one download of a caIssuers URL gave the leaf asking.
enum Downloaded {
    /// The certificate that issued the leaf.
    Issuer(Vec<u8>),
    /// Certificates, none of which issued this leaf.
    NotTheIssuerOf(LeafFingerprint),
    /// Nothing usable, and why.
    Unreachable(String),
}

/// Issuer certificates downloaded from caIssuers URLs, and what the URLs
/// failed to give, by URL. A certificate whose chain stops before its
/// issuer would otherwise download it at every refresh. A cached issuer
/// is used for a leaf only when it issued that leaf.
static ISSUER_CACHE: LazyLock<Mutex<HashMap<String, CachedIssuer>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Shared HTTP client for OCSP fetches.
///
/// Hoisted to a process-wide `LazyLock` (Story 8.5 AC #1) so the
/// background refresh loop and the reload path reuse one connection
/// pool instead of building a fresh `reqwest::Client` on every staple
/// fetch - mirrors the `HEALTH_HTTP_CLIENT` precedent in
/// `lorica/src/health.rs`. Redirect following stays disabled: the
/// responder URL comes from the certificate AIA extension, which an
/// attacker-issued chain controls, so a 3xx must not steer the fetch
/// into an internal service (`http://169.254.169.254/`). Audit L-7.
///
/// A platform trust store that does not load is logged once, when the
/// first fetch builds the client, and every fetch then fails with that
/// reason (stapling is skipped, as for any other fetch failure) instead
/// of panicking in the refresh loop.
static OCSP_CLIENT: LazyLock<Result<reqwest::Client, String>> = LazyLock::new(|| {
    let client: Result<reqwest::Client, String> = crate::http_client::public()
        .map_err(|e| format!("OCSP client trust roots: {e}"))
        .and_then(|tls| {
            crate::http_client::client_builder(tls)
                .timeout(OCSP_FETCH_TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| format!("OCSP client: {e}"))
        });
    if let Err(reason) = &client {
        warn!("OCSP stapling unavailable: {reason}");
    }
    client
});

/// The OCSP responder URL of the leaf of the PEM bundle `cert_pem`: the
/// first its Authority Information Access extension names.
#[cfg(test)]
fn extract_ocsp_responder_url(cert_pem: &str) -> Option<String> {
    responder_url(&first_certificate_in_pem(cert_pem)?)
}

fn responder_url(leaf_der: &[u8]) -> Option<String> {
    let (_, cert) = x509_parser::parse_x509_certificate(leaf_der).ok()?;
    access_locations(
        &cert,
        &x509_parser::oid_registry::OID_PKIX_ACCESS_DESCRIPTOR_OCSP,
    )
    .into_iter()
    .next()
    .map(str::to_owned)
}

/// The URIs that `cert`'s Authority Information Access extension gives
/// for `method`, in the order the certificate lists them.
fn access_locations<'a>(cert: &'a X509Certificate<'_>, method: &Oid<'_>) -> Vec<&'a str> {
    let mut uris: Vec<&'a str> = Vec::new();
    for ext in cert.extensions() {
        if let x509_parser::extensions::ParsedExtension::AuthorityInfoAccess(aia) =
            ext.parsed_extension()
        {
            for desc in aia.accessdescs.iter() {
                if desc.access_method == *method {
                    if let x509_parser::extensions::GeneralName::URI(uri) = desc.access_location {
                        uris.push(uri);
                    }
                }
            }
        }
    }
    uris
}

/// A verified OCSP response for a certificate, ready to staple.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Staple {
    /// The DER `OCSPResponse` to staple, which [`verify_response`]
    /// rebuilt from the parts it verified.
    pub der: Vec<u8>,
    /// What [`verify_response`] found in it.
    pub verified: VerifiedResponse,
}

impl Staple {
    /// When the staple must no longer be served: its nextUpdate, or
    /// [`LIFETIME_WITHOUT_NEXT_UPDATE`] after its thisUpdate when the
    /// responder gave none, and never past the notAfter of the delegated
    /// responder that signed it.
    pub fn expires_at(&self) -> SystemTime {
        let by_the_response: SystemTime = self.verified.next_update.unwrap_or_else(|| {
            self.verified
                .this_update
                .checked_add(LIFETIME_WITHOUT_NEXT_UPDATE)
                .unwrap_or(self.verified.this_update)
        });
        self.verified
            .signer_not_after
            .map_or(by_the_response, |signer_not_after: SystemTime| {
                by_the_response.min(signer_not_after)
            })
    }

    /// When to fetch a fresher one: halfway through its validity. A
    /// refresh that fails is retried within the half left
    /// ([`StapleSchedule`]), so a responder briefly down has that half to
    /// come back before the staple is withdrawn.
    pub fn refresh_at(&self) -> SystemTime {
        let validity: Duration = self
            .expires_at()
            .duration_since(self.verified.this_update)
            .unwrap_or_default();
        self.verified
            .this_update
            .checked_add(validity / 2)
            .unwrap_or(self.verified.this_update)
    }
}

/// The shortest wait between two passes of the refresh loop, however
/// soon something is due: a responder answering with a validity of
/// seconds, or failing at once, must not make the loop spin.
pub const MIN_WAKE_INTERVAL: Duration = Duration::from_secs(60);

/// The longest wait between two passes of the refresh loop, and the
/// longest backoff of a certificate that has no staple.
pub const REFRESH_PERIOD: Duration = Duration::from_secs(6 * 60 * 60);

/// The longest one fetch can take: a download of each caIssuers URL
/// tried, then the OCSP request, each bounded by [`OCSP_FETCH_TIMEOUT`].
pub const LONGEST_FETCH: Duration =
    Duration::from_secs(OCSP_FETCH_TIMEOUT.as_secs() * (1 + MAX_CA_ISSUERS_URLS as u64));

/// How soon the loop looks at the store again while the resolver serves
/// a certificate no stored row names: a reload that keeps failing sends
/// no notice when the row comes back, so the loop looks for it itself.
/// A look is a store read, with no fetch unless the row is back.
pub const UNFETCHABLE_RECHECK: Duration = Duration::from_secs(5 * 60);

/// How long before its expiry a staple nothing replaced is withdrawn.
/// The loop looks at the staples it serves at the start of each pass,
/// which comes at most [`MIN_WAKE_INTERVAL`] after one was due, after
/// each fetch, which ends within [`LONGEST_FETCH`], and at each
/// withdrawal time while it waits on the store
/// ([`StapleSchedule::next_withdrawal`]), however long that wait;
/// withdrawn this early, a staple is never served past its expiry for
/// want of a look.
pub const WITHDRAW_LEAD: Duration =
    Duration::from_secs(MIN_WAKE_INTERVAL.as_secs() + LONGEST_FETCH.as_secs());

/// What fetching the staple of one certificate gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchOutcome {
    /// A verified response saying the certificate is good.
    Good(Staple),
    /// A verified response saying the certificate is revoked. It is
    /// stapled too: a client that would carry on without a staple refuses
    /// the certificate when it sees this one.
    Revoked(Staple),
    /// No staple, and why.
    Failed(String),
    /// The certificate names no OCSP responder: there is nothing to fetch.
    NoResponder,
}

/// One stored copy of a certificate: the PEM bundle a row holds, leaf
/// first, and the issuer stored with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredCertificate<'a> {
    /// The PEM bundle, leaf first.
    pub cert_pem: &'a str,
    /// The issuer stored with the certificate, if any.
    pub issuer_pem: Option<&'a str>,
}

/// Fetch and verify the staple of a certificate, from the OCSP responder
/// its AIA extension names. The certificate is the leaf of the first of
/// `copies` whose bundle parses; the others are rows of the store
/// holding the same leaf, each with its own chain and stored issuer. A
/// copy whose bundle does not parse, wherever it sits, or whose leaf
/// differs, is passed over. The issuer the request
/// names, and the response must come from, is the first certificate that
/// signed the leaf among the rest of every copy's bundle, then every
/// copy's stored issuer, then the certificates at the leaf's caIssuers
/// URLs: an issuer on file with any copy is found. Logs nothing: the
/// caller knows which certificate this is, and says so.
pub async fn fetch_staple(copies: &[StoredCertificate<'_>]) -> FetchOutcome {
    let mut parsed: Vec<(Vec<Vec<u8>>, Option<&str>)> = Vec::new();
    let mut first_error: Option<String> = None;
    for copy in copies {
        match certificates_in_pem(copy.cert_pem.as_bytes()) {
            Ok(blocks) if !blocks.is_empty() => parsed.push((blocks, copy.issuer_pem)),
            Ok(_) => {
                first_error.get_or_insert_with(|| "no certificate in the PEM bundle".to_string());
            }
            Err(reason) => {
                first_error.get_or_insert(reason);
            }
        }
    }
    let Some(leaf) = parsed
        .first()
        .and_then(|(blocks, _)| blocks.first())
        .cloned()
    else {
        return FetchOutcome::Failed(
            first_error.unwrap_or_else(|| "no certificate to fetch for".to_string()),
        );
    };
    let Some(url) = responder_url(&leaf) else {
        return FetchOutcome::NoResponder;
    };
    let mut chain: Vec<Vec<u8>> = Vec::new();
    let mut stored: Vec<Vec<u8>> = Vec::new();
    for (blocks, issuer_pem) in &parsed {
        let Some((copy_leaf, rest)) = blocks.split_first() else {
            continue;
        };
        if *copy_leaf != leaf {
            continue;
        }
        for block in rest {
            if !chain.contains(block) {
                chain.push(block.clone());
            }
        }
        stored.extend(issuer_pem.and_then(first_certificate_in_pem));
    }
    match fetch_for_bundle(&leaf, &chain, &stored, &url).await {
        Ok(staple) if staple.verified.status == CertStatus::Revoked => {
            FetchOutcome::Revoked(staple)
        }
        Ok(staple) => FetchOutcome::Good(staple),
        Err(reason) => FetchOutcome::Failed(format!("responder {url:?}: {reason}")),
    }
}

/// The staple served for a certificate, as the schedule needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Served {
    this_update: SystemTime,
    /// When to fetch a fresher one.
    refresh_at: SystemTime,
    /// When it is withdrawn if nothing replaced it: [`WITHDRAW_LEAD`]
    /// before its expiry.
    withdraw_at: SystemTime,
}

/// When a staple expiring at `expires_at` is withdrawn.
fn withdraw_at(expires_at: SystemTime) -> SystemTime {
    expires_at.checked_sub(WITHDRAW_LEAD).unwrap_or(expires_at)
}

/// What the refresh loop knows of one certificate.
#[derive(Debug, Clone, Default)]
struct Scheduled {
    /// The staple served, if any.
    served: Option<Served>,
    /// When to fetch again after a fetch that gave no staple; `None`
    /// once one gave a staple.
    retry_at: Option<SystemTime>,
    /// Fetches in a row that gave no staple while none was served.
    failures_unserved: u32,
    /// The failure last warned about, and when.
    warned: Option<(String, SystemTime)>,
    /// When the resolver serves it but no stored row names it, the pass
    /// that last saw it so: there is nothing to fetch with, so no pass
    /// fetches it and the loop wakes for it only to look for its row
    /// again, [`UNFETCHABLE_RECHECK`] later, while its staple is still
    /// withdrawn on time.
    unfetchable: Option<SystemTime>,
    /// A read of the store found no row naming it, and the loop was told
    /// so; a read that failed tells nothing.
    row_missing_reported: bool,
}

impl Scheduled {
    /// Whether a pass at `now` fetches for this certificate: never
    /// fetched yet, its retry due after a failure, or its staple due for
    /// a refresh.
    fn due(&self, now: SystemTime) -> bool {
        match (self.retry_at, self.served) {
            (Some(retry_at), _) => retry_at <= now,
            (None, Some(served)) => served.refresh_at <= now,
            (None, None) => true,
        }
    }

    /// When this certificate next needs a pass: its fetch, or the
    /// withdrawal of its staple, whichever comes first.
    fn next_due(&self) -> Option<SystemTime> {
        let fetch: Option<SystemTime> = if let Some(seen_at) = self.unfetchable {
            Some(seen_at + UNFETCHABLE_RECHECK)
        } else {
            self.retry_at
                .or(self.served.map(|served: Served| served.refresh_at))
        };
        let withdraw: Option<SystemTime> = self.served.map(|served: Served| served.withdraw_at);
        fetch.into_iter().chain(withdraw).min()
    }

    /// Take the staple back if it is due to be withdrawn at `now`, and
    /// then fetch at once unless a retry is already set: a certificate
    /// with neither a staple nor a retry is one no pass would wake for.
    fn withdraw_if_due(&mut self, now: SystemTime) -> bool {
        let due: bool = self
            .served
            .is_some_and(|served: Served| served.withdraw_at <= now);
        if due {
            self.served = None;
            self.retry_at.get_or_insert(now);
        }
        due
    }

    /// Serve `staple` from `now` on, or say why not: it expires before a
    /// later pass could replace it, or it is older than the one served.
    fn accept(&mut self, staple: Staple, now: SystemTime) -> Result<Recorded, String> {
        let withdraw_at: SystemTime = withdraw_at(staple.expires_at());
        if withdraw_at <= now {
            return Err(
                "the response expires before a later pass could replace it, so it is not served"
                    .to_string(),
            );
        }
        if let Some(served) = self.served {
            // A replay of an older response, valid as it may be, must not
            // replace a newer one, a revocation in particular.
            if staple.verified.this_update < served.this_update {
                return Err("the response is older than the one served".to_string());
            }
        }
        // Halfway through its validity; for a response already past
        // that (a responder serving an aged cache), on the backoff of a
        // failed refresh rather than at every pass.
        let refresh_at: SystemTime = staple
            .refresh_at()
            .max(now + backoff_within(withdraw_at, now));
        self.served = Some(Served {
            this_update: staple.verified.this_update,
            refresh_at,
            withdraw_at,
        });
        self.retry_at = None;
        self.failures_unserved = 0;
        self.warned = None;
        Ok(Recorded::Staple {
            der: staple.der,
            status: staple.verified.status,
        })
    }

    /// Note that the fetch at `now` gave no staple because of `reason`,
    /// and when to try again: within the validity left to the staple
    /// served, or on a backoff that doubles from [`MIN_WAKE_INTERVAL`] up
    /// to [`REFRESH_PERIOD`] when none is served.
    fn fail(&mut self, reason: String, now: SystemTime) -> Recorded {
        let delay: Duration = match self.served {
            Some(served) => backoff_within(served.withdraw_at, now),
            None => {
                self.failures_unserved = self.failures_unserved.saturating_add(1);
                let doublings: u32 = (self.failures_unserved - 1).min(u32::BITS - 1);
                MIN_WAKE_INTERVAL
                    .saturating_mul(1u32 << doublings)
                    .min(REFRESH_PERIOD)
            }
        };
        self.retry_at = Some(now + delay);
        let warn: bool = match &self.warned {
            None => true,
            Some((last, warned_at)) => {
                *last != reason
                    || now.duration_since(*warned_at).unwrap_or_default() >= FAILURE_REWARN_AFTER
            }
        };
        if warn {
            self.warned = Some((reason.clone(), now));
        }
        Recorded::Failed { reason, warn }
    }
}

/// How long after `now` to fetch again for a staple withdrawn at
/// `withdraw_at`: a quarter of the time left, so a responder that comes
/// back is asked several times before the staple goes, and never less
/// than [`MIN_WAKE_INTERVAL`].
fn backoff_within(withdraw_at: SystemTime, now: SystemTime) -> Duration {
    (withdraw_at.duration_since(now).unwrap_or_default() / 4).max(MIN_WAKE_INTERVAL)
}

/// What a pass of the refresh loop does before it fetches.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Pass {
    /// Certificates whose staple must be withdrawn now, before fetching:
    /// it expires before a later look could replace it.
    pub withdraw: Vec<LeafFingerprint>,
    /// Certificates to fetch a staple for.
    pub fetch: Vec<LeafFingerprint>,
}

/// What a fetch leads the refresh loop to do for one certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recorded {
    /// Staple `der` from now on.
    Staple {
        /// The response to staple.
        der: Vec<u8>,
        /// What it says of the certificate.
        status: CertStatus,
    },
    /// Keep serving what is served. `warn` when the failure deserves a
    /// warning: the certificate's last fetch did not fail, failed
    /// otherwise, or this failure was warned about
    /// [`FAILURE_REWARN_AFTER`] ago; a debug line otherwise, so a failure
    /// that does not resolve itself does not flood the journal.
    Failed {
        /// Why there is no staple.
        reason: String,
        /// Whether to warn.
        warn: bool,
    },
    /// The certificate names no OCSP responder; it is looked at again
    /// after [`REFRESH_PERIOD`].
    NoResponder,
}

/// The refresh loop's schedule: for each certificate the resolver
/// serves, by [`LeafFingerprint`], the staple served and when to fetch
/// again. It is told the time and the outcomes, and fetches and staples
/// nothing itself, so each rule is tested without a clock or a network.
///
/// A pass fetches only what is due ([`Self::plan`]): a certificate never
/// fetched, one whose staple is halfway through its validity, one whose
/// earlier fetch failed and whose retry has come. A failed refresh is
/// retried within the validity left; a certificate with no staple is
/// retried on a backoff. A staple is withdrawn [`WITHDRAW_LEAD`] before
/// its expiry when nothing replaced it, so it is never served expired.
///
/// ```
/// use std::time::SystemTime;
/// use lorica_tls::cert_resolver::LeafFingerprint;
/// use lorica_tls::ocsp::{FetchOutcome, Recorded, StapleSchedule, MIN_WAKE_INTERVAL};
///
/// let mut schedule = StapleSchedule::new();
/// let leaf = LeafFingerprint::of_der(b"a leaf");
/// let now = SystemTime::now();
/// // Loaded in the resolver, without a staple.
/// assert_eq!(schedule.plan([(leaf, false)], now).fetch, vec![leaf]);
/// let recorded = schedule.record(leaf, FetchOutcome::Failed("timed out".into()), now);
/// assert_eq!(recorded, Recorded::Failed { reason: "timed out".into(), warn: true });
/// assert!(schedule.plan([(leaf, false)], now).fetch.is_empty(), "the retry is not due yet");
/// assert_eq!(schedule.wait(now), MIN_WAKE_INTERVAL);
/// ```
#[derive(Debug, Default)]
pub struct StapleSchedule {
    certificates: HashMap<LeafFingerprint, Scheduled>,
}

impl StapleSchedule {
    /// A schedule that knows no certificate: the first pass fetches every
    /// one.
    pub fn new() -> StapleSchedule {
        StapleSchedule::default()
    }

    /// Start a pass at `now` over every certificate the resolver has
    /// loaded, each with whether the resolver staples it: forget the
    /// others, take back each staple that expires before a later look
    /// could replace it, and pick what to fetch. A certificate the
    /// resolver serves without the staple the schedule gave it (a reload
    /// removed it and loaded it again) is fetched at once. A staple the
    /// resolver serves that the schedule gave nothing for is one whose
    /// age it does not know (carried over a reload after the schedule
    /// let the certificate go): it is taken back at once.
    pub fn plan(
        &mut self,
        loaded: impl IntoIterator<Item = (LeafFingerprint, bool)>,
        now: SystemTime,
    ) -> Pass {
        let loaded: HashMap<LeafFingerprint, bool> = loaded.into_iter().collect();
        self.certificates
            .retain(|leaf: &LeafFingerprint, _| loaded.contains_key(leaf));
        let mut pass: Pass = Pass::default();
        for (leaf, stapled) in loaded {
            let scheduled: &mut Scheduled = self.certificates.entry(leaf).or_default();
            if !stapled && scheduled.served.is_some() {
                scheduled.served = None;
                scheduled.retry_at = None;
            }
            let untracked: bool = stapled && scheduled.served.is_none();
            if untracked || scheduled.withdraw_if_due(now) {
                pass.withdraw.push(leaf);
            }
            if scheduled.unfetchable.is_none() && scheduled.due(now) {
                pass.fetch.push(leaf);
            }
        }
        pass
    }

    /// Mark, for a pass at `now`, the certificates the resolver serves
    /// that no stored row names (a route removed with its reload pending,
    /// or a reload failing): [`Self::plan`] fetches none of them and
    /// [`Self::wait`] wakes for them only to look for their rows again,
    /// [`UNFETCHABLE_RECHECK`] later, while their staples are still
    /// withdrawn on time. One whose row comes back is fetched at the
    /// next pass, whatever backoff it was on. Returns the
    /// certificates that just lost their row, for the loop to warn
    /// about once.
    pub fn set_unfetchable(
        &mut self,
        unfetchable: impl IntoIterator<Item = LeafFingerprint>,
        now: SystemTime,
    ) -> Vec<LeafFingerprint> {
        let unfetchable: HashSet<LeafFingerprint> = unfetchable.into_iter().collect();
        for leaf in &unfetchable {
            self.certificates.entry(*leaf).or_default();
        }
        let mut lost: Vec<LeafFingerprint> = Vec::new();
        for (leaf, scheduled) in &mut self.certificates {
            let rowless: bool = unfetchable.contains(leaf);
            if rowless && !scheduled.row_missing_reported {
                lost.push(*leaf);
            }
            scheduled.row_missing_reported = rowless;
            if !rowless && scheduled.unfetchable.is_some() {
                scheduled.retry_at = Some(now);
                scheduled.failures_unserved = 0;
            }
            scheduled.unfetchable = rowless.then_some(now);
        }
        lost
    }

    /// The store could not be read at `now`, so no row was looked for: a
    /// certificate without a row is looked for again
    /// [`UNFETCHABLE_RECHECK`] later, as after a read that found none,
    /// not at every wake while the store keeps failing. So is each of
    /// `loaded`, the certificates the resolver serves, that the schedule
    /// does not know yet (the first pass at boot, a certificate a reload
    /// just installed): nothing else would wake the loop for it before a
    /// read finds its row, and it would go unstapled until then.
    pub fn rows_unreadable(
        &mut self,
        loaded: impl IntoIterator<Item = LeafFingerprint>,
        now: SystemTime,
    ) {
        for leaf in loaded {
            self.certificates.entry(leaf).or_insert_with(|| Scheduled {
                unfetchable: Some(now),
                ..Scheduled::default()
            });
        }
        for scheduled in self.certificates.values_mut() {
            if scheduled.unfetchable.is_some() {
                scheduled.unfetchable = Some(now);
            }
        }
    }

    /// What the fetch for `leaf` that ended at `now` leads to, recorded
    /// for the passes to come.
    pub fn record(
        &mut self,
        leaf: LeafFingerprint,
        outcome: FetchOutcome,
        now: SystemTime,
    ) -> Recorded {
        let scheduled: &mut Scheduled = self.certificates.entry(leaf).or_default();
        let reason: String = match outcome {
            FetchOutcome::Good(staple) | FetchOutcome::Revoked(staple) => {
                match scheduled.accept(staple, now) {
                    Ok(recorded) => return recorded,
                    Err(reason) => reason,
                }
            }
            FetchOutcome::Failed(reason) => reason,
            FetchOutcome::NoResponder => {
                scheduled.retry_at = Some(now + REFRESH_PERIOD);
                return Recorded::NoResponder;
            }
        };
        scheduled.fail(reason, now)
    }

    /// When the next staple served is due to be withdrawn, if any: for
    /// the loop to wake at, while it waits on something it does not
    /// bound, the store's lock in particular.
    pub fn next_withdrawal(&self) -> Option<SystemTime> {
        self.certificates
            .values()
            .filter_map(|scheduled: &Scheduled| scheduled.served)
            .map(|served: Served| served.withdraw_at)
            .min()
    }

    /// The certificates whose staple must be withdrawn at `now`, taken
    /// back: for the loop to look between two fetches of a pass, which
    /// may last long with many slow responders.
    pub fn withdraw_expiring(&mut self, now: SystemTime) -> Vec<LeafFingerprint> {
        self.certificates
            .iter_mut()
            .filter_map(|(leaf, scheduled)| scheduled.withdraw_if_due(now).then_some(*leaf))
            .collect()
    }

    /// How long the loop waits, from `now`, before its next pass: until
    /// the first certificate needs one, never less than
    /// [`MIN_WAKE_INTERVAL`] nor more than [`REFRESH_PERIOD`].
    pub fn wait(&self, now: SystemTime) -> Duration {
        self.certificates
            .values()
            .filter_map(Scheduled::next_due)
            .min()
            .map(|at: SystemTime| at.duration_since(now).unwrap_or_default())
            .unwrap_or(REFRESH_PERIOD)
            .clamp(MIN_WAKE_INTERVAL, REFRESH_PERIOD)
    }
}

/// [`fetch_for_bundle`] for the PEM bundle `cert_pem`, alone.
#[cfg(test)]
async fn fetch_ocsp_response(
    cert_pem: &str,
    issuer_pem: Option<&str>,
    responder_url: &str,
) -> Result<Staple, String> {
    let blocks: Vec<Vec<u8>> = certificates_in_pem(cert_pem.as_bytes())?;
    let (leaf, chain) = blocks
        .split_first()
        .ok_or_else(|| "no certificate in the PEM bundle".to_string())?;
    let stored: Vec<Vec<u8>> = issuer_pem
        .and_then(first_certificate_in_pem)
        .into_iter()
        .collect();
    fetch_for_bundle(leaf, chain, &stored, responder_url).await
}

/// Fetch and verify an OCSP response from `responder_url` for the DER
/// certificate `leaf_der`.
///
/// The issuer, whose name and key the request identifies the
/// certificate by and whose authority the response must carry, is the
/// first certificate that issued the leaf ([`crate::x509::issued_by`])
/// among: `chain`, the rest of the stored bundles, then `stored`, the
/// issuers stored with the certificate (one certificate per row: only
/// the first of a row's column is read), then the certificates at the
/// leaf's AIA caIssuers URLs, which come from the certificate, not from
/// a trusted source. A chain is rightly served without its root, so a
/// leaf a root signs directly finds no issuer in its bundle.
///
/// Builds a minimal OCSP request containing the certificate serial
/// number, issuer name hash and issuer key hash, POSTs it to the
/// responder, and returns the response once [`verify_response`] accepts
/// it for the leaf and that issuer.
async fn fetch_for_bundle(
    leaf_der: &[u8],
    chain: &[Vec<u8>],
    stored: &[Vec<u8>],
    responder_url: &str,
) -> Result<Staple, String> {
    let (_, ee_cert) =
        x509_parser::parse_x509_certificate(leaf_der).map_err(|e| format!("parse EE cert: {e}"))?;

    let issuer_der: Vec<u8> = match issuer_among(&ee_cert, chain.iter().map(Vec::as_slice))
        .or_else(|| {
            stored
                .iter()
                .map(Vec::as_slice)
                .find(|issuer: &&[u8]| signed_leaf(leaf_der, issuer))
        })
        .map(<[u8]>::to_vec)
    {
        Some(der) => der,
        None => issuer_from_ca_issuers(leaf_der)
            .await
            .map_err(|ca_issuers: String| {
                let looked: &str = if !stored.is_empty() {
                    "no issuer certificate in the chain, the issuer stored with the certificate is \
                 not its issuer"
                } else {
                    "no issuer certificate in the chain"
                };
                format!("{looked}, and {ca_issuers} - cannot build OCSP request")
            })?,
    };

    let (_, issuer_cert) = x509_parser::parse_x509_certificate(&issuer_der)
        .map_err(|e| format!("parse issuer cert: {e}"))?;

    // Build OCSP request (minimal: SHA-1 hash of issuer name + key + serial)
    use aws_lc_rs::digest;

    let issuer_name_hash =
        digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, ee_cert.issuer().as_raw());
    let issuer_key_hash = digest::digest(
        &digest::SHA1_FOR_LEGACY_USE_ONLY,
        issuer_cert.public_key().subject_public_key.as_ref(),
    );
    let serial = ee_cert.raw_serial();

    // ASN.1 DER encode the OCSP request manually (RFC 6960)
    let cert_id = build_cert_id(issuer_name_hash.as_ref(), issuer_key_hash.as_ref(), serial);
    let ocsp_request = build_ocsp_request(&cert_id);

    // POST to OCSP responder using the shared `OCSP_CLIENT` (timeout +
    // redirect policy baked into the static builder - see the client
    // doc comment for the AIA-controlled-URL / audit L-7 rationale).
    let resp = OCSP_CLIENT
        .as_ref()
        .map_err(Clone::clone)?
        .post(responder_url)
        .header("Content-Type", "application/ocsp-request")
        .body(ocsp_request)
        .send()
        .await
        .map_err(|e| format!("OCSP request failed: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("OCSP responder returned {}", resp.status()));
    }

    let bytes: Vec<u8> = read_capped(resp).await?;
    accept_response(&bytes, leaf_der, &issuer_der, SystemTime::now())
}

/// The staple `response` gives `leaf_der`, issued by `issuer_der`, at
/// `now`: what [`verify_response`] accepts, unless it has already
/// expired. A response without nextUpdate verifies whatever the age of
/// its thisUpdate, and served past [`LIFETIME_WITHOUT_NEXT_UPDATE`] it
/// is one the strictest clients refuse: a replay, or a responder serving
/// a stale cache.
fn accept_response(
    response: &[u8],
    leaf_der: &[u8],
    issuer_der: &[u8],
    now: SystemTime,
) -> Result<Staple, String> {
    let staple: Staple = verify_response(response, leaf_der, issuer_der, now)
        .map_err(|reason| format!("OCSP response refused: {reason}"))?;
    if staple.expires_at() <= now {
        return Err(
            "OCSP response refused: it has no nextUpdate, and its thisUpdate is older than a \
             response without one is served"
                .to_string(),
        );
    }
    Ok(staple)
}

/// The certificate of `issuer_pem`, the issuer stored with the
/// certificate, when it issued `leaf_der`. The column holds one
/// certificate, so only the first is read. The stored issuer is not
/// trusted for being stored: it must have signed the leaf, like any
/// other candidate.
/// The body of `resp`, refused past [`MAX_ANSWER_BYTES`].
async fn read_capped(mut resp: reqwest::Response) -> Result<Vec<u8>, String> {
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("read the answer: {e}"))?
    {
        if body.len() + chunk.len() > MAX_ANSWER_BYTES {
            return Err(format!("answer larger than {MAX_ANSWER_BYTES} bytes"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Whether `issuer_der` is the certificate that issued `leaf_der`, by
/// [`crate::x509::issued_by`].
fn signed_leaf(leaf_der: &[u8], issuer_der: &[u8]) -> bool {
    crate::x509::der_issued_by(leaf_der, issuer_der)
}

/// The `http` and `https` caIssuers URLs of `leaf_der`'s AIA extension
/// (RFC 5280 4.2.2.1) Lorica tries, in the certificate's order: the first
/// [`MAX_CA_ISSUERS_URLS`] no longer than [`MAX_CA_ISSUERS_URL_LEN`].
fn ca_issuers_urls(leaf_der: &[u8]) -> Result<Vec<String>, String> {
    let (_, leaf) =
        x509_parser::parse_x509_certificate(leaf_der).map_err(|e| format!("parse EE cert: {e}"))?;
    Ok(access_locations(
        &leaf,
        &x509_parser::oid_registry::OID_PKIX_ACCESS_DESCRIPTOR_CA_ISSUERS,
    )
    .into_iter()
    .filter(|uri: &&str| {
        (uri.starts_with("http://") || uri.starts_with("https://"))
            && uri.len() <= MAX_CA_ISSUERS_URL_LEN
    })
    .take(MAX_CA_ISSUERS_URLS)
    .map(str::to_owned)
    .collect())
}

/// What [`ISSUER_CACHE`] says of a URL for one leaf.
#[derive(Debug, PartialEq, Eq)]
enum CacheLookup {
    /// It served this leaf's issuer, recently enough to reuse.
    Issuer(Vec<u8>),
    /// It failed, or served no issuer of this leaf, too recently to try
    /// again; why.
    HeldOff(String),
    /// Nothing usable: download.
    Miss,
}

fn cache_lookup(url: &str, leaf_der: &[u8], now: Instant) -> CacheLookup {
    lookup_in(
        &ISSUER_CACHE.lock().unwrap_or_else(PoisonError::into_inner),
        url,
        leaf_der,
        now,
    )
}

fn lookup_in(
    cache: &HashMap<String, CachedIssuer>,
    url: &str,
    leaf_der: &[u8],
    now: Instant,
) -> CacheLookup {
    let Some(entry) = cache.get(url) else {
        return CacheLookup::Miss;
    };
    let younger_than = |at: &Instant, limit: Duration| now.saturating_duration_since(*at) < limit;
    // An issuer of another leaf, or one past its time, is not used: a CA
    // that renewed its key under the same URL is downloaded at once for
    // the leaves of the new key.
    if let Some((der, _)) = entry
        .issuer
        .as_ref()
        .filter(|(der, at)| younger_than(at, ISSUER_CACHE_TTL) && signed_leaf(leaf_der, der))
    {
        return CacheLookup::Issuer(der.clone());
    }
    if let Some((reason, _)) = entry
        .unreachable
        .as_ref()
        .filter(|(_, at)| younger_than(at, ISSUER_RETRY_AFTER))
    {
        return CacheLookup::HeldOff(reason.clone());
    }
    let refused_recently: bool = entry
        .not_issuer_of
        .get(&LeafFingerprint::of_der(leaf_der))
        .is_some_and(|at: &Instant| younger_than(at, ISSUER_RETRY_AFTER));
    if refused_recently {
        return CacheLookup::HeldOff(NOT_THE_ISSUER.to_string());
    }
    CacheLookup::Miss
}

const NOT_THE_ISSUER: &str = "no certificate it served issued this one";

fn cache_record(url: &str, downloaded: Downloaded, now: Instant) {
    record_in(
        &mut ISSUER_CACHE.lock().unwrap_or_else(PoisonError::into_inner),
        url,
        downloaded,
        now,
    );
}

/// Records what `url` gave at `now`, after forgetting what is past its
/// time and, at [`ISSUER_CACHE_CAPACITY`] URLs, the URL learned of
/// longest ago. A failure does not replace an issuer still fresh: two
/// certificates under different CAs listing one URL would otherwise take
/// turns erasing each other's.
fn record_in(
    cache: &mut HashMap<String, CachedIssuer>,
    url: &str,
    downloaded: Downloaded,
    now: Instant,
) {
    cache.retain(|_, kept: &mut CachedIssuer| {
        kept.forget_stale(now);
        !kept.is_empty()
    });
    if !cache.contains_key(url) && cache.len() >= ISSUER_CACHE_CAPACITY {
        let oldest: Option<String> = cache
            .iter()
            .min_by_key(|(_, kept)| kept.last_learned())
            .map(|(key, _)| key.clone());
        if let Some(oldest) = oldest {
            cache.remove(&oldest);
        }
    }
    let entry: &mut CachedIssuer = cache.entry(url.to_owned()).or_default();
    match downloaded {
        Downloaded::Issuer(der) => {
            entry.issuer = Some((der, now));
            entry.unreachable = None;
        }
        Downloaded::NotTheIssuerOf(leaf) => {
            entry.not_issuer_of.insert(leaf, now);
            entry.unreachable = None;
        }
        Downloaded::Unreachable(reason) => entry.unreachable = Some((reason, now)),
    }
}

/// The issuer of `leaf_der` from its caIssuers URLs ([`ca_issuers_urls`]):
/// a cached issuer of this leaf when any URL has one, else a download of
/// each URL not held off, through the OCSP client, which follows no
/// redirect. Only a certificate that issued the leaf is used and cached.
/// The error says what the caIssuers URLs gave, for the caller to put
/// beside where else it looked.
async fn issuer_from_ca_issuers(leaf_der: &[u8]) -> Result<Vec<u8>, String> {
    let urls: Vec<String> = ca_issuers_urls(leaf_der)?;
    if urls.is_empty() {
        return Err("no http(s) caIssuers URL in the certificate".to_string());
    }
    let mut failures: Vec<String> = Vec::new();
    let mut to_download: Vec<&String> = Vec::new();
    for url in &urls {
        match cache_lookup(url, leaf_der, Instant::now()) {
            CacheLookup::Issuer(der) => return Ok(der),
            // Reported as when it was tried, so a failure that repeats
            // reads the same whether this pass downloaded or held off,
            // and is warned about once.
            CacheLookup::HeldOff(reason) => {
                debug!("OCSP: caIssuers {url:?} not tried again yet, it last gave: {reason}");
                failures.push(format!("{url:?}: {reason}"));
            }
            CacheLookup::Miss => to_download.push(url),
        }
    }
    for url in to_download {
        let downloaded: Downloaded = match download_certificates(url).await {
            Ok(certificates) => match certificates
                .into_iter()
                .find(|der: &Vec<u8>| signed_leaf(leaf_der, der))
            {
                Some(der) => Downloaded::Issuer(der),
                None => Downloaded::NotTheIssuerOf(LeafFingerprint::of_der(leaf_der)),
            },
            Err(reason) => Downloaded::Unreachable(reason),
        };
        let found: Option<Vec<u8>> = match &downloaded {
            Downloaded::Issuer(der) => Some(der.clone()),
            Downloaded::NotTheIssuerOf(_) => {
                failures.push(format!("{url:?}: {NOT_THE_ISSUER}"));
                None
            }
            Downloaded::Unreachable(reason) => {
                failures.push(format!("{url:?}: {reason}"));
                None
            }
        };
        cache_record(url, downloaded, Instant::now());
        if let Some(der) = found {
            debug!("OCSP: issuer certificate downloaded from caIssuers {url:?}");
            return Ok(der);
        }
    }
    Err(format!("none from caIssuers ({})", failures.join("; ")))
}

/// The certificates at `url`, DER.
async fn download_certificates(url: &str) -> Result<Vec<Vec<u8>>, String> {
    let resp = OCSP_CLIENT
        .as_ref()
        .map_err(Clone::clone)?
        .get(url)
        .send()
        .await
        .map_err(|e| format!("request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("returned {}", resp.status()));
    }
    certificates_in_answer(&read_capped(resp).await?)
}

/// The certificates of a caIssuers answer, DER: every certificate of a
/// PEM answer, or the answer itself when it parses as one DER
/// certificate. A certs-only CMS answer (`.p7c`), the other form RFC 5280
/// allows, is not read.
fn certificates_in_answer(body: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if body.trim_ascii_start().starts_with(b"-----BEGIN") {
        let certificates: Vec<Vec<u8>> = certificates_in_pem(body)?;
        if certificates.is_empty() {
            return Err("a PEM answer without a certificate".to_string());
        }
        return Ok(certificates);
    }
    match x509_parser::parse_x509_certificate(body) {
        Ok(_) => Ok(vec![body.to_vec()]),
        Err(_) => {
            Err("not a DER or PEM certificate (a PKCS#7 .p7c answer is not read)".to_string())
        }
    }
}

// --- ASN.1 DER encoding helpers (minimal OCSP request) ---

/// Build a CertID (RFC 6960 section 4.1.1):
/// CertID ::= SEQUENCE {
///   hashAlgorithm  AlgorithmIdentifier (SHA-1),
///   issuerNameHash OCTET STRING,
///   issuerKeyHash  OCTET STRING,
///   serialNumber   CertificateSerialNumber (INTEGER)
/// }
fn build_cert_id(issuer_name_hash: &[u8], issuer_key_hash: &[u8], serial: &[u8]) -> Vec<u8> {
    // SHA-1 AlgorithmIdentifier: SEQUENCE { OID 1.3.14.3.2.26, NULL }
    let sha1_oid = [0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a];
    let null = [0x05, 0x00];
    let mut algo_id = sha1_oid.to_vec();
    algo_id.extend_from_slice(&null);
    let algo_seq = tlv(0x30, &algo_id);

    let name_hash = tlv(0x04, issuer_name_hash);
    let key_hash = tlv(0x04, issuer_key_hash);
    let serial_int = tlv(0x02, serial);

    let mut cert_id_content = Vec::new();
    cert_id_content.extend_from_slice(&algo_seq);
    cert_id_content.extend_from_slice(&name_hash);
    cert_id_content.extend_from_slice(&key_hash);
    cert_id_content.extend_from_slice(&serial_int);

    tlv(0x30, &cert_id_content)
}

/// Build a minimal OCSPRequest (RFC 6960 section 4.1.1):
/// OCSPRequest ::= SEQUENCE {
///   tbsRequest TBSRequest ::= SEQUENCE {
///     requestList SEQUENCE OF Request ::= SEQUENCE {
///       reqCert CertID
///     }
///   }
/// }
fn build_ocsp_request(cert_id: &[u8]) -> Vec<u8> {
    let request = tlv(0x30, cert_id); // Request
    let request_list = tlv(0x30, &request); // SEQUENCE OF Request
    let tbs_request = tlv(0x30, &request_list); // TBSRequest
    tlv(0x30, &tbs_request) // OCSPRequest
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_ocsp_url_no_aia() {
        // Self-signed cert without AIA extension
        let self_signed = "-----BEGIN CERTIFICATE-----
MIIBkTCB+wIUXKoZlpMNDRaJD+tbp3S4dLhWIhQwDQYJKoZIhvcNAQELBQAwFDES
MBAGA1UEAwwJbG9jYWxob3N0MB4XDTI0MDEwMTAwMDAwMFoXDTI1MDEwMTAwMDAw
MFowFDESMBAGA1UEAwwJbG9jYWxob3N0MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJB
AL7ebONT52KKwGBR4gNc6gMC2RqGzNU0I63RqKwtiRCFcG/sBTMlo/3aEH3/smn8
kJVNZVTO+LSyQgSZfBBOYAkCAwEAAaMhMB8wHQYDVR0OBBYEFNuT1B6D5CmPOhYb
DJx2E3oFHiWJMA0GCSqGSIb3DQEBCwUAA0EAJqIj5+MYtXm5M2JaANzFNoHh1evB
LJagjH4BgO+sTf0qoGih6SSTt0rBLHmSrtYxHOFGNwPDR1WxKaHmg0c3w==
-----END CERTIFICATE-----";
        assert!(extract_ocsp_responder_url(self_signed).is_none());
    }

    /// The elements of the constructed SEQUENCE `der`.
    fn sequence_children(der: &[u8]) -> Vec<&[u8]> {
        constructed_children(der, Class::Universal, Tag::Sequence).expect("a SEQUENCE")
    }

    #[test]
    fn a_cert_id_carries_the_sha1_algorithm_both_hashes_and_the_serial() {
        let name_hash: [u8; 20] = [0x11; 20];
        let key_hash: [u8; 20] = [0x22; 20];
        let serial: [u8; 3] = [0x01, 0x00, 0x01];
        let cert_id: Vec<u8> = build_cert_id(&name_hash, &key_hash, &serial);
        let fields: Vec<&[u8]> = sequence_children(&cert_id);
        let [algorithm, issuer_name_hash, issuer_key_hash, serial_number] = fields.as_slice()
        else {
            panic!("a CertID has four fields, this one {}", fields.len());
        };
        let (_, algorithm): (&[u8], AlgorithmIdentifier<'_>) =
            AlgorithmIdentifier::from_der(algorithm).expect("an AlgorithmIdentifier");
        assert_eq!(algorithm.algorithm, OID_HASH_SHA1);
        assert_eq!(
            primitive_content(issuer_name_hash, Tag::OctetString),
            Ok(&name_hash[..])
        );
        assert_eq!(
            primitive_content(issuer_key_hash, Tag::OctetString),
            Ok(&key_hash[..])
        );
        assert_eq!(
            primitive_content(serial_number, Tag::Integer),
            Ok(&serial[..])
        );
    }

    #[test]
    fn an_ocsp_request_carries_the_cert_id_as_its_one_request() {
        let cert_id: Vec<u8> = build_cert_id(&[0x11; 20], &[0x22; 20], &[0x01]);
        let request: Vec<u8> = build_ocsp_request(&cert_id);
        let [tbs_request] = sequence_children(&request)[..] else {
            panic!("an OCSPRequest without signature holds its TBSRequest alone");
        };
        let [request_list] = sequence_children(tbs_request)[..] else {
            panic!("a TBSRequest without version or extensions holds its requestList alone");
        };
        let [single_request] = sequence_children(request_list)[..] else {
            panic!("the requestList holds one Request");
        };
        let [req_cert] = sequence_children(single_request)[..] else {
            panic!("a Request without extensions holds its reqCert alone");
        };
        assert_eq!(req_cert, cert_id.as_slice());
    }

    use std::sync::Arc;

    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, CustomExtension, DistinguishedName,
        DnType, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256,
    };
    use rustls_pki_types::CertificateDer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use crate::der::{constructed_children, primitive_content};
    use crate::ocsp_verify::tests::{issuer_signed_good_response, issuer_signed_response_at};
    use x509_parser::der_parser::asn1_rs::{Class, FromDer, Tag};
    use x509_parser::oid_registry::OID_HASH_SHA1;
    use x509_parser::x509::AlgorithmIdentifier;

    /// An OCSPResponse whose responseStatus says successful and that
    /// carries no responseBytes: no response at all.
    const SUCCESSFUL_OCSP_RESPONSE: [u8; 5] = [0x30, 0x03, 0x0A, 0x01, 0x00];

    fn key() -> KeyPair {
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("test setup: key")
    }

    fn named(common_name: &str) -> CertificateParams {
        let mut params: CertificateParams = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        params
    }

    fn ca_params(common_name: &str) -> CertificateParams {
        let mut params: CertificateParams = named(common_name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
    }

    fn root_ca(common_name: &str) -> CertifiedIssuer<'static, KeyPair> {
        CertifiedIssuer::self_signed(ca_params(common_name), key()).expect("test setup: root")
    }

    /// An AuthorityInfoAccessSyntax extension (RFC 5280 4.2.2.1) giving
    /// an OCSP responder and caIssuers URIs.
    fn aia(ocsp: &str, ca_issuers: &[&str]) -> CustomExtension {
        let description = |method: u8, uri: &str| -> Vec<u8> {
            // id-ad = 1.3.6.1.5.5.7.48; ocsp is .1, caIssuers .2.
            let oid: [u8; 10] = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, method];
            tlv(0x30, &[&oid[..], &tlv(0x86, uri.as_bytes())].concat())
        };
        let mut descriptions: Vec<u8> = description(0x01, ocsp);
        for uri in ca_issuers {
            descriptions.extend(description(0x02, uri));
        }
        CustomExtension::from_oid_content(&[1, 3, 6, 1, 5, 5, 7, 1, 1], tlv(0x30, &descriptions))
    }

    fn leaf_signed_by(
        issuer: &CertifiedIssuer<'static, KeyPair>,
        extensions: Vec<CustomExtension>,
    ) -> rcgen::Certificate {
        let mut params: CertificateParams = named("web01.example.com");
        params.custom_extensions = extensions;
        params.signed_by(&key(), issuer).expect("test setup: leaf")
    }

    /// The issuer [`fetch_for_bundle`] finds for `leaf` in the rest of
    /// its bundle.
    fn found(leaf: &rcgen::Certificate, rest: &[&CertificateDer<'static>]) -> Option<Vec<u8>> {
        let (_, leaf) = x509_parser::parse_x509_certificate(leaf.der()).expect("test setup");
        issuer_among(&leaf, rest.iter().map(|der| der.as_ref())).map(<[u8]>::to_vec)
    }

    #[test]
    fn the_issuer_is_found_wherever_it_sits_in_the_bundle() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root");
        let issuing: CertifiedIssuer<'static, KeyPair> =
            CertifiedIssuer::signed_by(ca_params("Test Issuing"), key(), &root)
                .expect("test setup: issuing");
        let leaf: rcgen::Certificate = leaf_signed_by(&issuing, Vec::new());
        for rest in [
            vec![issuing.der(), root.der()],
            vec![root.der(), issuing.der()],
            vec![issuing.der()],
        ] {
            assert_eq!(found(&leaf, &rest), Some(issuing.der().to_vec()));
        }
        assert_eq!(found(&leaf, &[root.der()]), None);
    }

    // An AD CS root that signs server certificates directly: the chain
    // stored for the leaf is empty, the root being left out of it.
    #[test]
    fn a_root_signing_the_leaf_directly_is_its_issuer() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let leaf: rcgen::Certificate = leaf_signed_by(&root, Vec::new());
        assert_eq!(found(&leaf, &[root.der()]), Some(root.der().to_vec()));
        assert_eq!(found(&leaf, &[]), None);
    }

    #[test]
    fn a_lookalike_issuer_is_refused_by_signature() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root");
        let lookalike: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root");
        let leaf: rcgen::Certificate = leaf_signed_by(&root, Vec::new());
        assert_eq!(
            found(&leaf, &[lookalike.der(), root.der()]),
            Some(root.der().to_vec())
        );
        assert_eq!(found(&leaf, &[lookalike.der()]), None);
    }

    #[test]
    fn a_ca_issuers_answer_is_read_as_der_or_every_pem_certificate() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root");
        let other: CertifiedIssuer<'static, KeyPair> = root_ca("Other Root");
        assert_eq!(
            certificates_in_answer(root.der()).expect("DER"),
            vec![root.der().to_vec()]
        );
        let pem: String = format!("\r\n{}{}", other.pem(), root.pem());
        assert_eq!(
            certificates_in_answer(pem.as_bytes()).expect("PEM"),
            vec![other.der().to_vec(), root.der().to_vec()]
        );
        assert!(certificates_in_answer(b"-----BEGIN CERTIFICATE-----\nnot base64").is_err());
        let not_a_certificate: String =
            certificates_in_answer(b"\x30\x03\x02\x01\x00").expect_err("not a certificate");
        assert!(not_a_certificate.contains("not a DER or PEM certificate"));
    }

    #[test]
    fn only_the_first_short_http_ca_issuers_urls_are_tried() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root");
        let long: String = format!("http://192.0.2.10/{}", "a".repeat(MAX_CA_ISSUERS_URL_LEN));
        let tried: Vec<String> = (0..MAX_CA_ISSUERS_URLS + 2)
            .map(|index| {
                let scheme: &str = if index % 2 == 0 { "http" } else { "https" };
                format!("{scheme}://192.0.2.10/{index}.crt")
            })
            .collect();
        let mut listed: Vec<&str> = vec!["ldap:///CN=Test%20Root,CN=AIA", &long];
        listed.extend(tried.iter().map(String::as_str));
        let leaf: rcgen::Certificate =
            leaf_signed_by(&root, vec![aia("http://192.0.2.10/ocsp", &listed)]);
        assert_eq!(
            ca_issuers_urls(leaf.der()).expect("urls"),
            tried[..MAX_CA_ISSUERS_URLS].to_vec()
        );
    }

    #[test]
    fn the_issuer_cache_holds_off_failures_and_serves_only_a_signer() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root");
        let other: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root");
        let leaf: rcgen::Certificate = leaf_signed_by(&root, Vec::new());
        let start: Instant = Instant::now();
        let mut cache: HashMap<String, CachedIssuer> = HashMap::new();

        record_in(
            &mut cache,
            "u",
            Downloaded::Unreachable("returned 404".to_string()),
            start,
        );
        assert_eq!(
            lookup_in(&cache, "u", leaf.der(), start + Duration::from_secs(60)),
            CacheLookup::HeldOff("returned 404".to_string())
        );
        assert_eq!(
            lookup_in(&cache, "u", leaf.der(), start + ISSUER_RETRY_AFTER),
            CacheLookup::Miss
        );

        record_in(
            &mut cache,
            "u",
            Downloaded::Issuer(root.der().to_vec()),
            start,
        );
        assert_eq!(
            lookup_in(&cache, "u", leaf.der(), start),
            CacheLookup::Issuer(root.der().to_vec())
        );
        assert_eq!(
            lookup_in(&cache, "u", leaf.der(), start + ISSUER_CACHE_TTL),
            CacheLookup::Miss,
            "an issuer is downloaded again once its cache time is up"
        );
        record_in(
            &mut cache,
            "u",
            Downloaded::Unreachable("timed out".to_string()),
            start,
        );
        assert_eq!(
            lookup_in(&cache, "u", leaf.der(), start),
            CacheLookup::Issuer(root.der().to_vec()),
            "a failure does not erase a fresh issuer"
        );

        record_in(
            &mut cache,
            "v",
            Downloaded::Issuer(other.der().to_vec()),
            start,
        );
        assert_eq!(
            lookup_in(&cache, "v", leaf.der(), start),
            CacheLookup::Miss,
            "an issuer of another leaf is downloaded again at once"
        );
    }

    // A CA renewed its key under the same URL, which now serves the new
    // certificate: a leaf of the previous key that finds no issuer there
    // is held off, by leaf, and the leaves of the new key keep the
    // cached issuer.
    #[test]
    fn a_leaf_the_cached_issuer_did_not_sign_is_held_off_alone() {
        let renewed: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root");
        let previous: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root");
        let new_leaf: rcgen::Certificate = leaf_signed_by(&renewed, Vec::new());
        let old_leaf: rcgen::Certificate = leaf_signed_by(&previous, Vec::new());
        let other_old_leaf: rcgen::Certificate = leaf_signed_by(&previous, Vec::new());
        let start: Instant = Instant::now();
        let mut cache: HashMap<String, CachedIssuer> = HashMap::new();
        record_in(
            &mut cache,
            "u",
            Downloaded::Issuer(renewed.der().to_vec()),
            start,
        );
        assert_eq!(
            lookup_in(&cache, "u", old_leaf.der(), start),
            CacheLookup::Miss
        );

        record_in(
            &mut cache,
            "u",
            Downloaded::NotTheIssuerOf(LeafFingerprint::of_der(old_leaf.der())),
            start,
        );
        let later: Instant = start + Duration::from_secs(60);
        assert_eq!(
            lookup_in(&cache, "u", old_leaf.der(), later),
            CacheLookup::HeldOff(NOT_THE_ISSUER.to_string())
        );
        assert_eq!(
            lookup_in(&cache, "u", new_leaf.der(), later),
            CacheLookup::Issuer(renewed.der().to_vec())
        );
        assert_eq!(
            lookup_in(&cache, "u", other_old_leaf.der(), later),
            CacheLookup::Miss,
            "another leaf is not held off for this one"
        );
        assert_eq!(
            lookup_in(&cache, "u", old_leaf.der(), start + ISSUER_RETRY_AFTER),
            CacheLookup::Miss
        );
    }

    #[test]
    fn the_issuer_cache_is_bounded_and_forgets_old_entries() {
        let start: Instant = Instant::now();
        let mut cache: HashMap<String, CachedIssuer> = HashMap::new();
        let failed = || Downloaded::Unreachable("x".to_string());
        for index in 0..ISSUER_CACHE_CAPACITY {
            let at: Instant = start + Duration::from_secs(index as u64);
            record_in(&mut cache, &format!("u{index}"), failed(), at);
        }
        assert_eq!(cache.len(), ISSUER_CACHE_CAPACITY);
        let next: Instant = start + Duration::from_secs(ISSUER_CACHE_CAPACITY as u64);
        record_in(&mut cache, "newest", failed(), next);
        assert_eq!(cache.len(), ISSUER_CACHE_CAPACITY);
        assert!(!cache.contains_key("u0"), "the oldest entry went");
        assert!(cache.contains_key("newest"));

        record_in(&mut cache, "later", failed(), next + ISSUER_RETRY_AFTER);
        assert_eq!(
            cache.len(),
            1,
            "entries with nothing left inside its time are dropped"
        );
    }

    /// A local HTTP server: `GET /issuer.crt` answers `issuer_der`,
    /// `POST /ocsp` keeps the request body and answers what
    /// [`Responder::answer`] last set, [`SUCCESSFUL_OCSP_RESPONSE`] at
    /// first, anything else a 404. Every request line is recorded.
    struct Responder {
        base: String,
        requests: Arc<Mutex<Vec<String>>>,
        ocsp_bodies: Arc<Mutex<Vec<Vec<u8>>>>,
        ocsp_answer: Arc<Mutex<Vec<u8>>>,
    }

    impl Responder {
        fn count(&self, request_line: &str) -> usize {
            self.requests
                .lock()
                .expect("requests")
                .iter()
                .filter(|line| line.as_str() == request_line)
                .count()
        }

        fn answer(&self, response: Vec<u8>) {
            *self.ocsp_answer.lock().expect("answer") = response;
        }

        /// Answer what `issuer`'s own responder says of `leaf` now.
        fn answer_for(
            &self,
            leaf: &rcgen::Certificate,
            issuer: &CertifiedIssuer<'static, KeyPair>,
            revoked: bool,
        ) {
            self.answer(issuer_signed_response_at(
                leaf.der(),
                issuer.der(),
                issuer.key(),
                SystemTime::now(),
                revoked,
            ));
        }
    }

    async fn responder(issuer_der: Vec<u8>) -> Responder {
        let listener: TcpListener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test setup: bind");
        let base: String = format!("http://{}", listener.local_addr().expect("address"));
        let requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let ocsp_bodies: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let ocsp_answer: Arc<Mutex<Vec<u8>>> =
            Arc::new(Mutex::new(SUCCESSFUL_OCSP_RESPONSE.to_vec()));
        let (lines, bodies, answer) = (requests.clone(), ocsp_bodies.clone(), ocsp_answer.clone());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request: Vec<u8> = Vec::new();
                let mut buffer: [u8; 4096] = [0; 4096];
                let mut complete: Option<(usize, usize)> = None;
                while complete.is_none() {
                    let read: usize = stream.read(&mut buffer).await.unwrap_or(0);
                    if read == 0 {
                        break;
                    }
                    request.extend_from_slice(&buffer[..read]);
                    if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head: String =
                            String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
                        let body_len: usize = head
                            .lines()
                            .find_map(|line| line.strip_prefix("content-length:"))
                            .and_then(|value| value.trim().parse().ok())
                            .unwrap_or(0);
                        if request.len() >= end + 4 + body_len {
                            complete = Some((end + 4, body_len));
                        }
                    }
                }
                let Some((head_end, body_len)) = complete else {
                    continue;
                };
                let line: String = String::from_utf8_lossy(&request)
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .rsplit_once(' ')
                    .map(|(method_and_path, _)| method_and_path.to_owned())
                    .unwrap_or_default();
                lines.lock().expect("requests").push(line.clone());
                let (status, content_type, body): (&str, &str, Vec<u8>) = match line.as_str() {
                    "GET /issuer.crt" => ("200 OK", "application/pkix-cert", issuer_der.clone()),
                    "POST /ocsp" => {
                        bodies
                            .lock()
                            .expect("bodies")
                            .push(request[head_end..head_end + body_len].to_vec());
                        (
                            "200 OK",
                            "application/ocsp-response",
                            answer.lock().expect("answer").clone(),
                        )
                    }
                    _ => ("404 Not Found", "text/plain", Vec::new()),
                };
                let head: String = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(&[head.as_bytes(), &body].concat()).await;
            }
        });
        Responder {
            base,
            requests,
            ocsp_bodies,
            ocsp_answer,
        }
    }

    // The case of an AD CS root signing leaves directly: the stored PEM
    // is the leaf alone, and the issuer comes from the caIssuers URL,
    // once, then from the cache.
    #[tokio::test]
    async fn a_leaf_without_its_issuer_staples_through_its_ca_issuers_url() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let server: Responder = responder(root.der().to_vec()).await;
        let ocsp_url: String = format!("{}/ocsp", server.base);
        let leaf: rcgen::Certificate = leaf_signed_by(
            &root,
            vec![aia(&ocsp_url, &[&format!("{}/issuer.crt", server.base)])],
        );
        server.answer_for(&leaf, &root, false);
        let cert_pem: String = leaf.pem();
        assert_eq!(
            extract_ocsp_responder_url(&cert_pem).as_deref(),
            Some(ocsp_url.as_str())
        );

        for _ in 0..2 {
            let staple: Staple = fetch_ocsp_response(&cert_pem, None, &ocsp_url)
                .await
                .expect("the issuer resolves through caIssuers");
            assert_eq!(staple.der, *server.ocsp_answer.lock().expect("answer"));
            assert_eq!(staple.verified.status, CertStatus::Good);
        }
        assert_eq!(
            server.count("GET /issuer.crt"),
            1,
            "the second fetch reuses the downloaded issuer"
        );

        let (_, parsed_root) =
            x509_parser::parse_x509_certificate(root.der()).expect("root parses");
        let root_key_hash = aws_lc_rs::digest::digest(
            &aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY,
            parsed_root.public_key().subject_public_key.as_ref(),
        );
        let bodies: Vec<Vec<u8>> = server.ocsp_bodies.lock().expect("bodies").clone();
        assert_eq!(bodies.len(), 2);
        for body in bodies {
            assert!(
                body.windows(root_key_hash.as_ref().len())
                    .any(|window| window == root_key_hash.as_ref()),
                "the CertID names the root's key"
            );
        }
    }

    // An AD CS root that signs leaves directly and publishes itself over
    // LDAP only: the issuer stored with the certificate is the only one
    // there is, and it must still have signed the leaf.
    #[tokio::test]
    async fn the_issuer_stored_with_the_certificate_staples_without_an_http_ca_issuers_url() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let lookalike: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let server: Responder = responder(Vec::new()).await;
        let ocsp_url: String = format!("{}/ocsp", server.base);
        let leaf: rcgen::Certificate = leaf_signed_by(
            &root,
            vec![aia(&ocsp_url, &["ldap:///CN=Test%20Root%20Only,CN=AIA"])],
        );
        server.answer_for(&leaf, &root, false);

        let staple: Staple = fetch_ocsp_response(&leaf.pem(), Some(&root.pem()), &ocsp_url)
            .await
            .expect("the stored issuer is the leaf's");
        assert_eq!(staple.verified.status, CertStatus::Good);
        assert_eq!(server.count("GET /issuer.crt"), 0);

        // The column holds one certificate: a second one is not read.
        let behind_another: String = format!("{}{}", lookalike.pem(), root.pem());
        fetch_ocsp_response(&leaf.pem(), Some(&behind_another), &ocsp_url)
            .await
            .expect_err("only the first stored certificate is read");

        let error: String = fetch_ocsp_response(&leaf.pem(), Some(&lookalike.pem()), &ocsp_url)
            .await
            .expect_err("a stored issuer that did not sign the leaf is no issuer");
        assert!(
            error.contains("the issuer stored with the certificate is not its issuer"),
            "{error}"
        );
        assert!(error.contains("no http(s) caIssuers URL"), "{error}");
    }

    #[tokio::test]
    async fn a_response_that_does_not_verify_is_not_stapled() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let stranger: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let server: Responder = responder(Vec::new()).await;
        let ocsp_url: String = format!("{}/ocsp", server.base);
        let leaf: rcgen::Certificate = leaf_signed_by(&root, vec![aia(&ocsp_url, &[])]);
        let stored: String = root.pem();

        let unsigned: String = fetch_ocsp_response(&leaf.pem(), Some(&stored), &ocsp_url)
            .await
            .expect_err("a bare successful status is no response");
        assert!(unsigned.contains("OCSP response refused"), "{unsigned}");

        server.answer(issuer_signed_response_at(
            leaf.der(),
            root.der(),
            stranger.key(),
            SystemTime::now(),
            false,
        ));
        let forged: String = fetch_ocsp_response(&leaf.pem(), Some(&stored), &ocsp_url)
            .await
            .expect_err("a response another key signed is refused");
        assert!(forged.contains("OCSP response refused"), "{forged}");
        assert!(matches!(
            fetch_staple(&[StoredCertificate {
                cert_pem: &leaf.pem(),
                issuer_pem: Some(&stored),
            }])
            .await,
            FetchOutcome::Failed(reason) if reason.contains("OCSP response refused")
        ));
    }

    #[tokio::test]
    async fn a_revoked_answer_is_stapled_as_revoked() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let server: Responder = responder(Vec::new()).await;
        let ocsp_url: String = format!("{}/ocsp", server.base);
        let leaf: rcgen::Certificate = leaf_signed_by(&root, vec![aia(&ocsp_url, &[])]);
        server.answer_for(&leaf, &root, true);
        let FetchOutcome::Revoked(staple) = fetch_staple(&[StoredCertificate {
            cert_pem: &leaf.pem(),
            issuer_pem: Some(&root.pem()),
        }])
        .await
        else {
            panic!("a revoked answer is still a verified one");
        };
        assert_eq!(staple.verified.status, CertStatus::Revoked);
    }

    #[tokio::test]
    async fn a_certificate_naming_no_responder_has_nothing_to_fetch() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let leaf: rcgen::Certificate = leaf_signed_by(&root, Vec::new());
        assert_eq!(
            fetch_staple(&[StoredCertificate {
                cert_pem: &leaf.pem(),
                issuer_pem: Some(&root.pem()),
            }])
            .await,
            FetchOutcome::NoResponder
        );
    }

    // The same leaf stored twice, once bare and once with the issuer an
    // AD CS root that signs leaves directly needs: whichever row comes
    // first, the issuer on file with the other is found.
    #[tokio::test]
    async fn an_issuer_stored_with_another_copy_of_the_leaf_is_found() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let other: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let server: Responder = responder(Vec::new()).await;
        let ocsp_url: String = format!("{}/ocsp", server.base);
        let leaf: rcgen::Certificate = leaf_signed_by(&root, vec![aia(&ocsp_url, &[])]);
        server.answer_for(&leaf, &root, false);
        let (leaf_pem, root_pem) = (leaf.pem(), root.pem());
        let bare = StoredCertificate {
            cert_pem: &leaf_pem,
            issuer_pem: None,
        };
        let with_issuer = StoredCertificate {
            cert_pem: &leaf_pem,
            issuer_pem: Some(&root_pem),
        };
        let another_leaf: rcgen::Certificate = leaf_signed_by(&other, Vec::new());
        let (another_pem, other_pem) = (another_leaf.pem(), other.pem());
        let not_a_copy = StoredCertificate {
            cert_pem: &another_pem,
            issuer_pem: Some(&other_pem),
        };

        assert!(matches!(
            fetch_staple(&[bare]).await,
            FetchOutcome::Failed(reason) if reason.contains("no issuer certificate")
        ));
        for copies in [[bare, with_issuer], [with_issuer, bare]] {
            assert!(matches!(fetch_staple(&copies).await, FetchOutcome::Good(_)));
        }
        assert!(
            matches!(
                fetch_staple(&[bare, not_a_copy]).await,
                FetchOutcome::Failed(_)
            ),
            "a row holding another leaf lends it nothing"
        );
    }

    // The resolver reads a bundle leniently and serves a leaf whose chain
    // holds a block that does not decode; a fetch passes such a copy
    // over wherever it sits, first included, and staples from the others.
    #[tokio::test]
    async fn a_copy_that_does_not_decode_is_passed_over_wherever_it_sits() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let server: Responder = responder(Vec::new()).await;
        let ocsp_url: String = format!("{}/ocsp", server.base);
        let leaf: rcgen::Certificate = leaf_signed_by(&root, vec![aia(&ocsp_url, &[])]);
        server.answer_for(&leaf, &root, false);
        let (leaf_pem, root_pem) = (leaf.pem(), root.pem());
        let broken_pem: String =
            format!("{leaf_pem}-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n");
        let broken = StoredCertificate {
            cert_pem: &broken_pem,
            issuer_pem: Some(&root_pem),
        };
        let with_issuer = StoredCertificate {
            cert_pem: &leaf_pem,
            issuer_pem: Some(&root_pem),
        };

        assert!(matches!(
            fetch_staple(&[broken]).await,
            FetchOutcome::Failed(reason) if reason.contains("parse certificate PEM")
        ));
        for copies in [[broken, with_issuer], [with_issuer, broken]] {
            assert!(matches!(fetch_staple(&copies).await, FetchOutcome::Good(_)));
        }
    }

    // A CA that renewed its key under the same URL: the cached issuer no
    // longer signs the new leaf, and the new one is downloaded at once.
    #[tokio::test]
    async fn a_cached_issuer_that_does_not_sign_the_leaf_is_downloaded_again() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let previous: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let server: Responder = responder(root.der().to_vec()).await;
        let ca_issuers: String = format!("{}/issuer.crt", server.base);
        cache_record(
            &ca_issuers,
            Downloaded::Issuer(previous.der().to_vec()),
            Instant::now(),
        );
        let ocsp_url: String = format!("{}/ocsp", server.base);
        let leaf: rcgen::Certificate = leaf_signed_by(&root, vec![aia(&ocsp_url, &[&ca_issuers])]);
        server.answer_for(&leaf, &root, false);

        fetch_ocsp_response(&leaf.pem(), None, &ocsp_url)
            .await
            .expect("the renewed issuer is downloaded");
        assert_eq!(server.count("GET /issuer.crt"), 1);
        assert_eq!(
            cache_lookup(&ca_issuers, leaf.der(), Instant::now()),
            CacheLookup::Issuer(root.der().to_vec()),
            "the cache now holds the renewed issuer"
        );
    }

    #[tokio::test]
    async fn a_ca_issuers_certificate_that_did_not_sign_the_leaf_is_refused_and_held_off() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let lookalike: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let server: Responder = responder(lookalike.der().to_vec()).await;
        let ocsp_url: String = format!("{}/ocsp", server.base);
        let leaf: rcgen::Certificate = leaf_signed_by(
            &root,
            vec![aia(&ocsp_url, &[&format!("{}/issuer.crt", server.base)])],
        );
        let first: String = fetch_ocsp_response(&leaf.pem(), None, &ocsp_url)
            .await
            .expect_err("a certificate that did not sign the leaf is no issuer");
        assert!(first.contains(NOT_THE_ISSUER), "{first}");
        let second: String = fetch_ocsp_response(&leaf.pem(), None, &ocsp_url)
            .await
            .expect_err("still no issuer");
        assert_eq!(
            second, first,
            "a held-off URL reads as the failure it gave, so it is not news"
        );
        assert_eq!(
            server.count("GET /issuer.crt"),
            1,
            "a refused URL is not downloaded again while it is held off"
        );
        assert!(server.ocsp_bodies.lock().expect("bodies").is_empty());
    }

    #[tokio::test]
    async fn only_the_capped_number_of_ca_issuers_urls_are_downloaded() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let server: Responder = responder(root.der().to_vec()).await;
        let ocsp_url: String = format!("{}/ocsp", server.base);
        let missing: Vec<String> = (0..MAX_CA_ISSUERS_URLS + 3)
            .map(|index| format!("{}/missing{index}.crt", server.base))
            .collect();
        let missing_refs: Vec<&str> = missing.iter().map(String::as_str).collect();
        let leaf: rcgen::Certificate = leaf_signed_by(&root, vec![aia(&ocsp_url, &missing_refs)]);
        let error: String = fetch_ocsp_response(&leaf.pem(), None, &ocsp_url)
            .await
            .expect_err("no URL serves the issuer");
        assert!(error.contains("returned 404"), "{error}");
        let downloads: usize = server
            .requests
            .lock()
            .expect("requests")
            .iter()
            .filter(|line| line.starts_with("GET /missing"))
            .count();
        assert_eq!(downloads, MAX_CA_ISSUERS_URLS);
    }

    #[tokio::test]
    async fn a_leaf_without_issuer_or_ca_issuers_url_names_both_missing() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let leaf: rcgen::Certificate = leaf_signed_by(&root, Vec::new());
        let error: String = fetch_ocsp_response(&leaf.pem(), None, "http://192.0.2.10/ocsp")
            .await
            .expect_err("nothing to build the request from");
        assert!(
            error.contains("no issuer certificate in the chain"),
            "{error}"
        );
        assert!(error.contains("no http(s) caIssuers URL"), "{error}");
        assert!(
            !error.contains("issuer stored"),
            "no stored issuer to blame: {error}"
        );
    }

    fn staple(this_update: SystemTime, next_update: Option<SystemTime>) -> Staple {
        Staple {
            der: Vec::new(),
            verified: VerifiedResponse {
                status: CertStatus::Good,
                this_update,
                next_update,
                signer_not_after: None,
            },
        }
    }

    #[test]
    fn a_response_without_next_update_is_refused_past_its_lifetime() {
        let root: CertifiedIssuer<'static, KeyPair> = root_ca("Test Root Only");
        let leaf: rcgen::Certificate = leaf_signed_by(&root, Vec::new());
        let now: SystemTime = SystemTime::now();
        let answered_at = |this_update: SystemTime| -> Vec<u8> {
            issuer_signed_good_response(leaf.der(), root.der(), root.key(), this_update, None)
        };

        let within: Vec<u8> = answered_at(now - LIFETIME_WITHOUT_NEXT_UPDATE / 2);
        let staple: Staple =
            accept_response(&within, leaf.der(), root.der(), now).expect("still within");
        assert_eq!(staple.verified.next_update, None);

        let past: Vec<u8> =
            answered_at(now - LIFETIME_WITHOUT_NEXT_UPDATE - Duration::from_secs(60));
        let error: String = accept_response(&past, leaf.der(), root.der(), now)
            .expect_err("a response past its lifetime is not stapled");
        assert!(error.contains("no nextUpdate"), "{error}");
    }

    #[test]
    fn a_staple_is_refreshed_halfway_and_expires_at_its_next_update() {
        let this_update: SystemTime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let day: Duration = Duration::from_secs(24 * 60 * 60);
        let with_next: Staple = staple(this_update, Some(this_update + 4 * day));
        assert_eq!(with_next.expires_at(), this_update + 4 * day);
        assert_eq!(with_next.refresh_at(), this_update + 2 * day);

        let without_next: Staple = staple(this_update, None);
        assert_eq!(
            without_next.expires_at(),
            this_update + LIFETIME_WITHOUT_NEXT_UPDATE
        );
        assert_eq!(
            without_next.refresh_at(),
            this_update + LIFETIME_WITHOUT_NEXT_UPDATE / 2
        );
    }

    fn leaf_named(name: &str) -> LeafFingerprint {
        LeafFingerprint::of_der(name.as_bytes())
    }

    const HOUR: Duration = Duration::from_secs(60 * 60);

    /// A fresh good staple at `now`, valid a day.
    fn fresh(now: SystemTime) -> FetchOutcome {
        FetchOutcome::Good(staple(now - HOUR, Some(now + 23 * HOUR)))
    }

    #[test]
    fn a_pass_fetches_only_what_is_due() {
        let start: SystemTime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let (stapled, new) = (leaf_named("stapled"), leaf_named("new"));
        let mut schedule: StapleSchedule = StapleSchedule::new();
        assert_eq!(
            schedule.plan([(stapled, false)], start).fetch,
            vec![stapled]
        );
        schedule.record(stapled, fresh(start), start);

        let later: SystemTime = start + HOUR;
        let pass: Pass = schedule.plan([(stapled, true), (new, false)], later);
        assert_eq!(pass.fetch, vec![new], "a staple not halfway is not fetched");
        assert!(pass.withdraw.is_empty());

        let refresh_at: SystemTime = staple(start - HOUR, Some(start + 23 * HOUR)).refresh_at();
        assert_eq!(
            schedule.plan([(stapled, true)], refresh_at).fetch,
            vec![stapled],
            "halfway through its validity, it is"
        );
        assert_eq!(
            schedule.wait(refresh_at - 2 * MIN_WAKE_INTERVAL),
            2 * MIN_WAKE_INTERVAL,
            "the loop wakes for it"
        );
    }

    // The audit's race: a pass forgets a stapled certificate whose route
    // was removed, the route comes back before the reload, which carries
    // the staple over. The schedule no longer knows how old it is, so it
    // goes at once, whatever the fetch then gives.
    #[test]
    fn a_staple_the_schedule_let_go_is_withdrawn_when_seen_again() {
        let now: SystemTime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let leaf: LeafFingerprint = leaf_named("leaf");
        let mut schedule: StapleSchedule = StapleSchedule::new();
        schedule.plan([(leaf, false)], now);
        schedule.record(leaf, fresh(now), now);
        assert_eq!(schedule.plan(std::iter::empty(), now), Pass::default());

        let later: SystemTime = now + MIN_WAKE_INTERVAL;
        let pass: Pass = schedule.plan([(leaf, true)], later);
        assert_eq!(pass.withdraw, vec![leaf]);
        assert_eq!(pass.fetch, vec![leaf]);
        schedule.record(leaf, FetchOutcome::Failed("timed out".to_string()), later);
        assert_eq!(
            schedule.plan([(leaf, false)], later),
            Pass::default(),
            "withdrawn, the retry not due yet"
        );
    }

    // A certificate the schedule first meets on a failed store read (the
    // first pass at boot) is looked for again UNFETCHABLE_RECHECK later:
    // fetched once a read finds its row, reported once a read finds none.
    #[test]
    fn a_certificate_first_met_on_a_failed_read_is_looked_for_shortly() {
        let now: SystemTime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let (found, missing) = (leaf_named("found"), leaf_named("missing"));
        let mut schedule: StapleSchedule = StapleSchedule::new();
        schedule.rows_unreadable([found, missing], now);
        assert_eq!(schedule.wait(now), UNFETCHABLE_RECHECK);
        let later: SystemTime = now + UNFETCHABLE_RECHECK;
        assert_eq!(schedule.set_unfetchable([missing], later), vec![missing]);
        assert_eq!(
            schedule
                .plan([(found, false), (missing, false)], later)
                .fetch,
            vec![found]
        );
    }

    // A store read that fails is a look for the row too: the next one
    // comes UNFETCHABLE_RECHECK later, not at the loop's floor.
    #[test]
    fn a_failed_store_read_puts_off_the_next_look_for_a_row() {
        let now: SystemTime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let (rowless, fetched) = (leaf_named("rowless"), leaf_named("fetched"));
        let mut schedule: StapleSchedule = StapleSchedule::new();
        schedule.plan([(fetched, false)], now);
        schedule.record(fetched, fresh(now), now);
        schedule.set_unfetchable([rowless], now);
        let due: SystemTime = now + UNFETCHABLE_RECHECK;
        assert_eq!(
            schedule.wait(due),
            MIN_WAKE_INTERVAL,
            "test setup: the look is due"
        );
        schedule.rows_unreadable(std::iter::empty(), due);
        assert_eq!(schedule.wait(due), UNFETCHABLE_RECHECK);
        assert!(
            schedule.set_unfetchable([rowless], due).is_empty(),
            "still the same loss, not a new one"
        );
    }

    // A certificate whose row is gone for hours (a reload failing) is not
    // fetched, and woken for only to look for its row; when its row comes
    // back it is fetched at the next pass, not at the end of a backoff it
    // built up.
    #[test]
    fn a_certificate_whose_row_comes_back_is_fetched_at_the_next_pass() {
        let now: SystemTime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let leaf: LeafFingerprint = leaf_named("leaf");
        let mut schedule: StapleSchedule = StapleSchedule::new();
        for _ in 0..8 {
            schedule.plan([(leaf, false)], now);
            schedule.record(leaf, FetchOutcome::Failed("timed out".to_string()), now);
        }
        assert!(schedule.wait(now) > 2 * HOUR, "test setup: a long backoff");

        assert_eq!(schedule.set_unfetchable([leaf], now), vec![leaf]);
        assert!(schedule.plan([(leaf, false)], now).fetch.is_empty());
        let hours_later: SystemTime = now + 5 * HOUR;
        assert!(
            schedule.set_unfetchable([leaf], hours_later).is_empty(),
            "lost once, warned once"
        );
        assert!(schedule.plan([(leaf, false)], hours_later).fetch.is_empty());
        assert_eq!(
            schedule.wait(hours_later),
            UNFETCHABLE_RECHECK,
            "a look at the store for its row, not the backoff"
        );

        let back: SystemTime = hours_later + MIN_WAKE_INTERVAL;
        assert!(schedule
            .set_unfetchable(std::iter::empty(), back)
            .is_empty());
        assert_eq!(schedule.plan([(leaf, false)], back).fetch, vec![leaf]);
    }

    // A stapled certificate that loses its row keeps its withdrawal time,
    // and the loop wakes for that alone.
    #[test]
    fn a_staple_without_a_row_is_withdrawn_on_time() {
        let now: SystemTime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let leaf: LeafFingerprint = leaf_named("leaf");
        let mut schedule: StapleSchedule = StapleSchedule::new();
        schedule.plan([(leaf, false)], now);
        schedule.record(leaf, fresh(now), now);
        let expiry: SystemTime = now + 23 * HOUR;
        let past_refresh: SystemTime = expiry - 2 * HOUR;
        schedule.set_unfetchable([leaf], past_refresh);
        let pass: Pass = schedule.plan([(leaf, true)], past_refresh);
        assert!(pass.fetch.is_empty() && pass.withdraw.is_empty());
        assert_eq!(
            schedule.wait(past_refresh),
            UNFETCHABLE_RECHECK,
            "a look at the store for its row, not the refresh due already"
        );
        let looked_again: SystemTime = past_refresh + UNFETCHABLE_RECHECK;
        assert!(schedule.set_unfetchable([leaf], looked_again).is_empty());
        assert!(schedule.plan([(leaf, true)], looked_again).fetch.is_empty());
        assert_eq!(schedule.plan([(leaf, true)], expiry).withdraw, vec![leaf]);
    }

    #[test]
    fn the_next_withdrawal_is_that_of_the_earliest_staple_served() {
        let now: SystemTime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let (early, late) = (leaf_named("early"), leaf_named("late"));
        let mut schedule: StapleSchedule = StapleSchedule::new();
        assert_eq!(schedule.next_withdrawal(), None);
        schedule.plan([(early, false), (late, false)], now);
        schedule.record(early, fresh(now), now);
        schedule.record(
            late,
            FetchOutcome::Good(staple(now, Some(now + 47 * HOUR))),
            now,
        );
        let early_withdrawal: SystemTime = now + 23 * HOUR - WITHDRAW_LEAD;
        assert_eq!(schedule.next_withdrawal(), Some(early_withdrawal));
        assert_eq!(schedule.withdraw_expiring(early_withdrawal), vec![early]);
        assert_eq!(
            schedule.next_withdrawal(),
            Some(now + 47 * HOUR - WITHDRAW_LEAD)
        );
    }

    // Withdrawn between two fetches of a pass, which no plan saw: the
    // next pass comes as soon as the loop may wake, and fetches it.
    #[test]
    fn a_staple_withdrawn_between_passes_is_fetched_at_the_next_wake() {
        let now: SystemTime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let leaf: LeafFingerprint = leaf_named("leaf");
        let mut schedule: StapleSchedule = StapleSchedule::new();
        schedule.plan([(leaf, false)], now);
        schedule.record(leaf, fresh(now), now);
        let expiry: SystemTime = now + 23 * HOUR;
        assert_eq!(schedule.withdraw_expiring(expiry), vec![leaf]);
        assert_eq!(schedule.wait(expiry), MIN_WAKE_INTERVAL);
        assert_eq!(
            schedule
                .plan([(leaf, false)], expiry + MIN_WAKE_INTERVAL)
                .fetch,
            vec![leaf]
        );
    }

    #[test]
    fn a_staple_a_reload_dropped_is_fetched_again_at_once() {
        let now: SystemTime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let leaf: LeafFingerprint = leaf_named("leaf");
        let mut schedule: StapleSchedule = StapleSchedule::new();
        schedule.plan([(leaf, false)], now);
        schedule.record(leaf, fresh(now), now);
        assert!(schedule.plan([(leaf, true)], now).fetch.is_empty());
        assert_eq!(schedule.plan([(leaf, false)], now).fetch, vec![leaf]);
    }

    #[test]
    fn a_certificate_without_a_staple_is_retried_on_a_doubling_backoff() {
        let start: SystemTime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let leaf: LeafFingerprint = leaf_named("leaf");
        let mut schedule: StapleSchedule = StapleSchedule::new();
        let mut now: SystemTime = start;
        let mut delays: Vec<Duration> = Vec::new();
        for _ in 0..16 {
            assert_eq!(schedule.plan([(leaf, false)], now).fetch, vec![leaf]);
            schedule.record(leaf, FetchOutcome::Failed("timed out".into()), now);
            let delay: Duration = schedule.wait(now);
            assert!(
                schedule
                    .plan([(leaf, false)], now + delay - Duration::from_secs(1))
                    .fetch
                    .is_empty(),
                "not before its retry"
            );
            delays.push(delay);
            now += delay;
        }
        assert_eq!(delays[0], MIN_WAKE_INTERVAL);
        assert_eq!(delays[1], 2 * MIN_WAKE_INTERVAL);
        assert!(delays.windows(2).all(|pair| pair[1] >= pair[0]));
        assert_eq!(delays.last(), Some(&REFRESH_PERIOD));
    }

    #[test]
    fn a_certificate_without_a_responder_is_looked_at_again_after_the_period() {
        let now: SystemTime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let leaf: LeafFingerprint = leaf_named("leaf");
        let mut schedule: StapleSchedule = StapleSchedule::new();
        schedule.plan([(leaf, false)], now);
        assert_eq!(
            schedule.record(leaf, FetchOutcome::NoResponder, now),
            Recorded::NoResponder
        );
        assert!(schedule.plan([(leaf, false)], now + HOUR).fetch.is_empty());
        assert_eq!(schedule.wait(now), REFRESH_PERIOD);
    }

    #[test]
    fn a_response_older_than_the_one_served_is_not_stapled() {
        let now: SystemTime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let leaf: LeafFingerprint = leaf_named("leaf");
        let mut schedule: StapleSchedule = StapleSchedule::new();
        schedule.plan([(leaf, false)], now);
        let revoked: Staple = Staple {
            der: vec![0x01],
            verified: VerifiedResponse {
                status: CertStatus::Revoked,
                this_update: now - HOUR,
                next_update: Some(now + 23 * HOUR),
                signer_not_after: None,
            },
        };
        assert_eq!(
            schedule.record(leaf, FetchOutcome::Revoked(revoked), now),
            Recorded::Staple {
                der: vec![0x01],
                status: CertStatus::Revoked
            }
        );

        let replayed: Staple = staple(now - 2 * HOUR, Some(now + 22 * HOUR));
        let recorded: Recorded = schedule.record(leaf, FetchOutcome::Good(replayed), now);
        assert!(
            matches!(&recorded, Recorded::Failed { reason, .. } if reason.contains("older")),
            "{recorded:?}"
        );
        let as_new: Staple = staple(now - HOUR, Some(now + 23 * HOUR));
        assert!(matches!(
            schedule.record(leaf, FetchOutcome::Good(as_new), now),
            Recorded::Staple { .. }
        ));
    }

    #[test]
    fn a_response_expiring_before_a_later_look_is_not_stapled() {
        let now: SystemTime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let leaf: LeafFingerprint = leaf_named("leaf");
        let mut schedule: StapleSchedule = StapleSchedule::new();
        schedule.plan([(leaf, false)], now);
        let brief: Staple = staple(now - HOUR, Some(now + WITHDRAW_LEAD));
        assert!(matches!(
            schedule.record(leaf, FetchOutcome::Good(brief), now),
            Recorded::Failed { .. }
        ));
    }

    #[test]
    fn a_failure_is_warned_when_new_changed_or_repeated_past_the_rewarn_delay() {
        let start: SystemTime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let leaf: LeafFingerprint = leaf_named("leaf");
        let mut schedule: StapleSchedule = StapleSchedule::new();
        let mut warned = |reason: &str, at: SystemTime| -> bool {
            match schedule.record(leaf, FetchOutcome::Failed(reason.into()), at) {
                Recorded::Failed { warn, .. } => warn,
                other => panic!("a failure is recorded as one: {other:?}"),
            }
        };
        assert!(warned("timed out", start));
        assert!(!warned("timed out", start + FAILURE_REWARN_AFTER / 2));
        assert!(warned("returned 503", start), "another failure is news");
        assert!(
            warned("returned 503", start + FAILURE_REWARN_AFTER),
            "the same failure repeated past the rewarn delay is warned again"
        );
        assert!(
            !warned("returned 503", start + FAILURE_REWARN_AFTER),
            "and then not again"
        );
        schedule.record(leaf, fresh(start), start);
        let mut warned_after_staple = |at: SystemTime| -> bool {
            matches!(
                schedule.record(leaf, FetchOutcome::Failed("returned 503".into()), at),
                Recorded::Failed { warn: true, .. }
            )
        };
        assert!(warned_after_staple(start), "a staple in between resets it");
    }

    // The loop looks at the staples it serves at the start of each pass,
    // after waiting what the schedule says, and after each fetch. With a
    // responder failing on every fetch, each as slow as a fetch can be,
    // a staple is retried several times inside its validity and then
    // withdrawn before it expires, whatever that validity.
    #[test]
    fn a_staple_whose_responder_keeps_failing_is_retried_then_withdrawn_before_it_expires() {
        let start: SystemTime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let leaf: LeafFingerprint = leaf_named("leaf");
        for validity in [
            WITHDRAW_LEAD + MIN_WAKE_INTERVAL,
            10 * MIN_WAKE_INTERVAL,
            HOUR,
            24 * HOUR,
            7 * 24 * HOUR,
        ] {
            let expires_at: SystemTime = start + validity;
            let mut schedule: StapleSchedule = StapleSchedule::new();
            schedule.plan([(leaf, false)], start);
            assert!(matches!(
                schedule.record(
                    leaf,
                    FetchOutcome::Good(staple(start, Some(expires_at))),
                    start
                ),
                Recorded::Staple { .. }
            ));
            let mut now: SystemTime = start;
            let mut fetches: usize = 0;
            let withdrawn_at: SystemTime = loop {
                now += schedule.wait(now);
                let pass: Pass = schedule.plan([(leaf, true)], now);
                if !pass.withdraw.is_empty() {
                    break now;
                }
                assert!(now < expires_at);
                if pass.fetch.contains(&leaf) {
                    fetches += 1;
                    now += LONGEST_FETCH;
                    schedule.record(leaf, FetchOutcome::Failed("timed out".into()), now);
                    if !schedule.withdraw_expiring(now).is_empty() {
                        break now;
                    }
                }
            };
            assert!(
                withdrawn_at < expires_at,
                "{validity:?}: withdrawn at {withdrawn_at:?}, past {expires_at:?}"
            );
            if validity >= 10 * MIN_WAKE_INTERVAL {
                assert!(fetches >= 1, "{validity:?}: no retry");
            }
            if validity >= HOUR {
                assert!(fetches >= 3, "{validity:?}: {fetches} retries only");
            }
        }
    }
}
