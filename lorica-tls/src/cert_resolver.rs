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

//! SNI-based certificate resolver with hot-swap support.
//!
//! Implements rustls `ResolvesServerCert` to select the right certificate
//! based on the SNI hostname in the TLS ClientHello. Supports:
//!
//! - Exact domain matching (`example.com`)
//! - Wildcard matching (`*.example.com`)
//! - Multiple certificates per domain, sorted by expiration (longest-lived first)
//! - Atomic hot-swap via `arc-swap` - no downtime during certificate rotation
//! - A ClientHello without SNI, answered by the `iPAddress` SAN matching the
//!   local address the connection arrived on (see [`ResolvesServerCertByLocalIp`])

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use arc_swap::ArcSwap;
use log::warn;
use lorica_error::{Error, ErrorType, OrErr, Result};
// The `aws-lc-rs` provider's key loader, the one crypto stack of the
// workspace (`lorica-tls/Cargo.toml` says why that one).
use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig;
// v1.5.1 audit L-16 : `rustls-pemfile` (RUSTSEC-2025-0134,
// unmaintained) replaced by the `PemObject` trait from
// `rustls-pki-types`. Iterators yield only the section type they
// were called on, which collapses the previous "match Item variant"
// per-call pattern.
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::GeneralName;

use crate::load_first_private_key;

/// The identity of a certificate: the SHA-256 of its leaf's DER.
///
/// An OCSP response is about one certificate (its CertID names the
/// leaf's serial and issuer), so [`CertResolver::refresh_staples`] takes
/// staples by this identity rather than by a name. Two certificates may
/// share a name, and each must keep its own staple whatever name or
/// address it is reached by.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LeafFingerprint([u8; 32]);

impl LeafFingerprint {
    /// The fingerprint of the leaf whose DER encoding is `der`.
    pub fn of_der(der: &[u8]) -> LeafFingerprint {
        let mut out: [u8; 32] = [0; 32];
        out.copy_from_slice(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, der).as_ref());
        LeafFingerprint(out)
    }

    /// The fingerprint of the leaf of `cert_pem`, read as
    /// [`CertResolver::reload`] reads it (the first certificate block);
    /// `None` when the PEM holds no certificate.
    pub fn of_pem(cert_pem: &str) -> Option<LeafFingerprint> {
        parse_certs_from_pem(cert_pem)
            .ok()?
            .first()
            .map(|leaf: &CertificateDer<'static>| LeafFingerprint::of_der(leaf.as_ref()))
    }
}

/// Data needed to load a certificate into the resolver.
#[derive(Clone)]
pub struct CertData {
    /// Primary domain (e.g. "example.com" or "*.example.com").
    pub domain: String,
    /// Subject Alternative Name domains.
    pub san_domains: Vec<String>,
    /// PEM-encoded certificate chain.
    pub cert_pem: String,
    /// PEM-encoded private key.
    pub key_pem: String,
    /// Expiration timestamp (seconds since Unix epoch).
    pub not_after_epoch: i64,
    /// DER-encoded OCSP response for stapling (optional).
    pub ocsp_response: Option<Vec<u8>>,
}

/// A single certificate entry, sorted by expiration.
///
/// Every name and address of one certificate holds a clone of the same
/// entry, so its `key` is one `Arc` shared by all of them.
#[derive(Clone)]
struct CertEntry {
    key: Arc<CertifiedKey>,
    not_after_epoch: i64,
    /// Which certificate this is, for [`CertResolver::refresh_staples`].
    leaf: LeafFingerprint,
}

/// Inner state of the resolver, atomically swapped on reload.
struct CertResolverInner {
    /// Maps lowercase domain -> certs sorted by expiry (longest-lived first).
    certs: HashMap<String, Vec<CertEntry>>,
    /// Maps an address carried as an `iPAddress` SAN of a leaf, in the
    /// family the SAN is written in ([`ip_sans_of_leaf`]) -> certs
    /// sorted like `certs`. Read only for a ClientHello without SNI,
    /// never as a fallback for an SNI the domain map does not know.
    certs_by_ip: HashMap<IpAddr, Vec<CertEntry>>,
}

/// SNI-based certificate resolver with atomic hot-swap.
///
/// Thread-safe and lock-free on the read path (TLS handshake). The two
/// writers, [`Self::reload`] and [`Self::refresh_staples`], each build a
/// table from the current one and publish it with one `arc-swap`; they
/// take turns on a mutex, so neither publishes a table built from one
/// the other has replaced in the meantime.
pub struct CertResolver {
    inner: ArcSwap<CertResolverInner>,
    /// Held by a writer from the moment it reads the current table to
    /// the moment it publishes the next. Readers never take it.
    writing: Mutex<()>,
}

impl fmt::Debug for CertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inner = self.inner.load();
        f.debug_struct("CertResolver")
            .field("domains", &inner.certs.keys().collect::<Vec<_>>())
            .field("ips", &inner.certs_by_ip.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl Default for CertResolver {
    fn default() -> Self {
        Self::new()
    }
}

/// Outcome counts for one [`CertResolver::reload`] call.
///
/// Exposed so the caller (in `lorica`) can bump
/// `lorica_certificates_invalid_bundle_total{source="reload"}` per
/// skipped cert without `lorica-tls` having to depend on
/// `lorica-api`. `domains` is the count of distinct primary-domain
/// entries the swap published (SAN registrations re-use the same
/// `CertEntry` and don't add to this number). `skipped_domains`
/// carries the originating `domain` of every skipped row so the
/// caller can build a structured log without having to grep the
/// per-row WARN ; this also makes the partial-tolerance regression
/// test directly assert that the right domain was skipped instead
/// of inferring it from a count.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReloadStats {
    pub total: usize,
    pub skipped: usize,
    pub domains: usize,
    pub skipped_domains: Vec<String>,
}

impl CertResolver {
    /// Create an empty resolver.
    pub fn new() -> Self {
        Self {
            inner: ArcSwap::from_pointee(CertResolverInner {
                certs: HashMap::new(),
                certs_by_ip: HashMap::new(),
            }),
            writing: Mutex::new(()),
        }
    }

    /// The writers' turn. A writer that panicked left no half-built
    /// table behind (it publishes in one swap or not at all), so a
    /// poisoned lock is taken as is.
    fn write_turn(&self) -> MutexGuard<'_, ()> {
        self.writing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The staple each loaded certificate is served with, by leaf.
    fn served_staples(&self) -> HashMap<LeafFingerprint, Vec<u8>> {
        let current = self.inner.load();
        current
            .certs
            .values()
            .chain(current.certs_by_ip.values())
            .flatten()
            .filter_map(|entry: &CertEntry| Some((entry.leaf, entry.key.ocsp.clone()?)))
            .collect()
    }

    /// Atomically reload all certificates.
    ///
    /// Builds a new lookup table from the provided certificates and swaps it in.
    /// Existing TLS connections continue using their already-negotiated certificates.
    ///
    /// Per-cert build failures are logged and skipped rather than aborting the
    /// whole reload : a single misconfigured row in the database (truncated
    /// key, encoded-with-the-wrong-encryption-key blob, mismatched cert/key
    /// pair…) must not poison every other vhost on the resolver. The caller
    /// can detect a fully-empty result via [`Self::domain_count`] and the
    /// per-row skip count via the returned [`ReloadStats::skipped`] - the
    /// latter is what `lorica` feeds into the
    /// `lorica_certificates_invalid_bundle_total{source="reload"}`
    /// Prometheus counter.
    ///
    /// The IP index is derived from each leaf's own `iPAddress` SAN
    /// entries, never from [`CertData::san_domains`], so a certificate
    /// stored before the index existed is served by IP without a
    /// re-upload.
    ///
    /// A certificate whose [`CertData::ocsp_response`] is `None` keeps
    /// the staple it is served with, when the same leaf
    /// ([`LeafFingerprint`]) is loaded already: a reload for an unrelated
    /// change must not strip every staple until the OCSP refresh loop
    /// fetches them again. Withdrawing a staple is that loop's call
    /// ([`Self::refresh_staples`]).
    pub fn reload(&self, certs: Vec<CertData>) -> Result<ReloadStats> {
        let _writing = self.write_turn();
        let carried: HashMap<LeafFingerprint, Vec<u8>> = self.served_staples();
        let mut map: HashMap<String, Vec<CertEntry>> = HashMap::new();
        let mut by_ip: HashMap<IpAddr, Vec<CertEntry>> = HashMap::new();
        let total = certs.len();
        let mut skipped_domains: Vec<String> = Vec::new();

        for cert_data in certs {
            let mut certified_key = match build_certified_key(
                &cert_data.cert_pem,
                &cert_data.key_pem,
                cert_data.ocsp_response.clone(),
            ) {
                Ok(k) => k,
                Err(e) => {
                    warn!(
                        "cert resolver: skipping cert for domain {:?} ({} SAN) : {}",
                        cert_data.domain,
                        cert_data.san_domains.len(),
                        e
                    );
                    skipped_domains.push(cert_data.domain.clone());
                    continue;
                }
            };
            let ip_sans: Vec<IpAddr> = leaf_ip_sans(&certified_key.cert);
            let domain = cert_data.domain.to_lowercase();
            // `build_certified_key` refuses a PEM without a certificate.
            let leaf = LeafFingerprint::of_der(certified_key.cert[0].as_ref());
            if certified_key.ocsp.is_none() {
                certified_key.ocsp = carried.get(&leaf).cloned();
            }
            let entry = CertEntry {
                key: Arc::new(certified_key),
                not_after_epoch: cert_data.not_after_epoch,
                leaf,
            };

            // Register for primary domain
            map.entry(domain).or_default().push(entry.clone());

            // Register for each SAN domain
            for san in &cert_data.san_domains {
                let san_lower = san.to_lowercase();
                map.entry(san_lower).or_default().push(entry.clone());
            }

            for ip in ip_sans {
                by_ip.entry(ip).or_default().push(entry.clone());
            }
        }

        // Sort each domain's (and each address's) certs by expiry
        // descending (longest-lived first)
        for entries in map.values_mut().chain(by_ip.values_mut()) {
            entries.sort_by_key(|e| std::cmp::Reverse(e.not_after_epoch));
        }

        let skipped = skipped_domains.len();
        if skipped > 0 {
            warn!("cert resolver: {skipped}/{total} certificate(s) skipped due to load errors");
        }

        let domains = map.len();
        self.inner.store(Arc::new(CertResolverInner {
            certs: map,
            certs_by_ip: by_ip,
        }));
        Ok(ReloadStats {
            total,
            skipped,
            domains,
            skipped_domains,
        })
    }

    /// Number of unique domains currently registered.
    pub fn domain_count(&self) -> usize {
        self.inner.load().certs.len()
    }

    /// The certificate for a connection accepted on `local_ip` whose
    /// ClientHello carries no SNI: the longest-lived certificate whose
    /// leaf lists `local_ip` as an `iPAddress` SAN, or `None`.
    ///
    /// RFC 6066 forbids an IP literal in SNI, so a client dialing
    /// `https://192.0.2.10` sends none, and the local address is the only
    /// name left to choose by. `local_ip` is canonicalised first: a
    /// dual-stack `[::]` listener reports an IPv4 client's local address
    /// as `::ffff:a.b.c.d`, and that client dialed the IPv4 address. The
    /// SANs are not canonicalised (see [`ip_sans_of_leaf`]), so an
    /// IPv4-mapped SAN, which no client would accept, is never served.
    pub fn resolve_by_local_ip(&self, local_ip: IpAddr) -> Option<Arc<CertifiedKey>> {
        self.inner
            .load()
            .certs_by_ip
            .get(&local_ip.to_canonical())
            .and_then(|entries| entries.first())
            .map(|entry| Arc::clone(&entry.key))
    }

    /// Whether any loaded certificate carries an `iPAddress` SAN, read
    /// from the current hot-swapped table. When it is `false`,
    /// [`Self::resolve_by_local_ip`] answers `None` for every address, so
    /// a listener can skip learning the local address of a connection.
    pub fn has_local_ip_certs(&self) -> bool {
        !self.inner.load().certs_by_ip.is_empty()
    }

    /// Atomically replace or withdraw the OCSP staple on already-loaded
    /// certificates without re-parsing PEM or re-deriving signing keys.
    ///
    /// `staples` maps a certificate, by [`LeafFingerprint`], to a
    /// [`StapleUpdate`]. Each loaded certificate present in the map gets
    /// one new `CertifiedKey` carrying its new staple, or none (the
    /// parsed chain is cloned once, the signing key is `Arc`-shared), and
    /// every name and address that certificate is registered under shares
    /// that one key. A certificate is therefore served with its own staple
    /// whatever name or address it is reached by, even when another
    /// certificate shares one of its names. Certificates absent from the
    /// map, and a withdrawal for a certificate that has no staple, keep
    /// their current key untouched. The whole rebuilt table is
    /// published with a single `arc-swap`, so in-flight TLS handshakes
    /// keep serving their already-negotiated `CertifiedKey` (Story 8.5
    /// AC #2 / AC #6). This is the OCSP-only counterpart to
    /// [`Self::reload`]: reload swaps cert bodies, this swaps staples.
    /// The two take turns (see [`CertResolver`]), so a staple refresh
    /// never brings back a certificate a reload removed; neither does
    /// network work while it holds the turn.
    pub fn refresh_staples(
        &self,
        staples: &HashMap<LeafFingerprint, StapleUpdate>,
    ) -> RefreshStats {
        let _writing = self.write_turn();
        let current = self.inner.load();
        // By the key a row was loaded as, not by leaf: two rows holding
        // one leaf each keep their own chain under their own names, and
        // each gets the leaf's staple.
        let mut restapled: HashMap<*const CertifiedKey, Arc<CertifiedKey>> = HashMap::new();
        let mut stapled: HashSet<LeafFingerprint> = HashSet::new();
        let mut withdrawn: HashMap<LeafFingerprint, BTreeSet<String>> = HashMap::new();
        let mut unchanged: HashSet<LeafFingerprint> = HashSet::new();
        let mut restaple = |name: &dyn std::fmt::Display, entry: &CertEntry| -> CertEntry {
            let ocsp: Option<&Vec<u8>> = match staples.get(&entry.leaf) {
                Some(StapleUpdate::Staple(ocsp)) => {
                    stapled.insert(entry.leaf);
                    Some(ocsp)
                }
                Some(StapleUpdate::Withdraw) if entry.key.ocsp.is_some() => {
                    withdrawn
                        .entry(entry.leaf)
                        .or_default()
                        .insert(name.to_string());
                    None
                }
                Some(StapleUpdate::Withdraw) | None => {
                    unchanged.insert(entry.leaf);
                    return entry.clone();
                }
            };
            let key: &Arc<CertifiedKey> =
                restapled.entry(Arc::as_ptr(&entry.key)).or_insert_with(|| {
                    let mut ck =
                        CertifiedKey::new(entry.key.cert.clone(), Arc::clone(&entry.key.key));
                    ck.ocsp = ocsp.cloned();
                    Arc::new(ck)
                });
            CertEntry {
                key: Arc::clone(key),
                not_after_epoch: entry.not_after_epoch,
                leaf: entry.leaf,
            }
        };

        let certs: HashMap<String, Vec<CertEntry>> = current
            .certs
            .iter()
            .map(|(domain, entries)| {
                let restapled: Vec<CertEntry> = entries
                    .iter()
                    .map(|entry| restaple(domain, entry))
                    .collect();
                (domain.clone(), restapled)
            })
            .collect();
        let certs_by_ip: HashMap<IpAddr, Vec<CertEntry>> = current
            .certs_by_ip
            .iter()
            .map(|(ip, entries)| {
                let restapled: Vec<CertEntry> =
                    entries.iter().map(|entry| restaple(ip, entry)).collect();
                (*ip, restapled)
            })
            .collect();

        self.inner
            .store(Arc::new(CertResolverInner { certs, certs_by_ip }));
        RefreshStats {
            refreshed: stapled.len(),
            withdrawn,
            unchanged: unchanged.len(),
        }
    }

    /// Each loaded certificate, by leaf, with whether it is served with
    /// an OCSP staple: what the OCSP refresh loop plans its passes over
    /// ([`crate::ocsp::StapleSchedule::plan`]).
    pub fn loaded_leaves(&self) -> HashMap<LeafFingerprint, bool> {
        let current = self.inner.load();
        current
            .certs
            .values()
            .chain(current.certs_by_ip.values())
            .flatten()
            .map(|entry: &CertEntry| (entry.leaf, entry.key.ocsp.is_some()))
            .collect()
    }

    /// Snapshot of every registered domain key, lowercased, in no
    /// particular order. The OCSP refresh loop uses it only for logging
    /// and gauge cardinality; staple fetching is driven from the cert
    /// store (which retains the PEM), not from this list.
    pub fn domains(&self) -> Vec<String> {
        self.inner.load().certs.keys().cloned().collect()
    }

    /// The OCSP staple currently attached to the first (longest-lived)
    /// cert registered for `domain`, if any. Test-only accessor used to
    /// assert that [`Self::refresh_staples`] published the fresh bytes.
    #[cfg(test)]
    fn staple_for(&self, domain: &str) -> Option<Vec<u8>> {
        self.inner
            .load()
            .certs
            .get(domain)
            .and_then(|entries| entries.first())
            .and_then(|entry| entry.key.ocsp.clone())
    }

    /// [`Self::staple_for`] on the IP index.
    #[cfg(test)]
    fn ip_staple_for(&self, ip: IpAddr) -> Option<Vec<u8>> {
        self.resolve_by_local_ip(ip)
            .and_then(|key: Arc<CertifiedKey>| key.ocsp.clone())
    }

    /// Every key registered under `domain`, in serving order.
    #[cfg(test)]
    fn keys_for(&self, domain: &str) -> Vec<Arc<CertifiedKey>> {
        self.inner
            .load()
            .certs
            .get(domain)
            .map(|entries: &Vec<CertEntry>| {
                entries
                    .iter()
                    .map(|entry: &CertEntry| Arc::clone(&entry.key))
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// The `iPAddress` entries of `leaf`'s subjectAltName, in certificate
/// order without duplicates; empty when it lists none.
///
/// Each entry keeps the family its length says: 4 octets are an IPv4
/// address, 16 octets an IPv6 one, an IPv4-mapped `::ffff:a.b.c.d`
/// included. That entry is never folded to IPv4, because a client that
/// dialed `a.b.c.d` compares the 4-octet form and refuses the 16-octet
/// one. An entry of any other length is not an address (RFC 5280
/// section 4.2.1.6) and is skipped.
///
/// The one reading of IP SANs, behind both the resolver's IP index and
/// the management API's view of a certificate, so the two cannot
/// disagree on what a certificate covers.
pub fn ip_sans_of_leaf(leaf: &X509Certificate<'_>) -> Vec<IpAddr> {
    let Ok(Some(san)) = leaf.subject_alternative_name() else {
        return Vec::new();
    };
    let mut ips: Vec<IpAddr> = Vec::new();
    for name in &san.value.general_names {
        let GeneralName::IPAddress(octets) = name else {
            continue;
        };
        let ip: IpAddr = if let Ok(v4) = <[u8; 4]>::try_from(*octets) {
            IpAddr::from(v4)
        } else if let Ok(v6) = <[u8; 16]>::try_from(*octets) {
            IpAddr::from(v6)
        } else {
            continue;
        };
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    ips
}

/// [`ip_sans_of_leaf`] of `chain`'s leaf; empty when it cannot be parsed.
fn leaf_ip_sans(chain: &[CertificateDer<'_>]) -> Vec<IpAddr> {
    let Some(leaf) = chain.first() else {
        return Vec::new();
    };
    match x509_parser::parse_x509_certificate(leaf.as_ref()) {
        Ok((_, cert)) => ip_sans_of_leaf(&cert),
        Err(_) => Vec::new(),
    }
}

/// A certificate resolver that can also answer a ClientHello carrying no
/// SNI, by the local IP address the connection was accepted on.
///
/// rustls hands [`ResolvesServerCert::resolve`] the ClientHello alone, so
/// a listener that serves this path learns the local address before the
/// handshake and runs it on the config [`LocalIpConfigs`] gives it.
pub trait ResolvesServerCertByLocalIp: ResolvesServerCert {
    /// The certificate for a connection accepted on `local_ip` whose
    /// ClientHello names no server, `None` when none carries that address.
    fn resolve_by_local_ip(&self, local_ip: IpAddr) -> Option<Arc<CertifiedKey>>;

    /// Whether [`Self::resolve_by_local_ip`] can answer anything at all
    /// right now. A listener asks this on every accept before it reads the
    /// connection's local address, which costs a `getsockname` syscall, so
    /// it must be cheap and must never answer `false` while some address
    /// would resolve. The default answers `true`, which is always correct
    /// and only gives up the saving.
    fn has_local_ip_certs(&self) -> bool {
        true
    }

    /// Whether [`Self::resolve_by_local_ip`] answers for `local_ip`. The
    /// default asks it and drops the key; a resolver that can tell
    /// without cloning one overrides it.
    fn serves_local_ip(&self, local_ip: IpAddr) -> bool {
        self.resolve_by_local_ip(local_ip).is_some()
    }

    /// Whether a ClientHello naming the server `_name` would get a
    /// certificate from [`ResolvesServerCert::resolve`]. A stream
    /// terminating TLS asks it before the handshake to classify a failure
    /// as `no_certificate`; the handshake runs either way. The default
    /// answers `true`, which is always correct and only gives up the
    /// classification.
    fn serves_server_name(&self, _name: &str) -> bool {
        true
    }
}

impl ResolvesServerCertByLocalIp for CertResolver {
    fn resolve_by_local_ip(&self, local_ip: IpAddr) -> Option<Arc<CertifiedKey>> {
        CertResolver::resolve_by_local_ip(self, local_ip)
    }

    fn serves_server_name(&self, name: &str) -> bool {
        let inner = self.inner.load();
        probe_lookup_keys(name, |key: &str| {
            inner
                .certs
                .get(key)
                .filter(|entries: &&Vec<CertEntry>| !entries.is_empty())
                .map(|_| ())
        })
        .is_some()
    }

    fn has_local_ip_certs(&self) -> bool {
        CertResolver::has_local_ip_certs(self)
    }

    fn serves_local_ip(&self, local_ip: IpAddr) -> bool {
        self.inner
            .load()
            .certs_by_ip
            .contains_key(&local_ip.to_canonical())
    }
}

/// The server configs of a TLS listener that also answers a client
/// sending no SNI by the local address it dialed.
///
/// rustls resolves a certificate from the ClientHello alone, and a
/// client dialing an IP sends no SNI (RFC 6066), so the local address is
/// decided before the handshake: a connection to an address some loaded
/// certificate carries runs on a copy of the listener's config whose
/// resolver is a [`LocalIpResolver`] for that address. Everything else in
/// the copy (ALPN, client certificate verifier, session storage,
/// ticketer) is the listener's own. Any listener that terminates TLS
/// over the shared resolver builds one, so a no-SNI client is answered
/// the same way wherever it connects.
pub struct LocalIpConfigs {
    resolver: Arc<dyn ResolvesServerCertByLocalIp>,
    base: Arc<ServerConfig>,
    /// One config per canonical local address, built on first use. An
    /// entry is added only for an address a loaded certificate carries
    /// and that an accepted socket reported as its local address, so the
    /// map is bounded by the addresses the host has bound. It never goes
    /// stale: each [`LocalIpResolver`] reads the hot-swapped resolver on
    /// every handshake. Read without a lock on every such accept.
    by_ip: ArcSwap<HashMap<IpAddr, Arc<ServerConfig>>>,
}

impl LocalIpConfigs {
    /// The configs for a listener whose own config is `base`, resolving
    /// its certificates with `resolver`, which `base` should use too.
    pub fn new(
        base: Arc<ServerConfig>,
        resolver: Arc<dyn ResolvesServerCertByLocalIp>,
    ) -> LocalIpConfigs {
        LocalIpConfigs {
            resolver,
            base,
            by_ip: ArcSwap::from_pointee(HashMap::new()),
        }
    }

    /// The config for a connection whose local address `local_ip` reads,
    /// `None` when the listener's own config applies unchanged.
    ///
    /// `local_ip` runs only while some loaded certificate carries an
    /// address, so a listener whose certificates carry none never pays
    /// for learning the local address of a connection.
    pub fn for_connection(
        &self,
        local_ip: impl FnOnce() -> Option<IpAddr>,
    ) -> Option<Arc<ServerConfig>> {
        if !self.resolver.has_local_ip_certs() {
            return None;
        }
        self.for_local_ip(local_ip()?)
    }

    /// The config for a connection accepted on `local_ip`, `None` when no
    /// certificate carries that address (the listener's own config then
    /// applies unchanged).
    pub fn for_local_ip(&self, local_ip: IpAddr) -> Option<Arc<ServerConfig>> {
        let local_ip: IpAddr = local_ip.to_canonical();
        if !self.resolver.serves_local_ip(local_ip) {
            return None;
        }
        if let Some(config) = self.by_ip.load().get(&local_ip) {
            return Some(Arc::clone(config));
        }
        let mut config: ServerConfig = (*self.base).clone();
        config.cert_resolver = Arc::new(LocalIpResolver::new(Arc::clone(&self.resolver), local_ip));
        let config: Arc<ServerConfig> = Arc::new(config);
        let mut kept: Arc<ServerConfig> = Arc::clone(&config);
        self.by_ip
            .rcu(|current: &Arc<HashMap<IpAddr, Arc<ServerConfig>>>| {
                let mut next: HashMap<IpAddr, Arc<ServerConfig>> = HashMap::clone(current);
                kept = Arc::clone(next.entry(local_ip).or_insert_with(|| Arc::clone(&config)));
                next
            });
        Some(kept)
    }
}

/// The resolver of the connections accepted on one local address.
///
/// A ClientHello with SNI goes to the shared resolver's SNI lookup,
/// exactly as on a listener without IP certificates: an SNI the resolver
/// does not know fails the handshake rather than falling back to the
/// address. A ClientHello without SNI (rustls also reports none for an
/// IP literal sent as SNI) gets the certificate for the address. Both
/// lookups go to the shared resolver on every handshake, so a reload or
/// a staple refresh is seen at once.
#[derive(Debug)]
pub struct LocalIpResolver {
    shared: Arc<dyn ResolvesServerCertByLocalIp>,
    local_ip: IpAddr,
}

impl LocalIpResolver {
    /// The resolver for connections accepted on `local_ip`, backed by
    /// `shared`.
    pub fn new(shared: Arc<dyn ResolvesServerCertByLocalIp>, local_ip: IpAddr) -> LocalIpResolver {
        LocalIpResolver { shared, local_ip }
    }
}

impl ResolvesServerCert for LocalIpResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if client_hello.server_name().is_some() {
            self.shared.resolve(client_hello)
        } else {
            self.shared.resolve_by_local_ip(self.local_ip)
        }
    }
}

/// The outcome of one [`CertResolver::refresh_staples`] call, in loaded
/// certificates (distinct [`LeafFingerprint`]s), not in the names or
/// addresses they are registered under. The OCSP refresh loop in
/// `lorica` logs it; its `lorica_ocsp_refresh_total` counter counts
/// responder fetches instead.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RefreshStats {
    /// Certificates whose staple was replaced.
    pub refreshed: usize,
    /// The certificates whose staple this call withdrew, each with the
    /// names and addresses it is served under, read under the same turn
    /// as the table it changed: a certificate a reload removed or
    /// reloaded without a staple just before is not in it, whatever the
    /// caller saw earlier, and a reload that follows cannot take its
    /// names away. The OCSP refresh loop names a certificate by them
    /// when it has no stored row to name it from.
    pub withdrawn: HashMap<LeafFingerprint, BTreeSet<String>>,
    /// Certificates absent from the staple map, whose existing staple,
    /// if any, is kept, and certificates without a staple to withdraw.
    pub unchanged: usize,
}

/// What [`CertResolver::refresh_staples`] does to one certificate's
/// OCSP staple.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StapleUpdate {
    /// Serve this DER-encoded OCSP response from now on.
    Staple(Vec<u8>),
    /// Serve none: the one served has expired and no fresh one came. A
    /// client that sees an expired staple may refuse the connection,
    /// where one that sees none asks the responder itself or carries on.
    Withdraw,
}

impl ResolvesServerCert for CertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name()?;
        let inner = self.inner.load();
        probe_lookup_keys(sni, |key: &str| {
            inner
                .certs
                .get(key)
                .and_then(|entries: &Vec<CertEntry>| entries.first())
                .map(|entry: &CertEntry| Arc::clone(&entry.key))
        })
    }
}

/// The keys [`CertResolver`] looks a server name up by, in order: the
/// name lowercased, then the one-label wildcard `*` plus the suffix from
/// its first dot (`*.example.com` for `a.example.com`, never for
/// `a.b.example.com`), `None` when the name has no dot.
///
/// The one statement of "which certificate serves this name": the
/// handshake's lookup ([`ResolvesServerCert::resolve`] on
/// [`CertResolver`]), [`ResolvesServerCertByLocalIp::serves_server_name`]
/// and the management API's coverage check all read it, so a name the
/// API accepts as covered is a name the handshake serves.
///
/// ```
/// use lorica_tls::cert_resolver::lookup_keys;
/// assert_eq!(
///     lookup_keys("App.Example.com"),
///     ("app.example.com".to_string(), Some("*.example.com".to_string()))
/// );
/// assert_eq!(lookup_keys("localhost"), ("localhost".to_string(), None));
/// ```
pub fn lookup_keys(name: &str) -> (String, Option<String>) {
    let mut keys: Vec<String> = Vec::with_capacity(2);
    probe_lookup_keys(name, |key: &str| -> Option<()> {
        keys.push(key.to_owned());
        None
    });
    let mut keys = keys.into_iter();
    let exact: String = keys.next().unwrap_or_default();
    (exact, keys.next())
}

/// Call `probe` on each of [`lookup_keys`]'s keys in turn, stopping at
/// the first answer, without allocating when `name` is already lowercase.
///
/// Audit M-13: every TLS handshake runs this, so the lowercase copy is
/// made only for a name that needs it (practical SNI traffic is
/// lowercase), and the wildcard key is built in a stack buffer: DNS names
/// are at most 253 bytes, so `*` plus a suffix fits in 256, and a longer
/// name gets no wildcard key.
fn probe_lookup_keys<T>(name: &str, mut probe: impl FnMut(&str) -> Option<T>) -> Option<T> {
    let lowered: String;
    let name: &str = if name.bytes().any(|b: u8| b.is_ascii_uppercase()) {
        lowered = name.to_ascii_lowercase();
        &lowered
    } else {
        name
    };
    if let Some(found) = probe(name) {
        return Some(found);
    }
    let suffix: &str = &name[name.find('.')?..];
    let mut wildcard_buf: [u8; 256] = [0u8; 256];
    let needed: usize = 1 + suffix.len();
    if needed > wildcard_buf.len() {
        return None;
    }
    wildcard_buf[0] = b'*';
    wildcard_buf[1..needed].copy_from_slice(suffix.as_bytes());
    // `*` is ASCII and `suffix` a `&str` slice cut at an ASCII dot, so
    // the concatenation is UTF-8 and the `ok()` never drops a key.
    let wildcard: &str = std::str::from_utf8(&wildcard_buf[..needed]).ok()?;
    probe(wildcard)
}

/// Parse PEM strings and build a rustls `CertifiedKey`, optionally with an
/// OCSP staple response.
pub fn build_certified_key(
    cert_pem: &str,
    key_pem: &str,
    ocsp_response: Option<Vec<u8>>,
) -> Result<CertifiedKey> {
    let certs = parse_certs_from_pem(cert_pem)?;
    let key = parse_key_from_pem(key_pem)?;

    let signing_key =
        any_supported_type(&key).or_err(ErrorType::InvalidCert, "unsupported key type")?;

    let mut ck = CertifiedKey::new(certs, signing_key);
    if let Some(ocsp) = ocsp_response {
        ck.ocsp = Some(ocsp);
    }
    Ok(ck)
}

fn parse_certs_from_pem(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem.as_bytes())
        .filter_map(|r| r.ok())
        .map(|c| c.into_owned())
        .collect();

    if certs.is_empty() {
        return Error::e_explain(ErrorType::InvalidCert, "no certificates found in PEM");
    }

    Ok(certs)
}

fn parse_key_from_pem(pem: &str) -> Result<PrivateKeyDer<'static>> {
    // Accept PKCS#8, PKCS#1 (RSA), and SEC1 (EC) section kinds with
    // an explicit per-format fallback : a misconfigured upstream
    // PEM with mixed sections, an unusual ordering, or a stray
    // non-key block still yields a key when one is present in any
    // supported encoding. See `crate::load_first_private_key` for
    // the diagnostics produced on total failure.
    load_first_private_key(pem.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_resolver() {
        let resolver = CertResolver::new();
        assert_eq!(resolver.domain_count(), 0);
    }

    #[test]
    fn test_reload_with_valid_self_signed_cert() {
        // Generate a minimal self-signed cert for testing
        let cert_pem = include_str!("../tests/test-cert.pem");
        let key_pem = include_str!("../tests/test-key.pem");

        let resolver = CertResolver::new();
        let result = resolver.reload(vec![CertData {
            domain: "test.example.com".to_string(),
            san_domains: vec!["*.example.com".to_string()],
            cert_pem: cert_pem.to_string(),
            key_pem: key_pem.to_string(),
            not_after_epoch: 9999999999,
            ocsp_response: None,
        }]);

        assert!(result.is_ok());
        // Primary domain + wildcard SAN
        assert_eq!(resolver.domain_count(), 2);
    }

    #[test]
    fn test_reload_replaces_previous() {
        let cert_pem = include_str!("../tests/test-cert.pem");
        let key_pem = include_str!("../tests/test-key.pem");

        let resolver = CertResolver::new();

        // First load
        resolver
            .reload(vec![CertData {
                domain: "a.example.com".to_string(),
                san_domains: vec![],
                cert_pem: cert_pem.to_string(),
                key_pem: key_pem.to_string(),
                not_after_epoch: 1000,
                ocsp_response: None,
            }])
            .unwrap();
        assert_eq!(resolver.domain_count(), 1);

        // Reload with different domain
        resolver
            .reload(vec![CertData {
                domain: "b.example.com".to_string(),
                san_domains: vec![],
                cert_pem: cert_pem.to_string(),
                key_pem: key_pem.to_string(),
                not_after_epoch: 2000,
                ocsp_response: None,
            }])
            .unwrap();
        assert_eq!(resolver.domain_count(), 1);
    }

    #[test]
    fn test_multiple_certs_sorted_by_expiry() {
        let cert_pem = include_str!("../tests/test-cert.pem");
        let key_pem = include_str!("../tests/test-key.pem");

        let resolver = CertResolver::new();
        resolver
            .reload(vec![
                CertData {
                    domain: "example.com".to_string(),
                    san_domains: vec![],
                    cert_pem: cert_pem.to_string(),
                    key_pem: key_pem.to_string(),
                    not_after_epoch: 1000, // short-lived
                    ocsp_response: None,
                },
                CertData {
                    domain: "example.com".to_string(),
                    san_domains: vec![],
                    cert_pem: cert_pem.to_string(),
                    key_pem: key_pem.to_string(),
                    not_after_epoch: 9000, // long-lived
                    ocsp_response: None,
                },
            ])
            .unwrap();

        // Both certs register under the same domain
        assert_eq!(resolver.domain_count(), 1);
        // The longest-lived cert should be first (verified by resolve logic)
    }

    #[test]
    fn test_wildcard_domain_registration() {
        let cert_pem = include_str!("../tests/test-cert.pem");
        let key_pem = include_str!("../tests/test-key.pem");

        let resolver = CertResolver::new();
        resolver
            .reload(vec![CertData {
                domain: "*.example.com".to_string(),
                san_domains: vec![],
                cert_pem: cert_pem.to_string(),
                key_pem: key_pem.to_string(),
                not_after_epoch: 9999999999,
                ocsp_response: None,
            }])
            .unwrap();

        assert_eq!(resolver.domain_count(), 1);
    }

    #[test]
    fn test_case_insensitive() {
        let cert_pem = include_str!("../tests/test-cert.pem");
        let key_pem = include_str!("../tests/test-key.pem");

        let resolver = CertResolver::new();
        resolver
            .reload(vec![CertData {
                domain: "Example.COM".to_string(),
                san_domains: vec![],
                cert_pem: cert_pem.to_string(),
                key_pem: key_pem.to_string(),
                not_after_epoch: 9999999999,
                ocsp_response: None,
            }])
            .unwrap();

        // Stored as lowercase
        assert_eq!(resolver.domain_count(), 1);
    }

    /// PEM private-key loader must accept the three encodings that
    /// any RFC-7468-compatible operator-supplied bundle could carry :
    /// PKCS#8 (`-----BEGIN PRIVATE KEY-----`), PKCS#1
    /// (`-----BEGIN RSA PRIVATE KEY-----`, the openssl-genrsa default
    /// before 3.0 and still produced by `openssl genrsa -traditional`),
    /// and SEC1 (`-----BEGIN EC PRIVATE KEY-----`). Pre-existing
    /// `test-key.pem` covers SEC1 ; the two RSA fixtures cover the
    /// other two and use a single key material so they round-trip
    /// against the same RSA self-signed cert.
    #[test]
    fn loads_pkcs8_rsa_private_key() {
        let cert_pem = include_str!("../tests/test-cert-rsa.pem");
        let key_pem = include_str!("../tests/test-key-rsa-pkcs8.pem");
        assert!(key_pem.contains("BEGIN PRIVATE KEY"));

        let resolver = CertResolver::new();
        resolver
            .reload(vec![CertData {
                domain: "test.example.com".to_string(),
                san_domains: vec![],
                cert_pem: cert_pem.to_string(),
                key_pem: key_pem.to_string(),
                not_after_epoch: 9999999999,
                ocsp_response: None,
            }])
            .expect("PKCS#8 RSA key must load");
        assert_eq!(resolver.domain_count(), 1);
    }

    #[test]
    fn loads_pkcs1_rsa_private_key() {
        let cert_pem = include_str!("../tests/test-cert-rsa.pem");
        let key_pem = include_str!("../tests/test-key-rsa-pkcs1.pem");
        assert!(key_pem.contains("BEGIN RSA PRIVATE KEY"));

        let resolver = CertResolver::new();
        resolver
            .reload(vec![CertData {
                domain: "test.example.com".to_string(),
                san_domains: vec![],
                cert_pem: cert_pem.to_string(),
                key_pem: key_pem.to_string(),
                not_after_epoch: 9999999999,
                ocsp_response: None,
            }])
            .expect("PKCS#1 RSA key must load");
        assert_eq!(resolver.domain_count(), 1);
    }

    #[test]
    fn loads_sec1_ec_private_key() {
        let cert_pem = include_str!("../tests/test-cert.pem");
        let key_pem = include_str!("../tests/test-key.pem");
        assert!(key_pem.contains("BEGIN EC PRIVATE KEY"));

        let resolver = CertResolver::new();
        resolver
            .reload(vec![CertData {
                domain: "test.example.com".to_string(),
                san_domains: vec![],
                cert_pem: cert_pem.to_string(),
                key_pem: key_pem.to_string(),
                not_after_epoch: 9999999999,
                ocsp_response: None,
            }])
            .expect("SEC1 EC key must load");
        assert_eq!(resolver.domain_count(), 1);
    }

    /// `validate_certificate_bundle` must reject a row whose `cert_pem`
    /// and `key_pem` are individually well-formed but come from two
    /// different keypairs. Without this, the upload lands cleanly in
    /// the database, every PEM parser is happy, but the worker signs
    /// `CertificateVerify` with a key that does not match the
    /// presented leaf : the client closes the handshake with a TLS
    /// `DecryptError` alert (alert code 51) and the server has no
    /// usable diagnostic. This was the second-pass failure mode in
    /// the v1.5.2 prod incident, after the initial PEM-parse failure
    /// was worked around.
    #[test]
    fn validate_bundle_rejects_cert_and_key_from_different_keypairs() {
        let cert_pem = include_str!("../tests/test-cert-rsa.pem");
        let mismatched_key = include_str!("../tests/test-key-rsa-pkcs1-other.pem");

        let err = crate::validate_certificate_bundle(cert_pem, mismatched_key)
            .expect_err("mismatched bundle must be rejected");
        let msg = err.to_string();
        assert!(
            msg.to_lowercase().contains("matching")
                || msg.to_lowercase().contains("mismatch")
                || msg.to_lowercase().contains("subjectpublickeyinfo"),
            "expected SPKI-mismatch diagnostic, got: {msg}"
        );
    }

    #[test]
    fn validate_bundle_accepts_matching_pair() {
        let cert_pem = include_str!("../tests/test-cert-rsa.pem");
        let key_pem = include_str!("../tests/test-key-rsa-pkcs1.pem");
        crate::validate_certificate_bundle(cert_pem, key_pem)
            .expect("matching bundle must validate");
    }

    /// A single corrupted row in the database (truncated key blob,
    /// rotated encryption key, mismatched cert/key pair…) must not
    /// poison the whole batch : every other vhost on the resolver
    /// has to keep working. This mirrors a v1.5.2 prod incident in
    /// which a single bad row left the entire resolver empty and
    /// brought every TLS-terminated vhost down at once.
    ///
    /// The test asserts on `ReloadStats::skipped_domains` directly,
    /// not just `domain_count`, so a future refactor that keeps the
    /// skip behaviour but loses the per-row diagnostic (the
    /// originating `domain` carried in the WARN line and now in the
    /// stats) fails this case with a named regression. The whole
    /// operational value of the v1.5.3 fix is the operator's ability
    /// to identify the offending vhost without grepping logs.
    #[test]
    fn reload_skips_bad_certs_and_keeps_the_good_ones() {
        let good_cert = include_str!("../tests/test-cert-rsa.pem").to_string();
        let good_key = include_str!("../tests/test-key-rsa-pkcs1.pem").to_string();

        let resolver = CertResolver::new();
        let stats = resolver
            .reload(vec![
                CertData {
                    domain: "broken.example.com".to_string(),
                    san_domains: vec![],
                    cert_pem: good_cert.clone(),
                    key_pem: "this is not a PEM key".to_string(),
                    not_after_epoch: 9999999999,
                    ocsp_response: None,
                },
                CertData {
                    domain: "good.example.com".to_string(),
                    san_domains: vec![],
                    cert_pem: good_cert,
                    key_pem: good_key,
                    not_after_epoch: 9999999999,
                    ocsp_response: None,
                },
            ])
            .expect("reload must succeed even with a broken row in the batch");

        // Only the good vhost is registered ; the broken one was
        // skipped and the stats carry its originating domain.
        assert_eq!(resolver.domain_count(), 1);
        assert_eq!(stats.total, 2, "stats.total must count input rows");
        assert_eq!(stats.skipped, 1, "exactly one row must have been skipped");
        assert_eq!(
            stats.skipped_domains,
            vec!["broken.example.com".to_string()],
            "the skipped row's originating domain must be reported \
             so the operator can identify which vhost is missing - \
             pinning this prevents a future refactor from dropping \
             the per-row diagnostic"
        );
        assert_eq!(stats.domains, 1, "exactly one domain must be served");
    }

    /// All rows skipped : the resolver MUST end up empty (not stale)
    /// and the stats must list every originating domain so the
    /// operator can tell at a glance that nothing is being served.
    /// Pre-fix, a fully-broken batch would have failed the whole
    /// reload with `?` and left the previous resolver state in place,
    /// which is the worst possible failure mode for an operator
    /// rotating credentials.
    #[test]
    fn reload_with_all_bad_rows_publishes_empty_resolver() {
        let good_cert = include_str!("../tests/test-cert-rsa.pem").to_string();

        let resolver = CertResolver::new();
        let stats = resolver
            .reload(vec![
                CertData {
                    domain: "first.example.com".to_string(),
                    san_domains: vec![],
                    cert_pem: good_cert.clone(),
                    key_pem: "not a PEM key".to_string(),
                    not_after_epoch: 9999999999,
                    ocsp_response: None,
                },
                CertData {
                    domain: "second.example.com".to_string(),
                    san_domains: vec![],
                    cert_pem: good_cert,
                    key_pem: "also not a PEM key".to_string(),
                    not_after_epoch: 9999999999,
                    ocsp_response: None,
                },
            ])
            .expect("reload must succeed even when every row is broken");

        assert_eq!(resolver.domain_count(), 0);
        assert_eq!(stats.skipped, 2);
        assert_eq!(
            stats.skipped_domains,
            vec![
                "first.example.com".to_string(),
                "second.example.com".to_string(),
            ],
            "both rows' originating domains must be reported"
        );
    }

    /// `refresh_staples` must replace the OCSP bytes on a loaded cert
    /// without changing the served domain set, and report the count of
    /// refreshed vs untouched domains. This is the background-loop swap
    /// (Story 8.5) : the first reload of a certificate puts its body in
    /// with no staple, the loop attaches the staple later without a PEM
    /// re-parse.
    #[test]
    fn refresh_staples_replaces_ocsp_bytes_and_counts() {
        let cert: IpCert = ip_cert(
            "stapled.example.com",
            &["alt.example.com"],
            &[],
            9_999_999_999,
        );
        let resolver = CertResolver::new();
        resolver.reload(vec![cert.data.clone()]).unwrap();

        // No staple after a body-only reload.
        assert_eq!(resolver.staple_for("stapled.example.com"), None);

        let fresh: Vec<u8> = vec![0x30, 0x03, 0x0A, 0x01, 0x00];
        let stats: RefreshStats = resolver.refresh_staples(&staples_of(&[(&cert, fresh.clone())]));

        assert_eq!(stats.refreshed, 1, "one certificate, whatever its names");
        assert_eq!(stats.unchanged, 0);
        assert_eq!(resolver.domain_count(), 2, "domain set is unchanged");
        assert_eq!(
            resolver.staple_for("stapled.example.com"),
            Some(fresh.clone())
        );
        assert_eq!(resolver.staple_for("alt.example.com"), Some(fresh));
        assert!(
            Arc::ptr_eq(
                &resolver.keys_for("stapled.example.com")[0],
                &resolver.keys_for("alt.example.com")[0]
            ),
            "the names of one certificate share one restapled key"
        );
    }

    /// A staple map that misses a loaded certificate must leave that
    /// certificate's existing key untouched and count it as `unchanged`,
    /// so a transient OCSP-fetch failure for one vhost never drops the
    /// staple (or the cert) of the others.
    #[test]
    fn refresh_staples_leaves_unlisted_certificates_untouched() {
        let a: IpCert = ip_cert("a.example.com", &[], &[], 9_999_999_999);
        let mut b: IpCert = ip_cert("b.example.com", &[], &[], 9_999_999_999);
        b.data.ocsp_response = Some(vec![0xBB]);
        let resolver = CertResolver::new();
        resolver.reload(vec![a.data.clone(), b.data]).unwrap();

        let stats: RefreshStats = resolver.refresh_staples(&staples_of(&[(&a, vec![0xCC])]));

        assert_eq!(stats.refreshed, 1);
        assert_eq!(stats.unchanged, 1);
        assert_eq!(resolver.staple_for("a.example.com"), Some(vec![0xCC]));
        assert_eq!(
            resolver.staple_for("b.example.com"),
            Some(vec![0xBB]),
            "an unlisted certificate keeps its prior staple"
        );
    }

    /// Two certificates sharing a name each keep their own staple, under
    /// that name, under their other names and on the IP path. Keyed by
    /// name, the last certificate written won the shared name and its
    /// response was stapled to the other.
    #[test]
    fn two_certificates_sharing_a_name_each_keep_their_own_staple() {
        let first: IpCert = ip_cert("shared.example.com", &[], &[ip("192.0.2.10")], 9_000);
        let second: IpCert = ip_cert(
            "other.example.com",
            &["shared.example.com"],
            &[ip("192.0.2.20")],
            9_999,
        );
        let resolver = CertResolver::new();
        resolver
            .reload(vec![first.data.clone(), second.data.clone()])
            .unwrap();

        let stats: RefreshStats =
            resolver.refresh_staples(&staples_of(&[(&first, vec![0x01]), (&second, vec![0x02])]));

        assert_eq!(stats.refreshed, 2);
        let under_shared: Vec<(Vec<u8>, Option<Vec<u8>>)> = resolver
            .keys_for("shared.example.com")
            .iter()
            .map(|key: &Arc<CertifiedKey>| (key.cert[0].to_vec(), key.ocsp.clone()))
            .collect();
        assert_eq!(
            under_shared,
            vec![
                (second.der.clone(), Some(vec![0x02])),
                (first.der.clone(), Some(vec![0x01])),
            ],
            "each certificate under the shared name carries its own staple"
        );
        assert_eq!(resolver.staple_for("other.example.com"), Some(vec![0x02]));
        assert_eq!(resolver.ip_staple_for(ip("192.0.2.10")), Some(vec![0x01]));
        assert_eq!(resolver.ip_staple_for(ip("192.0.2.20")), Some(vec![0x02]));
        assert!(
            Arc::ptr_eq(
                &resolver.keys_for("shared.example.com")[1],
                &resolver.resolve_by_local_ip(ip("192.0.2.10")).unwrap()
            ),
            "a certificate's name and address share one restapled key"
        );
    }

    #[test]
    fn a_leaf_fingerprint_is_the_same_from_the_pem_and_from_the_loaded_chain() {
        let cert: IpCert = ip_cert("a.example.com", &[], &[], 9_999_999_999);
        assert_eq!(
            LeafFingerprint::of_pem(&cert.data.cert_pem),
            Some(LeafFingerprint::of_der(&cert.der))
        );
        assert_eq!(LeafFingerprint::of_pem("not a certificate"), None);
    }

    /// A self-signed certificate, its key, and the leaf's DER, for the
    /// IP index tests: `dns` and `ips` as its SAN entries.
    struct IpCert {
        data: CertData,
        der: Vec<u8>,
    }

    fn ip_cert(domain: &str, dns: &[&str], ips: &[IpAddr], not_after_epoch: i64) -> IpCert {
        let key: rcgen::KeyPair =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("test setup: key");
        let mut params: rcgen::CertificateParams = rcgen::CertificateParams::new(
            dns.iter()
                .map(|d: &&str| d.to_string())
                .collect::<Vec<String>>(),
        )
        .expect("test setup: params");
        params
            .subject_alt_names
            .extend(ips.iter().map(|ip: &IpAddr| rcgen::SanType::IpAddress(*ip)));
        let cert: rcgen::Certificate = params.self_signed(&key).expect("test setup: certificate");
        IpCert {
            der: cert.der().to_vec(),
            data: CertData {
                domain: domain.to_string(),
                san_domains: dns.iter().map(|d: &&str| d.to_string()).collect(),
                cert_pem: cert.pem(),
                key_pem: key.serialize_pem(),
                not_after_epoch,
                ocsp_response: None,
            },
        }
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("test setup: address")
    }

    /// A staple map as the OCSP loop builds it, from each certificate's
    /// stored PEM.
    fn staples_of(staples: &[(&IpCert, Vec<u8>)]) -> HashMap<LeafFingerprint, StapleUpdate> {
        staples
            .iter()
            .map(|(cert, ocsp): &(&IpCert, Vec<u8>)| {
                (
                    LeafFingerprint::of_pem(&cert.data.cert_pem).expect("test setup: PEM"),
                    StapleUpdate::Staple(ocsp.clone()),
                )
            })
            .collect()
    }

    /// An expired staple is withdrawn from every name and address of its
    /// certificate; a withdrawal for a certificate without a staple
    /// changes nothing, and an unlisted certificate keeps its own.
    #[test]
    fn refresh_staples_withdraws_an_expired_staple() {
        let expired: IpCert = ip_cert(
            "expired.example.com",
            &["alt.example.com"],
            &[ip("192.0.2.10")],
            9_999_999_999,
        );
        let mut kept: IpCert = ip_cert("kept.example.com", &[], &[], 9_999_999_999);
        kept.data.ocsp_response = Some(vec![0xBB]);
        let bare: IpCert = ip_cert("bare.example.com", &[], &[], 9_999_999_999);
        let resolver = CertResolver::new();
        resolver
            .reload(vec![expired.data.clone(), kept.data, bare.data.clone()])
            .unwrap();
        resolver.refresh_staples(&staples_of(&[(&expired, vec![0xAA])]));
        assert_eq!(resolver.staple_for("alt.example.com"), Some(vec![0xAA]));

        let withdraw = |cert: &IpCert| -> (LeafFingerprint, StapleUpdate) {
            (
                LeafFingerprint::of_pem(&cert.data.cert_pem).expect("test setup: PEM"),
                StapleUpdate::Withdraw,
            )
        };
        let not_loaded: (LeafFingerprint, StapleUpdate) = (
            LeafFingerprint::of_der(b"not loaded"),
            StapleUpdate::Withdraw,
        );
        let stats: RefreshStats = resolver.refresh_staples(&HashMap::from([
            withdraw(&expired),
            withdraw(&bare),
            not_loaded,
        ]));

        assert_eq!(
            stats,
            RefreshStats {
                refreshed: 0,
                withdrawn: HashMap::from([(
                    withdraw(&expired).0,
                    ["alt.example.com", "expired.example.com", "192.0.2.10"]
                        .into_iter()
                        .map(str::to_string)
                        .collect(),
                )]),
                unchanged: 2,
            },
            "only the staple that was there is withdrawn, not a bare or unloaded certificate's"
        );
        assert_eq!(resolver.staple_for("expired.example.com"), None);
        assert_eq!(resolver.staple_for("alt.example.com"), None);
        assert_eq!(resolver.ip_staple_for(ip("192.0.2.10")), None);
        assert_eq!(resolver.staple_for("bare.example.com"), None);
        assert_eq!(resolver.staple_for("kept.example.com"), Some(vec![0xBB]));
        assert_eq!(resolver.domain_count(), 4, "no certificate is dropped");
    }

    /// A reload keeps the staple of every certificate it loads again,
    /// on every name and address; a certificate it loads for the first
    /// time, a renewal included, has none until the loop fetches one.
    #[test]
    fn a_reload_keeps_the_staple_of_a_certificate_it_loads_again() {
        let kept: IpCert = ip_cert(
            "kept.example.com",
            &["alt.example.com"],
            &[ip("192.0.2.10")],
            9_999_999_999,
        );
        let renewed: IpCert = ip_cert("renewed.example.com", &[], &[], 9_999_999_999);
        let resolver = CertResolver::new();
        resolver
            .reload(vec![kept.data.clone(), renewed.data.clone()])
            .unwrap();
        resolver.refresh_staples(&staples_of(&[(&kept, vec![0xAA]), (&renewed, vec![0xBB])]));

        let renewal: IpCert = ip_cert("renewed.example.com", &[], &[], 9_999_999_999);
        let added: IpCert = ip_cert("added.example.com", &[], &[], 9_999_999_999);
        resolver
            .reload(vec![kept.data.clone(), renewal.data, added.data])
            .unwrap();

        assert_eq!(resolver.staple_for("kept.example.com"), Some(vec![0xAA]));
        assert_eq!(resolver.staple_for("alt.example.com"), Some(vec![0xAA]));
        assert_eq!(resolver.ip_staple_for(ip("192.0.2.10")), Some(vec![0xAA]));
        assert_eq!(
            resolver.staple_for("renewed.example.com"),
            None,
            "a new leaf under a known name gets no staple of the old one"
        );
        assert_eq!(resolver.staple_for("added.example.com"), None);
        let leaf_of = |cert: &IpCert| LeafFingerprint::of_der(&cert.der);
        let loaded: HashMap<LeafFingerprint, bool> = resolver.loaded_leaves();
        assert_eq!(loaded.len(), 3, "the three certificates of the last reload");
        assert_eq!(loaded.get(&leaf_of(&kept)), Some(&true));
        assert_eq!(
            loaded.get(&leaf_of(&renewed)),
            None,
            "the renewed one is gone"
        );

        let mut given: CertData = kept.data.clone();
        given.ocsp_response = Some(vec![0xCC]);
        resolver.reload(vec![given]).unwrap();
        assert_eq!(
            resolver.staple_for("kept.example.com"),
            Some(vec![0xCC]),
            "a staple given to the reload is the one served"
        );
    }

    /// A refresh built from the table a reload is replacing must not be
    /// published after it: it would serve again the certificate the
    /// reload removed. Without the writers' turn the refresh thread
    /// loads the old table, the reload publishes, and the refresh
    /// publishes the old table back.
    #[test]
    fn a_staple_refresh_never_restores_a_certificate_a_reload_removed() {
        let removed: IpCert = ip_cert("removed.example.com", &[], &[], 9_999_999_999);
        let stays: IpCert = ip_cert("stays.example.com", &[], &[], 9_999_999_999);
        let resolver: Arc<CertResolver> = Arc::new(CertResolver::new());
        let staples: HashMap<LeafFingerprint, StapleUpdate> =
            staples_of(&[(&removed, vec![0xAA]), (&stays, vec![0xBB])]);
        resolver
            .reload(vec![removed.data.clone(), stays.data.clone()])
            .unwrap();
        resolver.refresh_staples(&staples);
        for _ in 0..200 {
            resolver
                .reload(vec![removed.data.clone(), stays.data.clone()])
                .unwrap();
            let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let refresher = {
                let resolver: Arc<CertResolver> = Arc::clone(&resolver);
                let done = Arc::clone(&done);
                let staples: HashMap<LeafFingerprint, StapleUpdate> = staples.clone();
                std::thread::spawn(move || {
                    while !done.load(std::sync::atomic::Ordering::Relaxed) {
                        resolver.refresh_staples(&staples);
                    }
                })
            };
            resolver.reload(vec![stays.data.clone()]).unwrap();
            let removed_now: bool = resolver.staple_for("removed.example.com").is_none()
                && resolver.keys_for("removed.example.com").is_empty();
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            refresher.join().expect("the refresh thread");
            assert!(removed_now);
            assert!(
                resolver.keys_for("removed.example.com").is_empty(),
                "a refresh brought a removed certificate back"
            );
            assert_eq!(resolver.staple_for("stays.example.com"), Some(vec![0xBB]));
        }
    }

    /// A withdrawal names the certificate by every name and address it
    /// is served under.
    #[test]
    fn a_certificate_is_named_by_every_name_and_address_it_is_served_under() {
        let named: IpCert = ip_cert(
            "names.example.com",
            &["names.example.com", "www.example.com"],
            &[ip("192.0.2.10")],
            9_999_999_999,
        );
        let resolver = CertResolver::new();
        resolver.reload(vec![named.data.clone()]).unwrap();
        let leaf: LeafFingerprint = LeafFingerprint::of_der(&named.der);
        resolver.refresh_staples(&HashMap::from([(leaf, StapleUpdate::Staple(vec![0xAA]))]));
        let expected: BTreeSet<String> = ["names.example.com", "www.example.com", "192.0.2.10"]
            .into_iter()
            .map(str::to_string)
            .collect();
        assert_eq!(
            resolver
                .refresh_staples(&HashMap::from([(leaf, StapleUpdate::Withdraw)]))
                .withdrawn,
            HashMap::from([(leaf, expected)])
        );
    }

    /// One leaf in two rows, with and without its intermediate, under
    /// names of their own: a staple refresh gives both the staple and
    /// leaves each row its own chain, whichever row the table visits
    /// first.

    #[test]
    fn two_rows_of_one_leaf_keep_their_own_chain_when_stapled() {
        let leaf: IpCert = ip_cert("with-chain.example.com", &[], &[], 9_999_999_999);
        let intermediate: IpCert = ip_cert("intermediate.example.com", &[], &[], 9_999_999_999);
        let mut with_chain: CertData = leaf.data.clone();
        with_chain.cert_pem = format!("{}{}", leaf.data.cert_pem, intermediate.data.cert_pem);
        let mut bare: CertData = leaf.data.clone();
        bare.domain = "bare.example.com".to_string();
        let chain_length = |resolver: &CertResolver, domain: &str| -> usize {
            resolver.keys_for(domain)[0].cert.len()
        };
        for _ in 0..16 {
            let resolver = CertResolver::new();
            resolver
                .reload(vec![with_chain.clone(), bare.clone()])
                .unwrap();
            let stats: RefreshStats = resolver.refresh_staples(&staples_of(&[(&leaf, vec![0xAA])]));
            assert_eq!(stats.refreshed, 1, "one certificate");
            assert_eq!(chain_length(&resolver, "with-chain.example.com"), 2);
            assert_eq!(chain_length(&resolver, "bare.example.com"), 1);
            assert_eq!(
                resolver.staple_for("with-chain.example.com"),
                Some(vec![0xAA])
            );
            assert_eq!(resolver.staple_for("bare.example.com"), Some(vec![0xAA]));
        }
    }

    fn served_der(resolver: &CertResolver, local_ip: IpAddr) -> Option<Vec<u8>> {
        resolver
            .resolve_by_local_ip(local_ip)
            .map(|key: Arc<CertifiedKey>| key.cert[0].to_vec())
    }

    #[test]
    fn an_ipv4_san_is_served_on_that_local_address_only() {
        let cert: IpCert = ip_cert(
            "localhost",
            &["localhost"],
            &[ip("192.0.2.10")],
            9_999_999_999,
        );
        let resolver = CertResolver::new();
        resolver.reload(vec![cert.data.clone()]).unwrap();

        assert_eq!(served_der(&resolver, ip("192.0.2.10")), Some(cert.der));
        assert_eq!(served_der(&resolver, ip("192.0.2.11")), None);
        assert_eq!(
            resolver.domain_count(),
            1,
            "an IP SAN never enters the domain map"
        );
    }

    #[test]
    fn an_ipv6_san_is_served_on_that_local_address() {
        let cert: IpCert = ip_cert("localhost", &[], &[ip("2001:db8::1")], 9_999_999_999);
        let resolver = CertResolver::new();
        resolver.reload(vec![cert.data.clone()]).unwrap();

        assert_eq!(served_der(&resolver, ip("2001:db8::1")), Some(cert.der));
        assert_eq!(served_der(&resolver, ip("2001:db8::2")), None);
    }

    /// A dual-stack `[::]` listener reports an IPv4 client's local
    /// address as `::ffff:a.b.c.d`; it must find the IPv4 SAN.
    #[test]
    fn an_ipv4_mapped_local_address_finds_the_ipv4_san() {
        let cert: IpCert = ip_cert("localhost", &[], &[ip("192.0.2.10")], 9_999_999_999);
        let resolver = CertResolver::new();
        resolver.reload(vec![cert.data.clone()]).unwrap();

        assert_eq!(
            served_der(&resolver, ip("::ffff:192.0.2.10")),
            Some(cert.der)
        );
    }

    /// An IPv4-mapped SAN is an IPv6 entry: listed as written, and never
    /// served to a connection on the IPv4 address it maps, whether the
    /// listener reports that address as IPv4 or, dual-stack, as mapped.
    /// A browser that dialed the IPv4 address would refuse it.
    #[test]
    fn an_ipv4_mapped_san_is_not_an_ipv4_san() {
        let mapped: IpAddr = ip("::ffff:192.0.2.10");
        let cert: IpCert = ip_cert("localhost", &[], &[mapped], 9_999_999_999);
        let (_, parsed) = x509_parser::parse_x509_certificate(&cert.der).unwrap();
        assert_eq!(ip_sans_of_leaf(&parsed), vec![mapped]);
        assert!(matches!(ip_sans_of_leaf(&parsed)[0], IpAddr::V6(_)));

        let resolver = CertResolver::new();
        resolver.reload(vec![cert.data]).unwrap();
        assert_eq!(served_der(&resolver, ip("192.0.2.10")), None);
        assert_eq!(served_der(&resolver, mapped), None);
    }

    #[test]
    fn ip_sans_of_leaf_keeps_certificate_order_without_duplicates() {
        let cert: IpCert = ip_cert(
            "localhost",
            &["localhost"],
            &[
                ip("2001:db8::1"),
                ip("192.0.2.10"),
                ip("2001:db8::1"),
                ip("::ffff:192.0.2.10"),
            ],
            9_999_999_999,
        );
        let (_, parsed) = x509_parser::parse_x509_certificate(&cert.der).unwrap();
        assert_eq!(
            ip_sans_of_leaf(&parsed),
            vec![ip("2001:db8::1"), ip("192.0.2.10"), ip("::ffff:192.0.2.10")]
        );
    }

    /// `LocalIpConfigs` over `resolver`, on a base config with ALPN set,
    /// and that base.
    fn local_ip_configs(resolver: Arc<CertResolver>) -> (LocalIpConfigs, Arc<ServerConfig>) {
        let mut base: ServerConfig = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("test setup: versions")
        .with_no_client_auth()
        .with_cert_resolver(Arc::clone(&resolver) as Arc<dyn ResolvesServerCert>);
        base.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let base: Arc<ServerConfig> = Arc::new(base);
        (LocalIpConfigs::new(Arc::clone(&base), resolver), base)
    }

    #[test]
    fn local_ip_configs_never_read_the_local_address_without_an_ip_certificate() {
        let dns_only: IpCert = ip_cert("example.com", &["example.com"], &[], 9_999_999_999);
        let resolver: Arc<CertResolver> = Arc::new(CertResolver::new());
        resolver.reload(vec![dns_only.data]).unwrap();
        let (configs, _) = local_ip_configs(resolver);

        let read: std::cell::Cell<bool> = std::cell::Cell::new(false);
        let config = configs.for_connection(|| {
            read.set(true);
            Some(ip("192.0.2.10"))
        });
        assert!(config.is_none());
        assert!(!read.get(), "the local address must not be read");
    }

    #[test]
    fn local_ip_configs_answer_only_an_address_a_certificate_carries() {
        let cert: IpCert = ip_cert("localhost", &[], &[ip("192.0.2.10")], 9_999_999_999);
        let resolver: Arc<CertResolver> = Arc::new(CertResolver::new());
        resolver.reload(vec![cert.data]).unwrap();
        let (configs, base) = local_ip_configs(resolver);

        assert!(configs.for_connection(|| Some(ip("192.0.2.11"))).is_none());
        assert!(configs.for_connection(|| None).is_none());

        let config: Arc<ServerConfig> = configs
            .for_connection(|| Some(ip("192.0.2.10")))
            .expect("the address a certificate carries");
        assert!(!Arc::ptr_eq(&config, &base), "a copy, not the base");
        assert_eq!(config.alpn_protocols, base.alpn_protocols, "ALPN is kept");
        assert!(
            Arc::ptr_eq(&config, &configs.for_local_ip(ip("192.0.2.10")).unwrap()),
            "built once per address"
        );
        assert!(
            Arc::ptr_eq(
                &config,
                &configs.for_local_ip(ip("::ffff:192.0.2.10")).unwrap()
            ),
            "a dual-stack listener's IPv4 client gets the IPv4 address's config"
        );
    }

    /// A resolver that implements only what the trait requires.
    #[derive(Debug)]
    struct MinimalResolver(Option<Arc<CertifiedKey>>);

    impl ResolvesServerCert for MinimalResolver {
        fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            None
        }
    }

    impl ResolvesServerCertByLocalIp for MinimalResolver {
        fn resolve_by_local_ip(&self, _local_ip: IpAddr) -> Option<Arc<CertifiedKey>> {
            self.0.clone()
        }
    }

    #[test]
    fn the_default_methods_never_hide_an_address_that_resolves() {
        let cert: IpCert = ip_cert("localhost", &[], &[], 9_999_999_999);
        let key: CertifiedKey =
            build_certified_key(&cert.data.cert_pem, &cert.data.key_pem, None).unwrap();
        let some = MinimalResolver(Some(Arc::new(key)));
        assert!(some.has_local_ip_certs());
        assert!(some.serves_local_ip(ip("192.0.2.10")));
        assert!(!MinimalResolver(None).serves_local_ip(ip("192.0.2.10")));
    }

    #[test]
    fn the_resolver_serves_an_address_exactly_when_it_resolves_it() {
        let cert: IpCert = ip_cert("localhost", &[], &[ip("192.0.2.10")], 9_999_999_999);
        let resolver = CertResolver::new();
        resolver.reload(vec![cert.data]).unwrap();
        for local_ip in ["192.0.2.10", "::ffff:192.0.2.10", "192.0.2.11", "::1"] {
            let local_ip: IpAddr = ip(local_ip);
            assert_eq!(
                ResolvesServerCertByLocalIp::serves_local_ip(&resolver, local_ip),
                resolver.resolve_by_local_ip(local_ip).is_some(),
                "{local_ip}"
            );
        }
    }

    #[test]
    fn has_local_ip_certs_follows_the_loaded_table() {
        let resolver = CertResolver::new();
        assert!(!resolver.has_local_ip_certs(), "an empty resolver");

        let dns_only: IpCert = ip_cert("example.com", &["example.com"], &[], 9_999_999_999);
        resolver.reload(vec![dns_only.data.clone()]).unwrap();
        assert!(!resolver.has_local_ip_certs(), "DNS SANs only");

        let with_ip: IpCert = ip_cert("localhost", &[], &[ip("192.0.2.10")], 9_999_999_999);
        resolver
            .reload(vec![dns_only.data.clone(), with_ip.data])
            .unwrap();
        assert!(
            resolver.has_local_ip_certs(),
            "a certificate with an IP SAN"
        );

        resolver.reload(vec![dns_only.data]).unwrap();
        assert!(
            !resolver.has_local_ip_certs(),
            "a reload that drops the IP certificate"
        );
    }

    #[test]
    fn no_certificate_for_an_address_no_certificate_carries() {
        let dns_only: IpCert = ip_cert("example.com", &["example.com"], &[], 9_999_999_999);
        let resolver = CertResolver::new();
        resolver.reload(vec![dns_only.data]).unwrap();

        assert_eq!(served_der(&resolver, ip("127.0.0.1")), None);
        assert_eq!(served_der(&resolver, ip("::1")), None);
    }

    /// The IP index comes from the leaf, not from `san_domains`: an
    /// address string in `san_domains` (which no part of Lorica writes
    /// there) does not make a certificate servable by IP.
    #[test]
    fn the_ip_index_is_derived_from_the_certificate_not_from_san_domains() {
        let mut cert: IpCert = ip_cert("localhost", &["localhost"], &[], 9_999_999_999);
        cert.data.san_domains.push("192.0.2.99".to_string());
        let resolver = CertResolver::new();
        resolver.reload(vec![cert.data]).unwrap();

        assert_eq!(served_der(&resolver, ip("192.0.2.99")), None);
    }

    #[test]
    fn the_longest_lived_certificate_for_an_address_is_served_first() {
        let address: IpAddr = ip("192.0.2.10");
        let short: IpCert = ip_cert("short.example", &[], &[address], 1_000);
        let long: IpCert = ip_cert("long.example", &[], &[address], 9_000);
        let resolver = CertResolver::new();
        resolver
            .reload(vec![short.data.clone(), long.data.clone()])
            .unwrap();
        assert_eq!(served_der(&resolver, address), Some(long.der.clone()));

        resolver.reload(vec![long.data, short.data]).unwrap();
        assert_eq!(
            served_der(&resolver, address),
            Some(long.der),
            "the order of the rows does not decide"
        );
    }

    /// A certificate served by IP must carry the same fresh staple as
    /// when its name is sent as SNI, and a certificate whose staple is
    /// missing keeps the one it had.
    #[test]
    fn a_staple_refresh_reaches_the_ip_index() {
        let stapled: IpCert = ip_cert(
            "stapled.example.com",
            &[],
            &[ip("192.0.2.10")],
            9_999_999_999,
        );
        let mut kept: IpCert =
            ip_cert("kept.example.com", &[], &[ip("2001:db8::1")], 9_999_999_999);
        kept.data.ocsp_response = Some(vec![0xBB]);
        let resolver = CertResolver::new();
        resolver
            .reload(vec![stapled.data.clone(), kept.data])
            .unwrap();
        assert_eq!(resolver.ip_staple_for(ip("192.0.2.10")), None);

        let fresh: Vec<u8> = vec![0x30, 0x03, 0x0A, 0x01, 0x00];
        let stats: RefreshStats =
            resolver.refresh_staples(&staples_of(&[(&stapled, fresh.clone())]));

        assert_eq!(stats.refreshed, 1);
        assert_eq!(stats.unchanged, 1);
        assert_eq!(
            resolver.ip_staple_for(ip("192.0.2.10")),
            Some(fresh.clone())
        );
        assert_eq!(
            resolver.ip_staple_for(ip("192.0.2.10")),
            resolver.staple_for("stapled.example.com"),
            "the IP path and the SNI path serve the same staple"
        );
        assert_eq!(resolver.ip_staple_for(ip("2001:db8::1")), Some(vec![0xBB]));
    }

    /// Whether a real ClientHello naming `name` gets a certificate from
    /// `resolver`: the server side of an in-memory handshake fails while
    /// processing the hello exactly when `resolve` answers `None`.
    fn served_by_handshake(resolver: &Arc<CertResolver>, name: &str) -> bool {
        let server: ServerConfig =
            ServerConfig::builder_with_provider(crate::http_client::crypto_provider())
                .with_safe_default_protocol_versions()
                .expect("test setup: versions")
                .with_no_client_auth()
                .with_cert_resolver(Arc::clone(resolver) as Arc<dyn ResolvesServerCert>);
        let client: rustls::ClientConfig = crate::http_client::config_builder()
            .dangerous()
            .with_custom_certificate_verifier(crate::http_client::accept_any_server())
            .with_no_client_auth();
        let mut client = rustls::ClientConnection::new(
            Arc::new(client),
            rustls_pki_types::ServerName::try_from(name.to_owned()).expect("test setup: name"),
        )
        .expect("test setup: client");
        let mut server =
            rustls::ServerConnection::new(Arc::new(server)).expect("test setup: server");
        let mut hello: Vec<u8> = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut hello).expect("in memory");
        }
        let mut flight: &[u8] = &hello;
        while !flight.is_empty() {
            server.read_tls(&mut flight).expect("in memory");
        }
        server.process_new_packets().is_ok()
    }

    #[test]
    fn lookup_keys_are_the_name_then_its_one_label_wildcard() {
        assert_eq!(
            lookup_keys("a.b.example.com"),
            (
                "a.b.example.com".to_string(),
                Some("*.b.example.com".to_string())
            )
        );
        assert_eq!(
            lookup_keys("APP.Example.COM"),
            (
                "app.example.com".to_string(),
                Some("*.example.com".to_string())
            )
        );
        assert_eq!(lookup_keys("localhost"), ("localhost".to_string(), None));
        let long: String = format!("a{}", ".b".repeat(128));
        assert_eq!(
            lookup_keys(&long),
            (long.clone(), None),
            "no wildcard key past 256 bytes"
        );
    }

    #[test]
    fn serves_server_name_agrees_with_resolve() {
        let exact: IpCert = ip_cert("app.example.com", &["app.example.com"], &[], 9_999_999_999);
        let wildcard: IpCert = ip_cert(
            "*.wild.example.com",
            &["*.wild.example.com"],
            &[],
            9_999_999_999,
        );
        let resolver: Arc<CertResolver> = Arc::new(CertResolver::new());
        resolver.reload(vec![exact.data, wildcard.data]).unwrap();
        for (name, served) in [
            ("app.example.com", true),
            ("a.wild.example.com", true),
            ("a.b.wild.example.com", false),
            ("APP.Example.COM", true),
            ("A.Wild.Example.Com", true),
            ("unknown.example.org", false),
            ("wild.example.com", false),
        ] {
            assert_eq!(
                served_by_handshake(&resolver, name),
                served,
                "{name}: the handshake"
            );
            assert_eq!(
                ResolvesServerCertByLocalIp::serves_server_name(&*resolver, name),
                served,
                "{name}: serves_server_name"
            );
        }
    }

    #[test]
    fn the_default_serves_server_name_never_hides_a_certificate() {
        assert!(MinimalResolver(None).serves_server_name("app.example.com"));
    }
}
