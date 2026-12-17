# TLS certificate resolver lifecycle

The SNI certificate resolver (`lorica-tls::cert_resolver::CertResolver`)
selects a `rustls` `CertifiedKey` per TLS handshake from the SNI
hostname. It is lock-free on the read path (`arc-swap`) and hot-swapped
on config change with no dropped connections.

As of v1.6.0 (Story 8.5) the resolver has two write paths:

1. **Reload** swaps certificate bodies.
2. **OCSP refresh** swaps OCSP staples.

Each builds the next table from the current one and publishes it with
one `arc-swap`. They take turns on a mutex the resolver owns, so neither
publishes a table built from one the other has replaced meanwhile (a
refresh never brings back a certificate a reload removed), and neither
holds it across the network.

## Which certificates the resolver serves

`lorica::reload::served_certificate_ids` names them: each route's
`certificate_id`, and each terminating stream's
`tls_terminate.certificate_ids`, since such a stream answers from this
resolver. A stream's upstream client certificate is presented, never
served, and is not among them. The reload, both boot loaders
(single-process and worker) and the OCSP refresh loop all read this one
set.

## Reload: certificate bodies only

`lorica::reload::reload_cert_resolver` is called on every config change
(single-process `config_reload_rx` watch, worker two-phase
`ConfigReloadCommit` RPC, legacy `ConfigReload` fallback). It:

1. Reads the certificates the resolver serves from the store.
2. Builds `CertData` with `ocsp_response: None` - **no OCSP fetch on
   this path**.
3. Calls `CertResolver::reload`, which is partial-tolerant: a malformed
   row (truncated key, wrong encryption key, mismatched cert/key pair)
   is logged and skipped, and the rest of the batch still publishes.
   `ReloadStats::skipped_domains` names each skipped vhost. A
   certificate whose leaf (`LeafFingerprint`, the SHA-256 of the leaf)
   is loaded already keeps the staple it is served with; a new leaf, a
   renewal included, starts without one.
4. Publishes the new table with a single `arc-swap`.
5. Fires `OCSP_REFRESH_NOTIFY` so the background loop staples the new
   certs within a few seconds.

Before v1.6.0 the reload fetched OCSP staples inline with a
10 s-per-responder timeout, so a slow or unreachable responder delayed
the TLS listener from serving a freshly installed certificate by up to
10 seconds. Deferring OCSP off this path makes a new cert observable on
the listener in ~200 ms.

## OCSP refresh: background task

`lorica::startup::spawn_ocsp_refresh_loop` runs once per process that
owns a resolver (single-process, and each worker in worker mode). Its
schedule, `lorica_tls::ocsp::StapleSchedule`, holds every rule below
and is told the time and the outcomes, so each rule is unit-tested
without a clock or a network. Each pass (`OcspRefresh::pass`):

1. Starts at process start, immediately when `OCSP_REFRESH_NOTIFY` fires
   after a reload, and otherwise when the schedule next needs one, the
   wait it gives lying between `MIN_WAKE_INTERVAL` and
   `REFRESH_PERIOD`.
2. Withdraws, before it touches the store, each staple that nothing
   replaced and that is within its withdrawal lead of expiring: the
   longest a pass can start late plus the longest one fetch can take
   (`LONGEST_FETCH`). A strict client refuses an expired staple, where
   it soft-fails on a missing one. The decision rests on the schedule
   and the clock alone, so a store slow to answer or failing to list
   keeps no expiring staple served. The schedule also looks after each
   fetch, so a long pass over many slow responders withdraws in time
   too. A staple expires at the response's nextUpdate, or
   `LIFETIME_WITHOUT_NEXT_UPDATE` after its thisUpdate when it has none
   (refused outright when that is already past), and never later than
   the notAfter of the delegated responder that signed it.
3. Re-reads the certificates the resolver serves from the store,
   without their private keys, and ends the pass there if the read
   failed: a failed read is warned about like a failed fetch (when new
   or changed, then once per `FAILURE_REWARN_AFTER`), and counts as a
   look for the rows of point 4, for a certificate the schedule has not
   met yet too (the first pass at boot, the first after a reload
   installed it): it is looked for again `UNFETCHABLE_RECHECK` later,
   not `REFRESH_PERIOD`. The wait on the store's lock is not bounded,
   so while it lasts the pass still withdraws each staple when it falls
   due.
4. Plans over every certificate the resolver has loaded, whether or not
   a stored row still names it: one whose row is gone keeps its
   schedule and its staple is withdrawn on time; it is not fetched, the
   loop reads the store again `UNFETCHABLE_RECHECK` later to look for
   its row (a failing reload sends no notice when the row comes back),
   and it is fetched at the next pass once its row is back. A staple
   the resolver serves that the schedule gave nothing for (carried over a
   reload after the schedule let the certificate go) is one whose age
   it does not know, and is withdrawn at once. A certificate a reload
   installed while the store was being read, which that read may not
   list, is left to the pass the reload's notice starts rather than
   taken for one whose row is gone.
5. Fetches only what is due, a few at a time: a certificate never
   fetched, one whose staple is halfway through its validity, one the
   resolver serves without the staple the schedule gave it (a reload
   removed it and loaded it again), and one whose earlier fetch failed
   and whose retry has come. A failed refresh is retried several times
   within the validity left, no sooner than `MIN_WAKE_INTERVAL` apart,
   so a responder briefly down is asked again before the staple goes. A
   certificate with no staple is retried on a backoff that doubles from
   `MIN_WAKE_INTERVAL` up to `REFRESH_PERIOD`; one whose staple was just
   withdrawn is fetched at the next wake. A certificate naming no OCSP
   responder is looked at again after `REFRESH_PERIOD`.
6. Each fetch goes over the shared `OCSP_CLIENT` connection pool
   (redirects disabled - the responder URL comes from the
   attacker-influenced AIA extension), as a task of its own: one that
   panics counts as a failed fetch, and the loop goes on. It is given
   every stored row of the leaf, by certificate id, passing over a row
   whose bundle does not decode. The request names the certificate by
   its issuer: the first certificate that signed the leaf among the
   rest of the rows' bundles, the issuers stored with them
   (`issuer_cert_pem`, one certificate per row, filled for an AD CS
   certificate whose root signed it directly, whose chain is served
   without that root), and the certificates at the leaf's first
   `http(s)` caIssuers URLs (`MAX_CA_ISSUERS_URLS`), cached per URL. The
   response is stapled only once `lorica_tls::ocsp_verify::verify_response`
   accepts it for that leaf and issuer, and as it rebuilds it from what
   it verified: the envelope, signatureAlgorithm and signature are
   written anew in DER, and the certificates the signature does not
   cover are dropped but for the delegated responder that signed. A
   response older than the one served is not stapled. A revoked status
   is stapled, and warned about.
7. Logs each outcome with the certificate ids and domains it concerns:
   a revoked status as a warning, a failure as a warning when it is new
   for that certificate, differs from its last one, or was warned about
   `FAILURE_REWARN_AFTER` ago, and at debug level in between. A fetch
   that panics is such a failure, its reason only that the fetch
   panicked: the start of the panic message's first line, bounded, is
   logged beside it but not compared: a panic is a bug whatever its
   message, so every panic of one certificate's fetch is one repeated
   failure, a panic with another message included. Each staple
   withdrawn is a warning naming its certificate by the ids and domains
   of the last read that found its rows, or, when no read did, by the
   names the resolver served it under as it withdrew the staple; one
   pass names a bounded number, however many publications they were
   withdrawn in, and its end counts the rest in one warning. A pass
   that refreshed or withdrew a staple ends with one info line counting
   them; a pass that changed nothing logs no such line.
8. Calls `CertResolver::refresh_staples` as soon as a fetch ends, so a
   new staple, or a revoked status, is served without waiting for the
   rest of the pass, with the staples keyed by
   certificate (`LeafFingerprint`), never by name, so two certificates
   sharing a name each keep their own response. It builds one new
   `CertifiedKey` per key the reload loaded, so two rows holding the
   same leaf each keep their own chain, from the already parsed chain
   and the `Arc`-shared signing key (no PEM re-parse), shared by every
   name and IP address that row is served under, then publishes the
   whole table with one `arc-swap`. A withdrawal is a
   `StapleUpdate::Withdraw`.

In-flight TLS handshakes are unaffected by either swap: they keep
serving the `CertifiedKey` they already negotiated.

## Metrics

- `lorica_cert_resolver_reload_total{result="ok|fail"}` - reload
  outcomes (per-worker aggregated).
- `lorica_ocsp_refresh_total{result="ok|revoked|fail"}` - background
  staple fetches by outcome: a good staple, a revoked one (stapled
  too), or no staple (per-worker aggregated). A certificate naming no
  responder is not counted.
- `lorica_cert_resolver_active_domains` - distinct domains served,
  refreshed supervisor-side from the store on every `/metrics` scrape.
- `lorica_cert_resolver_pending_ocsp_seconds{domain}` - seconds since a
  domain last received a fresh staple (0 right after a refresh). Set
  in-process by the loop, which drops the series of a domain no served
  certificate names; like every runtime gauge it is authoritative
  in single-process mode and not shipped to the supervisor in worker
  mode (the cross-worker OCSP signal there is `ocsp_refresh_total`).
