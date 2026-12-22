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

//! A detect stream (Story 12.15) through the TCP engine, against real
//! sockets (Linux): each protocol of the closed set reaches its own rule's
//! backend with the bytes it sent replayed unchanged, unknown bytes and
//! slow or silent clients end as the I/O matrix says, a silent client
//! reaches the silent rule's one backend, and the HTTPS hairpin connects
//! only while this node's HTTPS listener trusts loopback.
//!
//! The signatures themselves, byte vector by byte vector, are the unit
//! tests of `lorica_stream::detect`.

#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use lorica_config::listen_ports::ReservedPorts;
use lorica_config::models::{
    Backend, Stream, StreamBackend, StreamEndReason, StreamMatchRule, StreamMatcher,
    StreamProtocol, StreamProxyProtocol, StreamRefusal, StreamTlsMode,
};
use lorica_core::protocols::proxy_protocol::{parse, Addresses, Parsed, V2_SIGNATURE};
use lorica_stream::counters::{ClientHelloOutcome, ProxyHeaderOutcome, StreamCountersSnapshot};
use lorica_stream::{
    AcceptedConnection, BoundPorts, CapsRegistry, ConnectionRecord, ConnectionTracker,
    NodeCapsRegions, RefusalRecord, ResolverCache, SourceGate, StreamCounters, StreamHandler,
    StreamTable, TcpEngine, TcpEngineParts,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::Instant;

mod common;

use common::{backend, Breaker, Dns, Gate, Selector, EVENT_WAIT};

const STREAM_ID: &str = "d";
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

// ---- the harness -----------------------------------------------------

struct Harness {
    engine: TcpEngine,
    records: mpsc::UnboundedReceiver<ConnectionRecord>,
    refusals: mpsc::UnboundedReceiver<RefusalRecord>,
    counters: Arc<StreamCounters>,
    gate: Arc<Gate>,
    node: Mutex<NodeCapsRegions>,
    caps: CapsRegistry,
    table: Arc<Mutex<Arc<StreamTable>>>,
    listen: SocketAddr,
}

impl Harness {
    async fn new(reserved_ports: Option<ReservedPorts>) -> Self {
        let counters = Arc::new(StreamCounters::new());
        let gate = Arc::new(Gate::default());
        let (observer, observed) = common::observer();
        let tracker = ConnectionTracker::new();
        let _ = observed.tracker.set(tracker.clone());
        let engine = TcpEngine::new(TcpEngineParts {
            selector: Arc::new(Selector::first()),
            breaker: Arc::new(Breaker::default()),
            resolver: ResolverCache::new(Arc::new(Dns::default()), Arc::clone(&counters)),
            counters: Arc::clone(&counters),
            observer,
            reserved_ports,
            source_gate: Arc::clone(&gate) as Arc<dyn SourceGate>,
        });
        let table: Arc<Mutex<Arc<StreamTable>>> = Arc::default();
        let caps = CapsRegistry::new();
        let listener = TcpListener::bind((LOOPBACK, 0)).await.unwrap();
        let listen = listener.local_addr().unwrap();
        {
            let (engine, table, caps) = (engine.clone(), Arc::clone(&table), caps.clone());
            let bound = BoundPorts::new();
            tokio::spawn(async move {
                loop {
                    let (stream, peer) = listener.accept().await.unwrap();
                    let table = Arc::clone(&table.lock().unwrap());
                    let snapshot = table.stream(STREAM_ID).expect("test setup: a stream");
                    let tracked = tracker.register(1, snapshot);
                    tokio::spawn(engine.handle(AcceptedConnection {
                        stream,
                        peer,
                        bind_gen: 1,
                        tracked,
                        table,
                        bound_ports: bound.clone(),
                        caps: caps.clone(),
                    }));
                }
            });
        }
        Harness {
            engine,
            records: observed.records,
            refusals: observed.refusals,
            counters,
            gate,
            node: Mutex::new(NodeCapsRegions::new(1)),
            caps,
            table,
            listen,
        }
    }

    /// Serve `stream` with `links`, each a backend and the rule it serves.
    fn set(&self, stream: Stream, links: Vec<(Backend, Option<&str>)>) {
        let rows: Vec<StreamBackend> = links
            .iter()
            .map(|(backend, rule)| {
                let mut link = StreamBackend::primary(&stream.id, &backend.id);
                link.rule = rule.map(str::to_string);
                link
            })
            .collect();
        common::adopt_region(&mut self.node.lock().unwrap(), &self.caps, &stream);
        let backends = links.into_iter().map(|(backend, _)| backend).collect();
        let table = StreamTable::with_backends(vec![stream], &rows, backends);
        self.engine.table_changed(&table);
        *self.table.lock().unwrap() = Arc::new(table);
    }

    async fn connect(&self) -> TcpStream {
        TcpStream::connect(self.listen).await.unwrap()
    }

    async fn record(&mut self) -> ConnectionRecord {
        common::next(&mut self.records, "a connection record").await
    }

    async fn refusal(&mut self) -> RefusalRecord {
        common::next(&mut self.refusals, "a refusal row").await
    }

    fn stats(&self) -> StreamCountersSnapshot {
        self.counters
            .snapshot()
            .streams
            .get(STREAM_ID)
            .cloned()
            .unwrap_or_default()
    }

    fn rule_matched(&self, rule: &str) -> u64 {
        self.counters
            .snapshot()
            .rules
            .get(&(STREAM_ID.to_string(), rule.to_string()))
            .map_or(0, |r| r.matched)
    }
}

// ---- backends and clients --------------------------------------------

/// Collects each connection's bytes until EOF and hands them over.
async fn sink() -> (SocketAddr, mpsc::UnboundedReceiver<Vec<u8>>) {
    let listener = TcpListener::bind((LOOPBACK, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut all = Vec::new();
                let _ = socket.read_to_end(&mut all).await;
                let _ = tx.send(all);
            });
        }
    });
    (addr, rx)
}

/// A server-first backend: writes `banner` on accept, then reads to EOF.
async fn banner_server(banner: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind((LOOPBACK, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let _ = socket.write_all(banner).await;
                let mut rest = Vec::new();
                let _ = socket.read_to_end(&mut rest).await;
            });
        }
    });
    addr
}

async fn read_to_end(client: &mut TcpStream) -> Vec<u8> {
    let mut all = Vec::new();
    tokio::time::timeout(EVENT_WAIT, client.read_to_end(&mut all))
        .await
        .expect("EOF in time")
        .ok();
    all
}

/// The first flight of a rustls client naming `server` (an IP literal
/// sends no SNI) and offering `alpn`.
fn client_hello(server: &str, alpn: &[&str]) -> Vec<u8> {
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    let mut client = rustls::ClientConnection::new(
        Arc::new(config),
        rustls::pki_types::ServerName::try_from(server.to_owned()).unwrap(),
    )
    .unwrap();
    let mut wire = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut wire).unwrap();
    }
    wire
}

// ---- streams ---------------------------------------------------------

fn rule(name: &str, matcher: StreamMatcher) -> StreamMatchRule {
    StreamMatchRule {
        name: name.to_string(),
        matcher,
    }
}

fn tls_rule(name: &str, server_names: &[&str], alpn: &[&str]) -> StreamMatchRule {
    rule(
        name,
        StreamMatcher::Tls {
            server_names: server_names.iter().map(|n| n.to_string()).collect(),
            alpn: alpn.iter().map(|a| a.to_string()).collect(),
        },
    )
}

/// A detect stream on loopback, local backends allowed, with `rules`
/// and a read deadline of `deadline_ms`.
fn detect_stream(rules: Vec<StreamMatchRule>, deadline_ms: u32) -> Stream {
    let mut s = Stream::new(
        STREAM_ID.into(),
        "shared".into(),
        StreamProtocol::Tcp,
        LOOPBACK,
        1,
        1,
        Utc::now(),
    );
    s.allow_local_backend = true;
    s.tls_mode = StreamTlsMode::Detect;
    s.match_rules = rules;
    s.clienthello_timeout_ms = Some(deadline_ms);
    s
}

/// The sinks of [`every_protocol`]'s rules, by rule name.
type Sinks = HashMap<String, mpsc::UnboundedReceiver<Vec<u8>>>;

/// A detect stream with a rule per protocol kind, and two `tls` rules for
/// `db.example.com` (with and without ALPN `postgresql`), each rule
/// linked to a sink of its own, `b-<rule>`.
async fn every_protocol(h: &Harness) -> Sinks {
    let rules = vec![
        tls_rule("pg-direct", &["db.example.com"], &["postgresql"]),
        tls_rule("web", &["db.example.com"], &[]),
        rule("ssh", StreamMatcher::Ssh {}),
        rule("postgresql", StreamMatcher::Postgresql {}),
        rule("http1", StreamMatcher::Http1 {}),
        rule("http2", StreamMatcher::Http2 {}),
        rule("rdp", StreamMatcher::Rdp {}),
        rule("openvpn", StreamMatcher::Openvpn {}),
    ];
    let mut sinks = Sinks::new();
    let mut links = Vec::new();
    for rule in &rules {
        let (addr, rx) = sink().await;
        sinks.insert(rule.name.clone(), rx);
        links.push((
            backend(&format!("b-{}", rule.name), addr),
            rule.name.clone(),
        ));
    }
    let links = links
        .iter()
        .map(|(backend, rule)| (backend.clone(), Some(rule.as_str())))
        .collect();
    h.set(detect_stream(rules, 5_000), links);
    sinks
}

/// Send `bytes`, close the write side, and check they reached `rule`'s
/// backend unchanged with `detected` as the detected protocol.
async fn routes_to(
    h: &mut Harness,
    sinks: &mut Sinks,
    bytes: &[u8],
    rule: &str,
    detected: &str,
) -> ConnectionRecord {
    let mut client = h.connect().await;
    client.write_all(bytes).await.unwrap();
    client.shutdown().await.unwrap();
    let got = common::next(sinks.get_mut(rule).unwrap(), "the backend's bytes").await;
    assert_eq!(got, bytes, "replayed unchanged to `{rule}`");
    let record = h.record().await;
    assert_eq!(
        record.backend_id.as_deref(),
        Some(format!("b-{rule}").as_str())
    );
    assert_eq!(record.detected_protocol.as_deref(), Some(detected));
    assert_eq!(record.bytes_upload, bytes.len() as u64);
    assert_eq!(h.rule_matched(rule), 1);
    record
}

// ---- the I/O matrix --------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_reaches_the_ssh_rule() {
    let mut h = Harness::new(None).await;
    let mut sinks = every_protocol(&h).await;
    routes_to(&mut h, &mut sinks, b"SSH-2.0-OpenSSH_9.6\r\n", "ssh", "ssh").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_hello_is_routed_by_its_server_name_as_passthrough_would() {
    let mut h = Harness::new(None).await;
    let mut sinks = every_protocol(&h).await;
    let record = routes_to(
        &mut h,
        &mut sinks,
        &client_hello("db.example.com", &["h2"]),
        "web",
        "tls",
    )
    .await;
    let tls = record.tls.expect("a TLS record");
    assert_eq!(tls.server_name.as_deref(), Some("db.example.com"));
    assert_eq!(tls.rule.as_deref(), Some("web"));
    assert_eq!(tls.mode, StreamTlsMode::Detect);
}

/// PostgreSQL 17 `sslnegotiation=direct`: a ClientHello with an SNI and
/// ALPN `postgresql`, through the `tls` matcher.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgresql_direct_ssl_reaches_the_tls_rule_on_its_server_name_and_alpn() {
    let mut h = Harness::new(None).await;
    let mut sinks = every_protocol(&h).await;
    routes_to(
        &mut h,
        &mut sinks,
        &client_hello("db.example.com", &["postgresql"]),
        "pg-direct",
        "tls",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_postgresql_ssl_request_reaches_the_postgresql_rule() {
    let mut h = Harness::new(None).await;
    let mut sinks = every_protocol(&h).await;
    // Int32(8) Int32(80877103), PostgreSQL protocol "Message Formats".
    let ssl_request = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];
    routes_to(&mut h, &mut sinks, &ssl_request, "postgresql", "postgresql").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_postgresql_startup_message_reaches_the_postgresql_rule() {
    let mut h = Harness::new(None).await;
    let mut sinks = every_protocol(&h).await;
    let params = b"user\0postgres\0database\0postgres\0\0";
    let mut startup = u32::try_from(8 + params.len())
        .unwrap()
        .to_be_bytes()
        .to_vec();
    // Protocol 3.0: 196608 (PostgreSQL protocol, "StartupMessage").
    startup.extend_from_slice(&196_608u32.to_be_bytes());
    startup.extend_from_slice(params);
    routes_to(&mut h, &mut sinks, &startup, "postgresql", "postgresql").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http1_and_http2_reach_their_rules_as_bytes() {
    let mut h = Harness::new(None).await;
    let mut sinks = every_protocol(&h).await;
    routes_to(
        &mut h,
        &mut sinks,
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        "http1",
        "http1",
    )
    .await;
    routes_to(
        &mut h,
        &mut sinks,
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00",
        "http2",
        "http2",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rdp_and_openvpn_reach_their_rules() {
    let mut h = Harness::new(None).await;
    let mut sinks = every_protocol(&h).await;
    // TPKT (T.123) of 19 bytes carrying an X.224 Connection Request and
    // an RDP negotiation request (MS-RDPBCGR 2.2.1.1).
    let rdp = [
        0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0, 0, 0, 0, 0, 0x01, 0x00, 0x08, 0x00, 0x03, 0, 0, 0,
    ];
    routes_to(&mut h, &mut sinks, &rdp, "rdp", "rdp").await;
    // Length 14, P_CONTROL_HARD_RESET_CLIENT_V2 on key id 0, a session
    // id, an empty ack array and packet id 0.
    let openvpn = [0x00, 0x0e, 0x38, 1, 2, 3, 4, 5, 6, 7, 8, 0x00, 0, 0, 0, 0];
    routes_to(&mut h, &mut sinks, &openvpn, "openvpn", "openvpn").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn random_bytes_are_refused_no_match_and_counted() {
    let mut h = Harness::new(None).await;
    let mut sinks = every_protocol(&h).await;
    let started = Instant::now();
    let mut client = h.connect().await;
    let from = client.local_addr().unwrap();
    let _ = client.write_all(b"\xde\xad\xbe\xef not a protocol").await;
    assert!(read_to_end(&mut client).await.is_empty());
    let row = h.refusal().await;
    assert_eq!((row.refusal, row.client), (StreamRefusal::NoMatch, from));
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "refused at once, well within the read deadline"
    );
    assert_eq!(h.stats().refused.get(&StreamRefusal::NoMatch), Some(&1));
    for (rule, rx) in &mut sinks {
        assert!(rx.try_recv().is_err(), "`{rule}` got nothing");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_hello_no_tls_rule_matches_is_refused_no_match() {
    let mut h = Harness::new(None).await;
    let _sinks = every_protocol(&h).await;
    let mut client = h.connect().await;
    let _ = client
        .write_all(&client_hello("other.example.com", &[]))
        .await;
    assert!(read_to_end(&mut client).await.is_empty());
    assert_eq!(h.refusal().await.refusal, StreamRefusal::NoMatch);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_client_ends_detection_timeout_at_the_read_deadline() {
    let mut h = Harness::new(None).await;
    let (addr, _rx) = sink().await;
    h.set(
        detect_stream(vec![rule("ssh", StreamMatcher::Ssh {})], 1_000),
        vec![(backend("b1", addr), Some("ssh"))],
    );
    let started = Instant::now();
    let mut client = h.connect().await;
    client.write_all(b"SS").await.unwrap();
    let record = h.record().await;
    let took = started.elapsed();
    assert_eq!(record.end_reason, StreamEndReason::DetectionTimeout);
    assert!(
        took >= Duration::from_millis(900) && took < Duration::from_millis(3_000),
        "{took:?}"
    );
    assert_eq!(record.backend_id, None);
    assert_eq!(record.detected_protocol, None);
    assert_eq!(h.stats().pending, 0, "the pending slot is given back");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_client_without_a_silent_rule_ends_detection_timeout() {
    let mut h = Harness::new(None).await;
    let (addr, _rx) = sink().await;
    h.set(
        detect_stream(vec![rule("http1", StreamMatcher::Http1 {})], 1_000),
        vec![(backend("b1", addr), Some("http1"))],
    );
    let started = Instant::now();
    let _client = h.connect().await;
    let record = h.record().await;
    assert_eq!(record.end_reason, StreamEndReason::DetectionTimeout);
    assert!(started.elapsed() >= Duration::from_millis(900));
    assert_eq!(h.stats().silent_client_matched, 0);
}

/// A server-first client (SMTP) sends nothing: after `after_ms` it
/// reaches the silent rule's one backend, which speaks first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_client_reaches_the_silent_rule_s_backend_and_is_counted() {
    const BANNER: &[u8] = b"220 mail.example.com ESMTP\r\n";
    let mut h = Harness::new(None).await;
    let banner = banner_server(BANNER).await;
    let (other, _rx) = sink().await;
    h.set(
        detect_stream(
            vec![
                rule("http1", StreamMatcher::Http1 {}),
                rule("smtp", StreamMatcher::SilentClient { after_ms: 200 }),
            ],
            2_000,
        ),
        vec![
            (backend("b-http1", other), Some("http1")),
            (backend("b-smtp", banner), Some("smtp")),
        ],
    );
    let started = Instant::now();
    let mut client = h.connect().await;
    let mut got = vec![0u8; BANNER.len()];
    tokio::time::timeout(EVENT_WAIT, client.read_exact(&mut got))
        .await
        .expect("the banner in time")
        .unwrap();
    let took = started.elapsed();
    assert_eq!(got, BANNER);
    assert!(
        took >= Duration::from_millis(180) && took < Duration::from_millis(1_900),
        "after after_ms, before the read deadline: {took:?}"
    );
    client.shutdown().await.unwrap();
    let record = h.record().await;
    assert_eq!(record.backend_id.as_deref(), Some("b-smtp"));
    assert_eq!(record.detected_protocol.as_deref(), Some("silent_client"));
    assert_eq!(record.bytes_upload, 0);
    assert_eq!(h.stats().silent_client_matched, 1);
    assert_eq!(h.rule_matched("smtp"), 1);
}

/// The silent rule fires only on zero bytes: a client that sent a byte
/// and stalls is a slow client, never a silent one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_sent_a_byte_is_never_taken_for_silent() {
    let mut h = Harness::new(None).await;
    let banner = banner_server(b"220 ready\r\n").await;
    h.set(
        detect_stream(
            vec![
                rule("http1", StreamMatcher::Http1 {}),
                rule("smtp", StreamMatcher::SilentClient { after_ms: 200 }),
            ],
            1_000,
        ),
        vec![(backend("b-smtp", banner), Some("smtp"))],
    );
    let mut client = h.connect().await;
    client.write_all(b"G").await.unwrap();
    let record = h.record().await;
    assert_eq!(record.end_reason, StreamEndReason::DetectionTimeout);
    assert_eq!(h.stats().silent_client_matched, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_untrusted_peer_opening_with_a_proxy_signature_is_refused_as_such() {
    let mut h = Harness::new(None).await;
    let (addr, _rx) = sink().await;
    let mut s = detect_stream(vec![rule("http1", StreamMatcher::Http1 {})], 1_000);
    s.proxy_protocol_accept = true;
    s.proxy_protocol_trusted_cidrs = vec!["192.0.2.0/24".to_string()];
    h.set(s, vec![(backend("b1", addr), Some("http1"))]);
    let mut client = h.connect().await;
    client
        .write_all(b"PROXY TCP4 192.0.2.10 198.51.100.1 51000 443\r\n")
        .await
        .unwrap();
    let record = h.record().await;
    assert_eq!(record.end_reason, StreamEndReason::ProxyHeaderInvalid);
}

/// The "PROXY prefix still forming" arm: `PRO` is no rule's opening but
/// may still be a PROXY header, so the reader waits for the rest, then
/// refuses the header an untrusted peer sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_untrusted_peer_sending_a_proxy_header_in_pieces_is_refused_once_it_forms() {
    let mut h = Harness::new(None).await;
    let (addr, _rx) = sink().await;
    let mut s = detect_stream(vec![rule("http1", StreamMatcher::Http1 {})], 2_000);
    s.proxy_protocol_accept = true;
    s.proxy_protocol_trusted_cidrs = vec!["192.0.2.0/24".to_string()];
    h.set(s, vec![(backend("b1", addr), Some("http1"))]);
    let mut client = h.connect().await;
    client.write_all(b"PRO").await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = client
        .write_all(b"XY TCP4 192.0.2.10 198.51.100.1 51000 443\r\n")
        .await;
    let record = h.record().await;
    assert_eq!(record.end_reason, StreamEndReason::ProxyHeaderInvalid);
    assert_eq!(
        h.stats()
            .proxy_header
            .get(&ProxyHeaderOutcome::RefusedUntrustedPeer),
        Some(&1)
    );
}

/// A client routed by the silent rule has sent nothing yet, so its first
/// bytes are still classified: an untrusted peer that waits out
/// `after_ms`, then opens with a PROXY signature, ends
/// `proxy_header_invalid` with none of its bytes reaching the backend,
/// whichever version it claims.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_untrusted_peer_silent_then_sending_a_proxy_signature_is_refused_as_such() {
    let mut h = Harness::new(None).await;
    let (addr, mut received) = sink().await;
    let mut s = detect_stream(
        vec![
            rule("http1", StreamMatcher::Http1 {}),
            rule("smtp", StreamMatcher::SilentClient { after_ms: 200 }),
        ],
        2_000,
    );
    s.proxy_protocol_accept = true;
    s.proxy_protocol_trusted_cidrs = vec!["192.0.2.0/24".to_string()];
    h.set(s, vec![(backend("b-smtp", addr), Some("smtp"))]);
    let v1 = b"PROXY TCP4 192.0.2.10 198.51.100.1 51000 443\r\n".to_vec();
    let v2 = [V2_SIGNATURE.as_slice(), &[0x21, 0x11, 0x00, 0x0c]].concat();
    for (round, header) in [v1, v2].into_iter().enumerate() {
        let nth = round as u64 + 1;
        let mut client = h.connect().await;
        tokio::time::sleep(Duration::from_millis(400)).await;
        let _ = client.write_all(&header).await;
        let got = common::next(&mut received, "the backend's EOF").await;
        assert!(got.is_empty(), "nothing reached the backend: {got:?}");
        assert_eq!(h.stats().silent_client_matched, nth);
        assert_eq!(
            h.stats()
                .proxy_header
                .get(&ProxyHeaderOutcome::RefusedUntrustedPeer),
            Some(&nth)
        );
        // Only the first such end of a log window hands a record.
        if nth == 1 {
            let record = h.record().await;
            assert_eq!(record.detected_protocol.as_deref(), Some("silent_client"));
            assert_eq!(record.end_reason, StreamEndReason::ProxyHeaderInvalid);
        }
    }
}

/// A detect stream that trusts loopback's PROXY headers.
fn behind_a_trusted_peer(rules: Vec<StreamMatchRule>, deadline_ms: u32) -> Stream {
    let mut s = detect_stream(rules, deadline_ms);
    s.proxy_protocol_accept = true;
    s.proxy_protocol_trusted_cidrs = vec!["127.0.0.0/8".to_string()];
    s
}

const CARRIED: &[u8] = b"PROXY TCP4 192.0.2.10 198.51.100.1 51000 443\r\n";

/// A trusted peer's header and the client's first bytes in one segment:
/// the bytes read past the header are what detection reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trusted_peer_s_header_and_the_first_bytes_in_one_write_are_detected() {
    let mut h = Harness::new(None).await;
    let (addr, mut received) = sink().await;
    h.set(
        behind_a_trusted_peer(vec![rule("ssh", StreamMatcher::Ssh {})], 2_000),
        vec![(backend("b-ssh", addr), Some("ssh"))],
    );
    let banner = b"SSH-2.0-OpenSSH_9.6\r\n";
    let mut client = h.connect().await;
    client
        .write_all(&[CARRIED, banner.as_slice()].concat())
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let got = common::next(&mut received, "the backend's bytes").await;
    assert_eq!(got, banner, "exactly the client's bytes");
    let record = h.record().await;
    assert_eq!(record.client, "192.0.2.10:51000".parse().unwrap());
    assert_eq!(record.detected_protocol.as_deref(), Some("ssh"));
}

/// The same with a silent rule beside: bytes that came with the header
/// are bytes, never silence.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_bytes_that_came_with_the_header_are_never_taken_for_silent() {
    let mut h = Harness::new(None).await;
    let (addr, mut received) = sink().await;
    let banner = banner_server(b"220 ready\r\n").await;
    h.set(
        behind_a_trusted_peer(
            vec![
                rule("http1", StreamMatcher::Http1 {}),
                rule("smtp", StreamMatcher::SilentClient { after_ms: 200 }),
            ],
            2_000,
        ),
        vec![
            (backend("b-http1", addr), Some("http1")),
            (backend("b-smtp", banner), Some("smtp")),
        ],
    );
    let request = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let mut client = h.connect().await;
    client
        .write_all(&[CARRIED, request.as_slice()].concat())
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let got = common::next(&mut received, "the backend's bytes").await;
    assert_eq!(got, request);
    assert_eq!(h.record().await.detected_protocol.as_deref(), Some("http1"));
    assert_eq!(h.stats().silent_client_matched, 0);
}

/// Silence counts from the end of the PROXY read: a trusted peer whose
/// header arrives after `after_ms`, its client's bytes soon after, is
/// not taken for silent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_proxy_header_does_not_eat_into_the_silent_delay() {
    let mut h = Harness::new(None).await;
    let (addr, mut received) = sink().await;
    let banner = banner_server(b"220 ready\r\n").await;
    h.set(
        behind_a_trusted_peer(
            vec![
                rule("http1", StreamMatcher::Http1 {}),
                rule("smtp", StreamMatcher::SilentClient { after_ms: 300 }),
            ],
            3_000,
        ),
        vec![
            (backend("b-http1", addr), Some("http1")),
            (backend("b-smtp", banner), Some("smtp")),
        ],
    );
    let mut client = h.connect().await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    client.write_all(CARRIED).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let request = b"GET / HTTP/1.1\r\n\r\n";
    client.write_all(request).await.unwrap();
    client.shutdown().await.unwrap();
    let got = common::next(&mut received, "the backend's bytes").await;
    assert_eq!(got, request);
    let record = h.record().await;
    assert_eq!(record.detected_protocol.as_deref(), Some("http1"));
    assert_eq!(h.stats().silent_client_matched, 0);
}

/// The TLS arm's counters and log fields on a detect stream: a
/// ClientHello without SNI offering ALPN `postgresql`, through a
/// `no_sni` rule.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_hello_without_sni_reaches_the_no_sni_rule_counted_and_logged() {
    let mut h = Harness::new(None).await;
    let (addr, mut received) = sink().await;
    let mut s = detect_stream(
        vec![
            rule(
                "nameless",
                StreamMatcher::NoSni {
                    alpn: vec!["postgresql".to_string()],
                },
            ),
            rule("ssh", StreamMatcher::Ssh {}),
        ],
        2_000,
    );
    s.no_sni_acknowledged = true;
    h.set(s, vec![(backend("b-nameless", addr), Some("nameless"))]);
    let hello = client_hello("192.0.2.10", &["postgresql"]);
    let mut client = h.connect().await;
    client.write_all(&hello).await.unwrap();
    client.shutdown().await.unwrap();
    let got = common::next(&mut received, "the backend's bytes").await;
    assert_eq!(got, hello);
    let record = h.record().await;
    assert_eq!(record.detected_protocol.as_deref(), Some("no_sni"));
    let tls = record.tls.expect("a TLS record");
    assert_eq!(tls.server_name, None);
    assert_eq!(tls.offered_alpn, vec![b"postgresql".to_vec()]);
    assert_eq!(tls.rule.as_deref(), Some("nameless"));
    let stats = h.stats();
    assert_eq!(stats.no_sni_matched, 1);
    assert_eq!(stats.clienthello.get(&ClientHelloOutcome::Parsed), Some(&1));
}

// ---- the HTTPS hairpin -------------------------------------------------

/// The node's reserved ports, its HTTPS listener on `https`.
fn reserved_with_https(https: u16) -> ReservedPorts {
    ReservedPorts {
        management: 1,
        http: 2,
        https,
        cluster: None,
        enrollment: None,
        automation: None,
    }
}

/// A detect stream on 443's behalf: a `tls` rule to this node's HTTPS
/// listener over loopback, the stream sending no PROXY header of its
/// own: the hairpin receives v2 regardless.
fn hairpin_stream() -> Stream {
    detect_stream(vec![tls_rule("web", &["app.example.com"], &[])], 5_000)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trusted_hairpin_reaches_the_https_listener_with_the_client_s_address() {
    let (https, mut received) = sink().await;
    let mut h = Harness::new(Some(reserved_with_https(https.port()))).await;
    h.gate.https_trusted.lock().unwrap().insert(LOOPBACK);
    h.set(
        hairpin_stream(),
        vec![(backend("https", https), Some("web"))],
    );
    let hello = client_hello("app.example.com", &[]);
    let mut client = h.connect().await;
    let from = client.local_addr().unwrap();
    client.write_all(&hello).await.unwrap();
    client.shutdown().await.unwrap();
    let wire = common::next(&mut received, "the HTTPS listener's bytes").await;
    let Ok(Parsed::Complete { header, consumed }) = parse(&wire) else {
        panic!("a PROXY header first: {wire:02x?}");
    };
    let Addresses::Tcp { source, .. } = header.addresses else {
        panic!("TCP addresses: {:?}", header.addresses);
    };
    assert_eq!(source, from, "the HTTPS route sees the client's address");
    assert_eq!(&wire[consumed..], hello.as_slice());
    let record = h.record().await;
    assert_eq!(record.backend_id.as_deref(), Some("https"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_untrusted_hairpin_is_excluded_and_nothing_reaches_the_https_listener() {
    let (https, mut received) = sink().await;
    let mut h = Harness::new(Some(reserved_with_https(https.port()))).await;
    h.set(
        hairpin_stream(),
        vec![(backend("https", https), Some("web"))],
    );
    let mut client = h.connect().await;
    client
        .write_all(&client_hello("app.example.com", &[]))
        .await
        .unwrap();
    let record = h.record().await;
    assert_eq!(record.end_reason, StreamEndReason::NoHealthyBackend);
    assert_eq!(record.attempts, 0);
    assert_eq!(h.stats().local_destination_refused, 1);
    assert!(
        tokio::time::timeout(Duration::from_millis(300), received.recv())
            .await
            .is_err(),
        "no connection was made to the HTTPS listener"
    );

    // Trusting loopback on this node lets the next connection through,
    // with no change to the stream.
    h.gate.https_trusted.lock().unwrap().insert(LOOPBACK);
    let mut client = h.connect().await;
    client
        .write_all(&client_hello("app.example.com", &[]))
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let wire = common::next(&mut received, "the HTTPS listener's bytes").await;
    assert!(matches!(parse(&wire), Ok(Parsed::Complete { .. })));
}

/// The carve-out is not detection's: a plain TCP stream sending no
/// PROXY header reaches the HTTPS listener the same way, with v2; the
/// same stream leaving from a source address is no hairpin, refused as
/// any reserved port is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_hairpin_gets_v2_on_any_tcp_stream_leaving_from_the_node_s_loopback() {
    let (https, mut received) = sink().await;
    let mut h = Harness::new(Some(reserved_with_https(https.port()))).await;
    h.gate.https_trusted.lock().unwrap().insert(LOOPBACK);
    let mut s = Stream::new(
        STREAM_ID.into(),
        "plain".into(),
        StreamProtocol::Tcp,
        LOOPBACK,
        1,
        1,
        Utc::now(),
    );
    s.allow_local_backend = true;
    for mode in [StreamProxyProtocol::Off, StreamProxyProtocol::V1] {
        s.proxy_protocol_send = mode;
        h.set(s.clone(), vec![(backend("https", https), None)]);
        let mut client = h.connect().await;
        client.write_all(b"bytes").await.unwrap();
        client.shutdown().await.unwrap();
        let wire = common::next(&mut received, "the HTTPS listener's bytes").await;
        assert!(
            wire.starts_with(lorica_core::protocols::proxy_protocol::V2_SIGNATURE),
            "{mode:?}: {wire:02x?}"
        );
        assert_eq!(h.record().await.backend_id.as_deref(), Some("https"));
    }

    s.source_addresses = vec![LOOPBACK];
    h.set(s, vec![(backend("https", https), None)]);
    let _client = h.connect().await;
    let record = h.record().await;
    assert_eq!(record.end_reason, StreamEndReason::NoHealthyBackend);
}

/// The I/O matrix's "Hairpin, stream PROXY off": the hairpin backend
/// receives a v2 header, the SSH backend beside it none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn beside_the_hairpin_a_backend_gets_the_stream_s_own_proxy_setting() {
    let (https, mut received) = sink().await;
    let (ssh, mut ssh_received) = sink().await;
    let mut h = Harness::new(Some(reserved_with_https(https.port()))).await;
    h.gate.https_trusted.lock().unwrap().insert(LOOPBACK);
    let mut s = hairpin_stream();
    s.match_rules.push(rule("ssh", StreamMatcher::Ssh {}));
    assert_eq!(s.proxy_protocol_send, StreamProxyProtocol::Off);
    h.set(
        s,
        vec![
            (backend("https", https), Some("web")),
            (backend("ssh", ssh), Some("ssh")),
        ],
    );

    let hello = client_hello("app.example.com", &[]);
    let mut client = h.connect().await;
    client.write_all(&hello).await.unwrap();
    client.shutdown().await.unwrap();
    let wire = common::next(&mut received, "the HTTPS listener's bytes").await;
    let Ok(Parsed::Complete { header, consumed }) = parse(&wire) else {
        panic!("a PROXY header first: {wire:02x?}");
    };
    assert_eq!(
        header.version,
        lorica_core::protocols::proxy_protocol::Version::V2
    );
    assert_eq!(&wire[consumed..], hello.as_slice());
    assert_eq!(h.record().await.backend_id.as_deref(), Some("https"));

    let banner = b"SSH-2.0-OpenSSH_9.6\r\n";
    let mut client = h.connect().await;
    client.write_all(banner).await.unwrap();
    client.shutdown().await.unwrap();
    let got = common::next(&mut ssh_received, "the SSH backend's bytes").await;
    assert_eq!(got, banner, "no header before the client's bytes");
    assert_eq!(h.record().await.backend_id.as_deref(), Some("ssh"));
}
