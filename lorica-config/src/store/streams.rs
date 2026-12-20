//! Stream CRUD and stream-backend link operations on `ConfigStore`
//! (Story 12.1).
//!
//! The management writes ([`ConfigStore::create_stream`],
//! [`ConfigStore::update_stream`], [`ConfigStore::set_stream_backends`])
//! run `Stream::validate` and the attachment rule
//! (`check_backend_attachments`) inside the savepoint that writes. The
//! `_unchecked` writers skip the attachment rule for a caller that
//! checked a whole consistent snapshot first (replica apply, import):
//! applied row by row, such a snapshot can pass through a transient
//! violation, a backend moving from a UDP stream to a route.

use std::net::IpAddr;
use std::str::FromStr;

use rusqlite::{params, OptionalExtension};

use super::row_helpers::{load_balancing_from_columns, load_balancing_to_columns, parse_datetime};
use super::{serialize_field, serialize_optional_field, ConfigStore};
use crate::error::{ConfigError, Result};
use crate::models::*;

/// The column list every stream read binds, in the order
/// `row_to_stream` expects. A later story appends its column here and
/// in `row_to_stream`, never `SELECT *`.
const STREAM_COLUMNS: &str = "id, name, group_name, protocol, enabled, listen_address, \
     port_first, port_last, node_selector, created_at, updated_at, \
     load_balancing, connect_timeout_ms, idle_timeout_s, total_timeout_s, \
     max_connect_attempts, backend_keepalive, backend_keepalive_idle_s, \
     close_on_backend_down, proxy_protocol_send, proxy_protocol_accept, \
     proxy_protocol_trusted_cidrs, source_addresses, allow_local_backend, \
     upload_rate_bps, download_rate_bps, max_connections, \
     udp_max_sessions, udp_source_session_cap, udp_requests_per_session, \
     udp_responses_per_request, udp_response_bytes_ratio, udp_unbounded_responses, \
     udp_source_datagram_rate, udp_source_byte_rate, udp_max_datagram_bytes, \
     tls_mode, match_rules, no_sni_acknowledged, clienthello_timeout_ms, tls_terminate, \
     upstream_tls, source_max_connections, max_pending_connections, source_allow_cidrs, \
     source_deny_cidrs, geoip, source_open_rate, open_rate, load_balancing_ext, transparent, \
     tls_mode_ext, match_rules_ext, no_sni_acknowledged_ext, clienthello_timeout_ms_ext, \
     silent_client_acknowledged_ext, transfer_on_upgrade";

/// The `udp_*` columns of one row (Story 12.5 D-l), in `STREAM_COLUMNS`
/// order, every one NULL on a TCP row.
type UdpColumns = (
    Option<u32>,
    Option<u32>,
    Option<u32>,
    Option<u32>,
    Option<u32>,
    Option<bool>,
    Option<u32>,
    Option<u32>,
    Option<u32>,
);

/// The `udp_*` column values of `udp`, all NULL for `None` (a TCP
/// stream). `requests_per_session` and `source_session_cap` are NULL on
/// a UDP row too when unset; the protocol tells the two apart.
fn udp_to_columns(udp: Option<&UdpSettings>) -> UdpColumns {
    match udp {
        None => (None, None, None, None, None, None, None, None, None),
        Some(u) => (
            Some(u.max_sessions),
            u.source_session_cap,
            u.requests_per_session,
            Some(u.responses_per_request),
            Some(u.response_bytes_ratio),
            Some(u.unbounded_responses),
            Some(u.source_datagram_rate),
            Some(u.source_byte_rate),
            Some(u.max_datagram_bytes),
        ),
    }
}

/// The UDP settings of a row of `protocol`: present on a UDP row, which
/// must carry every non-nullable one, absent on a TCP row, which must
/// carry none.
fn udp_from_columns(protocol: StreamProtocol, columns: UdpColumns) -> Result<Option<UdpSettings>> {
    let (
        max_sessions,
        source_session_cap,
        requests_per_session,
        responses_per_request,
        response_bytes_ratio,
        unbounded_responses,
        source_datagram_rate,
        source_byte_rate,
        max_datagram_bytes,
    ) = columns;
    let required = |value: Option<u32>, column: &str| {
        value.ok_or_else(|| ConfigError::Corrupt(format!("stored UDP stream has no {column}")))
    };
    match protocol {
        StreamProtocol::Tcp => {
            if columns != udp_to_columns(None) {
                return Err(ConfigError::Corrupt(
                    "stored TCP stream carries UDP settings".to_string(),
                ));
            }
            Ok(None)
        }
        StreamProtocol::Udp => Ok(Some(UdpSettings {
            max_sessions: required(max_sessions, "udp_max_sessions")?,
            source_session_cap,
            requests_per_session,
            responses_per_request: required(responses_per_request, "udp_responses_per_request")?,
            response_bytes_ratio: required(response_bytes_ratio, "udp_response_bytes_ratio")?,
            unbounded_responses: unbounded_responses.ok_or_else(|| {
                ConfigError::Corrupt("stored UDP stream has no udp_unbounded_responses".to_string())
            })?,
            source_datagram_rate: required(source_datagram_rate, "udp_source_datagram_rate")?,
            source_byte_rate: required(source_byte_rate, "udp_source_byte_rate")?,
            max_datagram_bytes: required(max_datagram_bytes, "udp_max_datagram_bytes")?,
        })),
    }
}

/// A stored JSON list column, refused as corrupt when it does not
/// decode.
fn json_list<T: serde::de::DeserializeOwned>(raw: &str, column: &str) -> Result<Vec<T>> {
    serde_json::from_str(raw)
        .map_err(|e| ConfigError::Corrupt(format!("invalid stream {column} JSON: {e}")))
}

/// A stored nullable JSON object column, refused as corrupt when it
/// does not decode.
fn json_object<T: serde::de::DeserializeOwned>(
    raw: Option<String>,
    column: &str,
) -> Result<Option<T>> {
    raw.map(|raw| {
        serde_json::from_str(&raw)
            .map_err(|e| ConfigError::Corrupt(format!("invalid stream {column} JSON: {e}")))
    })
    .transpose()
}

/// The TLS columns of a stream (Story 12.4, D-k), in `STREAM_COLUMNS`
/// order, and the detection columns of Story 12.15 (migration 89).
struct TlsColumns {
    tls_mode: &'static str,
    match_rules: String,
    no_sni_acknowledged: bool,
    clienthello_timeout_ms: Option<u32>,
    tls_terminate: Option<String>,
    upstream_tls: Option<String>,
    detect: DetectColumns,
}

/// The migration-89 columns of a stream, every one NULL unless the
/// stream is a detect one.
#[derive(Debug, Default)]
struct DetectColumns {
    tls_mode_ext: Option<String>,
    match_rules_ext: Option<String>,
    no_sni_acknowledged_ext: Option<bool>,
    clienthello_timeout_ms_ext: Option<u32>,
    silent_client_acknowledged_ext: Option<bool>,
}

/// The TLS and detection columns `stream` is written to (Story 12.15).
///
/// A 1.11.x binary reads `tls_mode` with `StreamTlsMode::from_str` and
/// `match_rules` as a list of the two matcher kinds it knows, and takes
/// anything else as `ConfigError::Corrupt`, which fails its whole stream
/// list: one detect row would keep a rolled-back node from binding any
/// stream. So a detect stream stores, in the columns 1.11.x reads, the
/// values of a stream that reads nothing (`none`, no rule, no
/// acknowledgement, no deadline), which 1.11.x also accepts on a write,
/// and its detection state in the migration-89 columns. Its links still
/// name its rules, so on 1.11.x it binds, finds no link serving the rule
/// it asks for, and ends each connection `no_healthy_backend`; a 1.11.x
/// write touching it or its links is refused there as a rule link on a
/// stream that reads no ClientHello (`RuleOnNonTlsStream`). Every
/// other mode is stored exactly as 1.11.2 stores it. No wildcard arm: a
/// new mode decides here what a 1.11.x binary reads of it.
fn tls_to_columns(stream: &Stream) -> Result<TlsColumns> {
    let tls_terminate = serialize_optional_field("tls_terminate", stream.tls_terminate.as_ref())?;
    let upstream_tls = serialize_optional_field("upstream_tls", stream.upstream_tls.as_ref())?;
    let rules = serialize_field("match_rules", &stream.match_rules)?;
    Ok(match stream.tls_mode {
        StreamTlsMode::None | StreamTlsMode::Passthrough | StreamTlsMode::Terminate => TlsColumns {
            tls_mode: stream.tls_mode.as_str(),
            match_rules: rules,
            no_sni_acknowledged: stream.no_sni_acknowledged,
            clienthello_timeout_ms: stream.clienthello_timeout_ms,
            tls_terminate,
            upstream_tls,
            detect: DetectColumns::default(),
        },
        StreamTlsMode::Detect => TlsColumns {
            tls_mode: StreamTlsMode::None.as_str(),
            match_rules: serialize_field("match_rules", &Vec::<StreamMatchRule>::new())?,
            no_sni_acknowledged: false,
            clienthello_timeout_ms: None,
            tls_terminate,
            upstream_tls,
            detect: DetectColumns {
                tls_mode_ext: Some(stream.tls_mode.as_str().to_string()),
                match_rules_ext: Some(rules),
                no_sni_acknowledged_ext: Some(stream.no_sni_acknowledged),
                clienthello_timeout_ms_ext: stream.clienthello_timeout_ms,
                silent_client_acknowledged_ext: Some(stream.silent_client_acknowledged),
            },
        },
    })
}

/// What a stream reads before choosing, as [`tls_from_columns`] reads it
/// back.
struct ReadMode {
    tls_mode: StreamTlsMode,
    match_rules: Vec<StreamMatchRule>,
    no_sni_acknowledged: bool,
    silent_client_acknowledged: bool,
    clienthello_timeout_ms: Option<u32>,
}

/// The mode, rules, acknowledgements and read deadline a row stores,
/// read back from the columns [`tls_to_columns`] writes.
///
/// The migration-89 columns are honoured only on a TCP row whose
/// `tls_mode` still holds `none`, the value the writer pairs them with,
/// and only when they name a mode stored there whose rules this binary
/// decodes. A 1.11.x binary rolled back onto this database edits the
/// 1.11 columns and never names the new ones, so a stream it switched to
/// `passthrough` or `terminate`, or to UDP, carries stale detection
/// columns beside a different mode or protocol: that edit is what the
/// row now means, and it survives the roll-forward. Read literally, the
/// UDP one would be a UDP stream that reads a ClientHello, which
/// `Stream::validate` refuses: every API edit of it would answer 422 and
/// a replica would refuse the snapshot, as for `transparent_from_column`.
/// One edit cannot be told apart, because it leaves the row
/// as it found it: a 1.11.x switch to another mode and back to `none`
/// reads back as the detect stream it was. A mode or a rule a newer
/// release wrote there reads as the stream the 1.11 columns describe,
/// as a 1.11.x binary reads this release's detect stream, rather than
/// failing the whole list.
fn tls_from_columns(
    protocol: StreamProtocol,
    legacy: ReadMode,
    detect: DetectColumns,
    id: &str,
) -> ReadMode {
    if protocol != StreamProtocol::Tcp || legacy.tls_mode != StreamTlsMode::None {
        return legacy;
    }
    let Some(raw_mode) = detect.tls_mode_ext.as_deref() else {
        return legacy;
    };
    let ext_mode = match StreamTlsMode::from_str(raw_mode) {
        Ok(mode) => mode,
        Err(_) => {
            tracing::warn!(
                id,
                tls_mode_ext = raw_mode,
                "stored stream tls_mode_ext is not a mode this version knows; serving the \
                 stream by its tls_mode"
            );
            return legacy;
        }
    };
    match ext_mode {
        StreamTlsMode::None | StreamTlsMode::Passthrough | StreamTlsMode::Terminate => legacy,
        StreamTlsMode::Detect => {
            let raw_rules = detect.match_rules_ext.as_deref().unwrap_or("[]");
            match serde_json::from_str::<Vec<StreamMatchRule>>(raw_rules) {
                Ok(match_rules) => ReadMode {
                    tls_mode: ext_mode,
                    match_rules,
                    no_sni_acknowledged: detect.no_sni_acknowledged_ext.unwrap_or(false),
                    silent_client_acknowledged: detect
                        .silent_client_acknowledged_ext
                        .unwrap_or(false),
                    clienthello_timeout_ms: detect.clienthello_timeout_ms_ext,
                },
                Err(e) => {
                    tracing::warn!(
                        id,
                        error = %e,
                        "stored stream match_rules_ext holds a rule this version does not \
                         know; serving the stream by its tls_mode"
                    );
                    legacy
                }
            }
        }
    }
}

/// The source-control columns of a stream (Story 12.6, D-m), in
/// `STREAM_COLUMNS` order.
struct ProtectionColumns {
    source_max_connections: Option<u32>,
    max_pending_connections: u32,
    source_allow_cidrs: String,
    source_deny_cidrs: String,
    geoip: Option<String>,
    source_open_rate: Option<u32>,
    open_rate: Option<u32>,
}

fn protection_to_columns(stream: &Stream) -> Result<ProtectionColumns> {
    Ok(ProtectionColumns {
        source_max_connections: stream.source_max_connections,
        max_pending_connections: stream.max_pending_connections,
        source_allow_cidrs: serialize_field("source_allow_cidrs", &stream.source_allow_cidrs)?,
        source_deny_cidrs: serialize_field("source_deny_cidrs", &stream.source_deny_cidrs)?,
        geoip: serialize_optional_field("geoip", stream.geoip.as_ref())?,
        source_open_rate: stream.source_open_rate,
        open_rate: stream.open_rate,
    })
}

/// The stream as the store writes it, whichever writer sent it: its
/// rules' server names in the form they are matched in (Story 12.4,
/// D-c), and its GeoIP country codes in theirs (Story 12.6, D-d).
fn as_stored(stream: &Stream) -> Stream {
    let mut stored = stream.clone();
    stored.canonicalise_server_names();
    stored.canonicalise_geoip();
    stored
}

/// A stored rate, which `Stream::validate` bounds well inside `i64`.
fn rate_from_column(raw: Option<i64>, column: &str) -> Result<Option<u64>> {
    raw.map(|value| {
        u64::try_from(value)
            .map_err(|_| ConfigError::Corrupt(format!("stored stream {column} is negative")))
    })
    .transpose()
}

/// A rate as a column value. The range `Stream::validate` enforces fits
/// an `i64`, so the conversion only fails on a stream that skipped it.
fn rate_to_column(rate: Option<u64>, column: &str) -> Result<Option<i64>> {
    rate.map(|value| {
        i64::try_from(value)
            .map_err(|_| ConfigError::Validation(format!("stream {column} is out of range")))
    })
    .transpose()
}

/// The `transparent` column as this release reads it: false on a UDP
/// row or on one with `source_addresses`, whatever it stores.
///
/// A 1.11.x binary rolled back onto this database never names the
/// column, so its edits leave a `1` behind them. If such an edit switched
/// the stream to UDP or gave it a source list, the row carries a
/// combination `Stream::validate` refuses. That edit is the newer intent,
/// as for `load_balancing_ext` in `load_balancing_from_columns`: read
/// literally, the stream would be held failed for a capability it no
/// longer needs, every API edit of it would answer 422 on a toggle the
/// dashboard hides on UDP, and a replica would refuse the snapshot. The
/// next write here stores the normalised value.
fn transparent_from_column(
    stored: bool,
    protocol: StreamProtocol,
    source_addresses: &[IpAddr],
) -> bool {
    stored && protocol == StreamProtocol::Tcp && source_addresses.is_empty()
}

fn row_to_stream(row: &rusqlite::Row<'_>) -> Result<Stream> {
    let id: String = row.get(0)?;
    let protocol: String = row.get(3)?;
    let listen_address: String = row.get(5)?;
    let selector: String = row.get(8)?;
    let load_balancing = load_balancing_from_columns(
        &row.get::<_, String>(11)?,
        row.get::<_, Option<String>>(49)?.as_deref(),
        "stream load_balancing",
        &id,
    )?;
    let proxy_protocol_send: String = row.get(19)?;
    let protocol = StreamProtocol::from_str(&protocol)
        .map_err(|e| ConfigError::Corrupt(format!("stored stream protocol is invalid: {e}")))?;
    let udp = udp_from_columns(
        protocol,
        (
            row.get(27)?,
            row.get(28)?,
            row.get(29)?,
            row.get(30)?,
            row.get(31)?,
            row.get(32)?,
            row.get(33)?,
            row.get(34)?,
            row.get(35)?,
        ),
    )?;
    let tls_mode: String = row.get(36)?;
    let read_mode = tls_from_columns(
        protocol,
        ReadMode {
            tls_mode: StreamTlsMode::from_str(&tls_mode).map_err(|e| {
                ConfigError::Corrupt(format!("stored stream tls_mode is invalid: {e}"))
            })?,
            match_rules: json_list(&row.get::<_, String>(37)?, "match_rules")?,
            no_sni_acknowledged: row.get(38)?,
            silent_client_acknowledged: false,
            clienthello_timeout_ms: row.get(39)?,
        },
        DetectColumns {
            tls_mode_ext: row.get(51)?,
            match_rules_ext: row.get(52)?,
            no_sni_acknowledged_ext: row.get(53)?,
            clienthello_timeout_ms_ext: row.get(54)?,
            silent_client_acknowledged_ext: row.get(55)?,
        },
        &id,
    );
    let source_addresses: Vec<IpAddr> = json_list(&row.get::<_, String>(22)?, "source_addresses")?;
    let transparent = transparent_from_column(row.get(50)?, protocol, &source_addresses);
    Ok(Stream {
        id,
        name: row.get(1)?,
        group_name: row.get(2)?,
        protocol,
        enabled: row.get(4)?,
        listen_address: IpAddr::from_str(&listen_address).map_err(|e| {
            ConfigError::Corrupt(format!("stored stream listen_address is invalid: {e}"))
        })?,
        port_first: row.get(6)?,
        port_last: row.get(7)?,
        node_selector: json_list(&selector, "node_selector")?,
        load_balancing,
        connect_timeout_ms: row.get(12)?,
        idle_timeout_s: row.get(13)?,
        total_timeout_s: row.get(14)?,
        max_connect_attempts: row.get(15)?,
        backend_keepalive: row.get(16)?,
        backend_keepalive_idle_s: row.get(17)?,
        close_on_backend_down: row.get(18)?,
        proxy_protocol_send: StreamProxyProtocol::from_str(&proxy_protocol_send).map_err(|e| {
            ConfigError::Corrupt(format!("stored stream proxy_protocol_send is invalid: {e}"))
        })?,
        proxy_protocol_accept: row.get(20)?,
        proxy_protocol_trusted_cidrs: json_list(
            &row.get::<_, String>(21)?,
            "proxy_protocol_trusted_cidrs",
        )?,
        source_addresses,
        transparent,
        allow_local_backend: row.get(23)?,
        upload_rate_bps: rate_from_column(row.get(24)?, "upload_rate_bps")?,
        download_rate_bps: rate_from_column(row.get(25)?, "download_rate_bps")?,
        max_connections: row.get(26)?,
        udp,
        tls_mode: read_mode.tls_mode,
        match_rules: read_mode.match_rules,
        no_sni_acknowledged: read_mode.no_sni_acknowledged,
        silent_client_acknowledged: read_mode.silent_client_acknowledged,
        clienthello_timeout_ms: read_mode.clienthello_timeout_ms,
        tls_terminate: json_object(row.get(40)?, "tls_terminate")?,
        upstream_tls: json_object(row.get(41)?, "upstream_tls")?,
        source_max_connections: row.get(42)?,
        max_pending_connections: row.get(43)?,
        source_allow_cidrs: json_list(&row.get::<_, String>(44)?, "source_allow_cidrs")?,
        source_deny_cidrs: json_list(&row.get::<_, String>(45)?, "source_deny_cidrs")?,
        geoip: json_object(row.get(46)?, "geoip")?,
        source_open_rate: row.get(47)?,
        open_rate: row.get(48)?,
        transfer_on_upgrade: row.get(56)?,
        created_at: parse_datetime(&row.get::<_, String>(9)?)?,
        updated_at: parse_datetime(&row.get::<_, String>(10)?)?,
    })
}

/// A `UNIQUE(name)` violation as the refusal it is, everything else as
/// the database error it is.
fn name_taken(e: rusqlite::Error, name: &str) -> ConfigError {
    match e {
        rusqlite::Error::SqliteFailure(ref failure, _)
            if failure.code == rusqlite::ErrorCode::ConstraintViolation
                && e.to_string().contains("streams.name") =>
        {
            ConfigError::Validation(format!("a stream named `{name}` already exists"))
        }
        other => ConfigError::from(other),
    }
}

fn validated(stream: &Stream) -> Result<()> {
    stream.validate().map_err(ConfigError::Validation)
}

impl ConfigStore {
    /// Insert a new stream, refused when it breaks `Stream::validate` or
    /// when its name is taken.
    pub fn create_stream(&self, stream: &Stream) -> Result<()> {
        self.within_savepoint(|| {
            self.create_stream_unchecked(stream)?;
            self.check_attachments_of_stream(&stream.id)
        })
    }

    /// [`ConfigStore::create_stream`] without the attachment rule, for a
    /// writer that checked a whole consistent snapshot first.
    /// `Stream::validate` and the name uniqueness still apply.
    pub(crate) fn create_stream_unchecked(&self, stream: &Stream) -> Result<()> {
        let stream = &as_stored(stream);
        validated(stream)?;
        let selector = serialize_field("node_selector", &stream.node_selector)?;
        let trusted = serialize_field(
            "proxy_protocol_trusted_cidrs",
            &stream.proxy_protocol_trusted_cidrs,
        )?;
        let sources = serialize_field("source_addresses", &stream.source_addresses)?;
        let udp = udp_to_columns(stream.udp.as_ref());
        let tls = tls_to_columns(stream)?;
        let protection = protection_to_columns(stream)?;
        let (load_balancing, load_balancing_ext) =
            load_balancing_to_columns(&stream.load_balancing);
        self.conn
            .execute(
                &format!(
                    "INSERT INTO streams ({STREAM_COLUMNS}) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, \
                     ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, \
                     ?29, ?30, ?31, ?32, ?33, ?34, ?35, ?36, ?37, ?38, ?39, ?40, ?41, ?42, \
                     ?43, ?44, ?45, ?46, ?47, ?48, ?49, ?50, ?51, ?52, ?53, ?54, ?55, ?56, \
                     ?57)"
                ),
                params![
                    stream.id,
                    stream.name,
                    stream.group_name,
                    stream.protocol.as_str(),
                    stream.enabled,
                    stream.listen_address.to_string(),
                    stream.port_first,
                    stream.port_last,
                    selector,
                    stream.created_at.to_rfc3339(),
                    stream.updated_at.to_rfc3339(),
                    load_balancing,
                    stream.connect_timeout_ms,
                    stream.idle_timeout_s,
                    stream.total_timeout_s,
                    stream.max_connect_attempts,
                    stream.backend_keepalive,
                    stream.backend_keepalive_idle_s,
                    stream.close_on_backend_down,
                    stream.proxy_protocol_send.as_str(),
                    stream.proxy_protocol_accept,
                    trusted,
                    sources,
                    stream.allow_local_backend,
                    rate_to_column(stream.upload_rate_bps, "upload_rate_bps")?,
                    rate_to_column(stream.download_rate_bps, "download_rate_bps")?,
                    stream.max_connections,
                    udp.0,
                    udp.1,
                    udp.2,
                    udp.3,
                    udp.4,
                    udp.5,
                    udp.6,
                    udp.7,
                    udp.8,
                    tls.tls_mode,
                    tls.match_rules,
                    tls.no_sni_acknowledged,
                    tls.clienthello_timeout_ms,
                    tls.tls_terminate,
                    tls.upstream_tls,
                    protection.source_max_connections,
                    protection.max_pending_connections,
                    protection.source_allow_cidrs,
                    protection.source_deny_cidrs,
                    protection.geoip,
                    protection.source_open_rate,
                    protection.open_rate,
                    load_balancing_ext,
                    stream.transparent,
                    tls.detect.tls_mode_ext,
                    tls.detect.match_rules_ext,
                    tls.detect.no_sni_acknowledged_ext,
                    tls.detect.clienthello_timeout_ms_ext,
                    tls.detect.silent_client_acknowledged_ext,
                    stream.transfer_on_upgrade,
                ],
            )
            .map_err(|e| name_taken(e, &stream.name))?;
        Ok(())
    }

    /// Fetch a stream by ID, or `None` if not found.
    pub fn get_stream(&self, id: &str) -> Result<Option<Stream>> {
        self.conn
            .query_row(
                &format!("SELECT {STREAM_COLUMNS} FROM streams WHERE id = ?1"),
                params![id],
                |row| Ok(row_to_stream(row)),
            )
            .optional()?
            .transpose()
    }

    /// Every stream, ordered by name.
    pub fn list_streams(&self) -> Result<Vec<Stream>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {STREAM_COLUMNS} FROM streams ORDER BY name, id"
        ))?;
        let rows = stmt.query_map([], |row| Ok(row_to_stream(row)))?;
        let mut streams = Vec::new();
        for r in rows {
            streams.push(r??);
        }
        Ok(streams)
    }

    /// Update an existing stream. `NotFound` when the ID does not exist;
    /// refused when it breaks `Stream::validate`, when the new name is
    /// taken, or when the change breaks the attachment rule for one of
    /// its backends (a TCP stream turned UDP while a backend is shared
    /// with a route, a single port turned into a range under a backend
    /// with a port).
    pub fn update_stream(&self, stream: &Stream) -> Result<()> {
        self.within_savepoint(|| {
            self.update_stream_unchecked(stream)?;
            self.check_attachments_of_stream(&stream.id)
        })
    }

    /// [`ConfigStore::update_stream`] without the attachment rule, for a
    /// writer that checked a whole consistent snapshot first.
    pub(crate) fn update_stream_unchecked(&self, stream: &Stream) -> Result<()> {
        let stream = &as_stored(stream);
        validated(stream)?;
        let selector = serialize_field("node_selector", &stream.node_selector)?;
        let trusted = serialize_field(
            "proxy_protocol_trusted_cidrs",
            &stream.proxy_protocol_trusted_cidrs,
        )?;
        let sources = serialize_field("source_addresses", &stream.source_addresses)?;
        let udp = udp_to_columns(stream.udp.as_ref());
        let tls = tls_to_columns(stream)?;
        let protection = protection_to_columns(stream)?;
        let (load_balancing, load_balancing_ext) =
            load_balancing_to_columns(&stream.load_balancing);
        let changed = self
            .conn
            .execute(
                "UPDATE streams SET name = ?2, group_name = ?3, protocol = ?4, enabled = ?5, \
                 listen_address = ?6, port_first = ?7, port_last = ?8, node_selector = ?9, \
                 updated_at = ?10, load_balancing = ?11, connect_timeout_ms = ?12, \
                 idle_timeout_s = ?13, total_timeout_s = ?14, max_connect_attempts = ?15, \
                 backend_keepalive = ?16, backend_keepalive_idle_s = ?17, \
                 close_on_backend_down = ?18, proxy_protocol_send = ?19, \
                 proxy_protocol_accept = ?20, proxy_protocol_trusted_cidrs = ?21, \
                 source_addresses = ?22, allow_local_backend = ?23, upload_rate_bps = ?24, \
                 download_rate_bps = ?25, max_connections = ?26, udp_max_sessions = ?27, \
                 udp_source_session_cap = ?28, udp_requests_per_session = ?29, \
                 udp_responses_per_request = ?30, udp_response_bytes_ratio = ?31, \
                 udp_unbounded_responses = ?32, udp_source_datagram_rate = ?33, \
                 udp_source_byte_rate = ?34, udp_max_datagram_bytes = ?35, tls_mode = ?36, \
                 match_rules = ?37, no_sni_acknowledged = ?38, clienthello_timeout_ms = ?39, \
                 tls_terminate = ?40, upstream_tls = ?41, source_max_connections = ?42, \
                 max_pending_connections = ?43, source_allow_cidrs = ?44, \
                 source_deny_cidrs = ?45, geoip = ?46, source_open_rate = ?47, \
                 open_rate = ?48, load_balancing_ext = ?49, transparent = ?50, \
                 tls_mode_ext = ?51, match_rules_ext = ?52, no_sni_acknowledged_ext = ?53, \
                 clienthello_timeout_ms_ext = ?54, silent_client_acknowledged_ext = ?55, \
                 transfer_on_upgrade = ?56 WHERE id = ?1",
                params![
                    stream.id,
                    stream.name,
                    stream.group_name,
                    stream.protocol.as_str(),
                    stream.enabled,
                    stream.listen_address.to_string(),
                    stream.port_first,
                    stream.port_last,
                    selector,
                    stream.updated_at.to_rfc3339(),
                    load_balancing,
                    stream.connect_timeout_ms,
                    stream.idle_timeout_s,
                    stream.total_timeout_s,
                    stream.max_connect_attempts,
                    stream.backend_keepalive,
                    stream.backend_keepalive_idle_s,
                    stream.close_on_backend_down,
                    stream.proxy_protocol_send.as_str(),
                    stream.proxy_protocol_accept,
                    trusted,
                    sources,
                    stream.allow_local_backend,
                    rate_to_column(stream.upload_rate_bps, "upload_rate_bps")?,
                    rate_to_column(stream.download_rate_bps, "download_rate_bps")?,
                    stream.max_connections,
                    udp.0,
                    udp.1,
                    udp.2,
                    udp.3,
                    udp.4,
                    udp.5,
                    udp.6,
                    udp.7,
                    udp.8,
                    tls.tls_mode,
                    tls.match_rules,
                    tls.no_sni_acknowledged,
                    tls.clienthello_timeout_ms,
                    tls.tls_terminate,
                    tls.upstream_tls,
                    protection.source_max_connections,
                    protection.max_pending_connections,
                    protection.source_allow_cidrs,
                    protection.source_deny_cidrs,
                    protection.geoip,
                    protection.source_open_rate,
                    protection.open_rate,
                    load_balancing_ext,
                    stream.transparent,
                    tls.detect.tls_mode_ext,
                    tls.detect.match_rules_ext,
                    tls.detect.no_sni_acknowledged_ext,
                    tls.detect.clienthello_timeout_ms_ext,
                    tls.detect.silent_client_acknowledged_ext,
                    stream.transfer_on_upgrade,
                ],
            )
            .map_err(|e| name_taken(e, &stream.name))?;
        if changed == 0 {
            return Err(ConfigError::NotFound(format!("stream {}", stream.id)));
        }
        Ok(())
    }

    /// Delete a stream by ID; its backend links go with it (the foreign
    /// key cascades). `NotFound` when the ID does not exist.
    pub fn delete_stream(&self, id: &str) -> Result<()> {
        let changed = self
            .conn
            .execute("DELETE FROM streams WHERE id = ?1", params![id])?;
        if changed == 0 {
            return Err(ConfigError::NotFound(format!("stream {id}")));
        }
        Ok(())
    }

    // ---- Stream-Backend associations ----

    /// Replace the set of backends `stream_id` forwards to with
    /// `backend_ids`, every one a primary: [`Self::set_stream_backend_links`]
    /// with no backup.
    pub fn set_stream_backends(&self, stream_id: &str, backend_ids: &[String]) -> Result<()> {
        self.set_stream_backend_links(stream_id, backend_ids, &[])
    }

    /// Replace the set of backends `stream_id` forwards to with
    /// `primary_ids` and `backup_ids` (Story 12.3, D-f), none serving a
    /// rule: [`Self::set_stream_links`] for a stream that reads no
    /// ClientHello. A backend in both lists is refused.
    pub fn set_stream_backend_links(
        &self,
        stream_id: &str,
        primary_ids: &[String],
        backup_ids: &[String],
    ) -> Result<()> {
        if let Some(both) = primary_ids.iter().find(|id| backup_ids.contains(id)) {
            return Err(ConfigError::Validation(format!(
                "backend {both} is listed both as a primary and as a backup of stream {stream_id}"
            )));
        }
        let links: Vec<StreamBackend> = primary_ids
            .iter()
            .map(|id| (id, false))
            .chain(backup_ids.iter().map(|id| (id, true)))
            .map(|(backend_id, backup)| StreamBackend {
                backup,
                ..StreamBackend::primary(stream_id, backend_id)
            })
            .collect();
        self.set_stream_links(stream_id, &links)
    }

    /// Replace every link of `stream_id` with `links`, each carrying its
    /// backup flag (Story 12.3, D-f) and the rule it serves (Story 12.4,
    /// D-d), in one savepoint: either the whole new set stands, or, when
    /// one backend breaks the attachment rule (`check_backend_attachments`),
    /// the old set does and the error names the stream. A link of another
    /// stream, and a backend listed twice (it serves at most one rule of
    /// a stream), are refused. `NotFound` when the stream does not exist;
    /// a backend id naming no backend is refused by the foreign key.
    pub fn set_stream_links(&self, stream_id: &str, links: &[StreamBackend]) -> Result<()> {
        if self.get_stream(stream_id)?.is_none() {
            return Err(ConfigError::NotFound(format!("stream {stream_id}")));
        }
        let mut seen: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        for link in links {
            if link.stream_id != stream_id {
                return Err(ConfigError::Validation(format!(
                    "a link of stream {} cannot be written as a link of stream {stream_id}",
                    link.stream_id
                )));
            }
            if !seen.insert(link.backend_id.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "backend {} is listed twice for stream {stream_id}; a backend serves at \
                     most one rule of a stream",
                    link.backend_id
                )));
            }
        }
        self.within_savepoint(|| {
            self.conn.execute(
                "DELETE FROM stream_backends WHERE stream_id = ?1",
                params![stream_id],
            )?;
            for link in links {
                self.link_stream_backend_unchecked(link)?;
            }
            self.check_attachments_of_stream(stream_id)
        })
    }

    /// Write one stream-backend link without the attachment rule, for a
    /// writer that checked a whole consistent snapshot first. The link's
    /// own rule (`StreamBackend::validate`) still applies. Idempotent
    /// (ignores duplicates: the first write of a pair stands).
    pub(crate) fn link_stream_backend_unchecked(&self, link: &StreamBackend) -> Result<()> {
        link.validate().map_err(ConfigError::Validation)?;
        self.conn.execute(
            "INSERT OR IGNORE INTO stream_backends \
             (stream_id, backend_id, backup, rule, max_active) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                link.stream_id,
                link.backend_id,
                link.backup,
                link.rule,
                link.max_active
            ],
        )?;
        Ok(())
    }

    /// Every stream-backend link, ordered by stream then backend ID.
    pub fn list_stream_backends(&self) -> Result<Vec<StreamBackend>> {
        let mut stmt = self.conn.prepare(
            "SELECT stream_id, backend_id, backup, rule, max_active FROM stream_backends \
             ORDER BY stream_id, backend_id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(StreamBackend {
                stream_id: row.get(0)?,
                backend_id: row.get(1)?,
                backup: row.get(2)?,
                rule: row.get(3)?,
                max_active: row.get(4)?,
            })
        })?;
        let mut links = Vec::new();
        for r in rows {
            links.push(r?);
        }
        Ok(links)
    }

    /// The backend IDs `stream_id` forwards to, sorted.
    pub fn list_backends_for_stream(&self, stream_id: &str) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT backend_id FROM stream_backends WHERE stream_id = ?1 ORDER BY backend_id",
        )?;
        let rows = stmt.query_map(params![stream_id], |row| row.get::<_, String>(0))?;
        let mut ids = Vec::new();
        for r in rows {
            ids.push(r?);
        }
        Ok(ids)
    }

    /// The stream IDs that forward to `backend_id`, sorted.
    pub fn list_streams_for_backend(&self, backend_id: &str) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT stream_id FROM stream_backends WHERE backend_id = ?1 ORDER BY stream_id",
        )?;
        let rows = stmt.query_map(params![backend_id], |row| row.get::<_, String>(0))?;
        let mut ids = Vec::new();
        for r in rows {
            ids.push(r?);
        }
        Ok(ids)
    }

    /// The attachment rule over the backends `stream_id` links.
    fn check_attachments_of_stream(&self, stream_id: &str) -> Result<()> {
        let ids = self.list_backends_for_stream(stream_id)?;
        let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
        self.check_attachments_of(&ids)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        sample_stream, sample_stream_backend, sample_stream_id as sid, sample_stream_off_default,
    };

    fn store_with_backends(backends: &[(&str, &str)]) -> ConfigStore {
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        for (id, address) in backends {
            store
                .create_backend(&sample_stream_backend(id, address))
                .expect("test setup: backend");
        }
        store
    }

    fn insert_route(store: &ConfigStore, id: &str, hostname: &str) {
        store
            .conn
            .execute(
                "INSERT INTO routes (id, hostname, created_at, updated_at) \
                 VALUES (?1, ?2, '2026-11-14T00:00:00Z', '2026-11-14T00:00:00Z')",
                params![id, hostname],
            )
            .expect("test setup: route");
    }

    #[test]
    fn a_stream_round_trips_with_every_field() {
        let store = store_with_backends(&[]);
        let mut s = sample_stream("s-1", "dns", StreamProtocol::Udp, 53);
        s.group_name = "edge".to_string();
        s.enabled = false;
        s.listen_address = "2001:db8::53".parse().expect("test setup: address");
        s.node_selector = vec!["edge-1".to_string()];
        s.transfer_on_upgrade = false;
        store.create_stream(&s).expect("create");
        assert_eq!(store.get_stream(&sid("s-1")).expect("get"), Some(s.clone()));

        s.enabled = true;
        s.port_last = 54;
        s.name = "dns-pair".to_string();
        s.transfer_on_upgrade = true;
        store.update_stream(&s).expect("update");
        assert_eq!(store.get_stream(&sid("s-1")).expect("get"), Some(s.clone()));
        assert_eq!(store.list_streams().expect("list"), vec![s.clone()]);

        s.transfer_on_upgrade = false;
        store.update_stream(&s).expect("update back");
        assert_eq!(store.get_stream(&sid("s-1")).expect("get"), Some(s.clone()));
        assert_eq!(store.list_streams().expect("list"), vec![s]);

        store.delete_stream(&sid("s-1")).expect("delete");
        assert_eq!(store.get_stream(&sid("s-1")).expect("get"), None);
        assert!(matches!(
            store.delete_stream(&sid("s-1")),
            Err(ConfigError::NotFound(_))
        ));
        let ghost = sample_stream("nope", "ghost", StreamProtocol::Tcp, 1);
        assert!(matches!(
            store.update_stream(&ghost),
            Err(ConfigError::NotFound(_))
        ));
    }

    #[test]
    fn a_stream_name_is_unique_and_validated() {
        let store = store_with_backends(&[]);
        store
            .create_stream(&sample_stream("s-1", "dns", StreamProtocol::Udp, 53))
            .expect("create");
        let twin = sample_stream("s-2", "dns", StreamProtocol::Tcp, 5353);
        let err = store.create_stream(&twin).expect_err("the name is taken");
        assert!(
            matches!(&err, ConfigError::Validation(m) if m.contains("`dns`")),
            "{err}"
        );
        let invalid = sample_stream("s-3", "DNS", StreamProtocol::Tcp, 5353);
        assert!(matches!(
            store.create_stream(&invalid),
            Err(ConfigError::Validation(_))
        ));
        assert_eq!(store.list_streams().expect("list").len(), 1);
    }

    #[test]
    fn set_stream_backends_replaces_the_set() {
        let store = store_with_backends(&[("b-1", "192.0.2.10:25"), ("b-2", "192.0.2.20:25")]);
        store
            .create_stream(&sample_stream("s-1", "smtp", StreamProtocol::Tcp, 25))
            .expect("create");
        store
            .set_stream_backends(&sid("s-1"), &["b-1".to_string()])
            .expect("first set");
        assert_eq!(
            store.list_backends_for_stream(&sid("s-1")).expect("links"),
            vec!["b-1"]
        );
        store
            .set_stream_backends(&sid("s-1"), &["b-2".to_string(), "b-1".to_string()])
            .expect("second set");
        assert_eq!(
            store.list_backends_for_stream(&sid("s-1")).expect("links"),
            vec!["b-1", "b-2"]
        );
        store
            .set_stream_backends(&sid("s-1"), &[])
            .expect("emptied");
        assert!(store.list_stream_backends().expect("links").is_empty());
        assert!(matches!(
            store.set_stream_backends("ghost", &[]),
            Err(ConfigError::NotFound(_))
        ));
    }

    #[test]
    fn a_refused_set_keeps_the_previous_one_and_names_the_stream() {
        let store = store_with_backends(&[("b-1", "192.0.2.10:53"), ("b-2", "192.0.2.20:53")]);
        insert_route(&store, "r-1", "app.example.com");
        store.link_route_backend("r-1", "b-2").expect("route link");
        store
            .create_stream(&sample_stream("s-1", "dns", StreamProtocol::Udp, 53))
            .expect("create");
        store
            .set_stream_backends(&sid("s-1"), &["b-1".to_string()])
            .expect("first set");
        let err = store
            .set_stream_backends(&sid("s-1"), &["b-1".to_string(), "b-2".to_string()])
            .expect_err("b-2 serves a route");
        assert!(
            matches!(&err, ConfigError::Validation(m) if m.contains("`dns`")),
            "{err}"
        );
        assert_eq!(
            store.list_backends_for_stream(&sid("s-1")).expect("links"),
            vec!["b-1"]
        );

        // The same rule from the route side: linking a UDP stream's
        // backend to a route is refused naming the stream.
        let err = store
            .link_route_backend("r-1", "b-1")
            .expect_err("b-1 serves a UDP stream");
        assert!(
            matches!(&err, ConfigError::Validation(m) if m.contains("`dns`")),
            "{err}"
        );
        assert_eq!(
            store.list_backends_for_route("r-1").expect("links"),
            vec!["b-2"]
        );
    }

    #[test]
    fn turning_checks_on_for_a_udp_backend_is_refused_naming_the_stream() {
        let store = store_with_backends(&[("b-1", "192.0.2.10:53")]);
        store
            .create_stream(&sample_stream("s-1", "dns", StreamProtocol::Udp, 53))
            .expect("create");
        store
            .set_stream_backends(&sid("s-1"), &["b-1".to_string()])
            .expect("link");
        let mut backend = store.get_backend("b-1").expect("get").expect("exists");
        backend.health_check_enabled = true;
        let err = store.update_backend(&backend).expect_err("refused");
        assert!(
            matches!(&err, ConfigError::Validation(m) if m.contains("`dns`")),
            "{err}"
        );
        assert!(
            !store
                .get_backend("b-1")
                .expect("get")
                .expect("exists")
                .health_check_enabled,
            "the refused update left the row as it was"
        );
    }

    #[test]
    fn a_stream_update_that_breaks_an_attachment_is_refused() {
        let store = store_with_backends(&[("b-1", "192.0.2.10:25")]);
        let mut s = sample_stream("s-1", "smtp", StreamProtocol::Tcp, 25);
        store.create_stream(&s).expect("create");
        store
            .set_stream_backends(&sid("s-1"), &["b-1".to_string()])
            .expect("link");
        s.port_last = 30;
        assert!(matches!(
            store.update_stream(&s),
            Err(ConfigError::Validation(_))
        ));
        assert_eq!(
            store
                .get_stream(&sid("s-1"))
                .expect("get")
                .expect("exists")
                .port_last,
            25
        );
    }

    #[test]
    fn a_portless_backend_needs_checks_off_and_a_range_stream() {
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        let mut portless = sample_stream_backend("b-1", "backend.example.com");
        portless.health_check_enabled = true;
        assert!(matches!(
            store.create_backend(&portless),
            Err(ConfigError::Validation(_))
        ));
        assert!(store.get_backend("b-1").expect("get").is_none());
        portless.health_check_enabled = false;
        store.create_backend(&portless).expect("checks off");

        let mut range = sample_stream("s-1", "game", StreamProtocol::Udp, 27000);
        range.port_last = 27015;
        store.create_stream(&range).expect("create");
        store
            .set_stream_backends(&sid("s-1"), &["b-1".to_string()])
            .expect("a portless backend serves a range");

        insert_route(&store, "r-1", "app.example.com");
        assert!(matches!(
            store.link_route_backend("r-1", "b-1"),
            Err(ConfigError::Validation(_))
        ));
    }

    /// Story 12.14: the management writes hold a range stream's
    /// `close_on_backend_down` to checked backends, both ways: switching
    /// the setting on over an unchecked backend, and disabling the check
    /// of a backend such a stream links.
    #[test]
    fn a_management_write_refuses_a_closing_range_over_an_unchecked_backend() {
        let refused_for_close = |err: &ConfigError| {
            matches!(err, ConfigError::Validation(m)
                if m.contains("`game`") && m.contains("close_on_backend_down"))
        };
        let store = ConfigStore::open_in_memory().expect("test setup: store");
        let mut checked = sample_stream_backend("b-1", "backend.example.com");
        checked.health_check_enabled = true;
        checked.health_check_port = Some(9187);
        store.create_backend(&checked).expect("test setup: backend");
        let mut range = sample_stream("s-1", "game", StreamProtocol::Tcp, 27000);
        range.port_last = 27015;
        range.close_on_backend_down = true;
        store.create_stream(&range).expect("create");
        store
            .set_stream_backends(&sid("s-1"), &["b-1".to_string()])
            .expect("a checked backend serves a closing range");

        let mut unchecked = checked.clone();
        unchecked.health_check_enabled = false;
        let err = store
            .update_backend(&unchecked)
            .expect_err("disabling the check is refused");
        assert!(refused_for_close(&err), "{err}");
        assert!(
            store
                .get_backend("b-1")
                .expect("get")
                .expect("exists")
                .health_check_enabled,
            "the refused update left the row as it was"
        );

        range.close_on_backend_down = false;
        store.update_stream(&range).expect("switched off");
        store
            .update_backend(&unchecked)
            .expect("the check may go once the setting is off");
        range.close_on_backend_down = true;
        let err = store
            .update_stream(&range)
            .expect_err("switching it on over an unchecked backend is refused");
        assert!(refused_for_close(&err), "{err}");
        assert!(
            !store
                .get_stream(&sid("s-1"))
                .expect("get")
                .expect("exists")
                .close_on_backend_down,
            "the refused update left the row as it was"
        );
    }

    #[test]
    fn links_cascade_on_stream_and_on_backend_deletion() {
        let store = store_with_backends(&[("b-1", "192.0.2.10:25"), ("b-2", "192.0.2.20:25")]);
        for (id, name, port) in [("s-1", "smtp", 25), ("s-2", "submission", 587)] {
            store
                .create_stream(&sample_stream(id, name, StreamProtocol::Tcp, port))
                .expect("create");
            store
                .set_stream_backends(&sid(id), &["b-1".to_string(), "b-2".to_string()])
                .expect("link");
        }
        store.delete_stream(&sid("s-1")).expect("delete stream");
        assert_eq!(
            store.list_streams_for_backend("b-1").expect("links"),
            vec![sid("s-2")]
        );
        store.delete_backend("b-1").expect("delete backend");
        assert_eq!(
            store.list_stream_backends().expect("links"),
            vec![StreamBackend::primary(&sid("s-2"), "b-2")]
        );
    }

    #[test]
    fn every_engine_setting_and_the_backup_flag_round_trip() {
        let store = store_with_backends(&[("b-1", "192.0.2.10:25"), ("b-2", "192.0.2.20:25")]);
        let s = sample_stream_off_default(sample_stream("s-1", "smtp", StreamProtocol::Tcp, 25));
        store.create_stream(&s).expect("create");
        assert_eq!(store.get_stream(&sid("s-1")).expect("get"), Some(s.clone()));
        let mut changed = s.clone();
        changed.load_balancing = LoadBalancing::PeakEwma;
        changed.total_timeout_s = None;
        changed.upload_rate_bps = Some(*Stream::RATE_BPS_RANGE.end());
        changed.source_addresses = vec![
            "192.0.2.51".parse().expect("test setup: address"),
            "2001:db8::50".parse().expect("test setup: address"),
        ];
        store.update_stream(&changed).expect("update");
        assert_eq!(store.get_stream(&sid("s-1")).expect("get"), Some(changed));

        store
            .set_stream_backend_links(&sid("s-1"), &["b-1".to_string()], &["b-2".to_string()])
            .expect("a primary and a backup");
        let links = store.list_stream_backends().expect("links");
        let flags: Vec<(&str, bool)> = links
            .iter()
            .map(|l| (l.backend_id.as_str(), l.backup))
            .collect();
        assert_eq!(flags, vec![("b-1", false), ("b-2", true)]);

        let err = store
            .set_stream_backend_links(&sid("s-1"), &[], &["b-2".to_string()])
            .expect_err("backups alone");
        assert!(
            matches!(&err, ConfigError::Validation(m) if m.contains("`smtp`")),
            "{err}"
        );
        assert!(store
            .set_stream_backend_links(&sid("s-1"), &["b-1".to_string()], &["b-1".to_string()])
            .is_err());
        assert_eq!(store.list_stream_backends().expect("links"), links);
    }

    #[test]
    fn every_tls_field_and_the_link_rule_round_trip() {
        let store = store_with_backends(&[("b-1", "192.0.2.10:443"), ("b-2", "192.0.2.20:443")]);
        let s = crate::models::sample_tls_stream("s-1", "tls", 443);
        store.create_stream(&s).expect("create");
        assert_eq!(store.get_stream(&sid("s-1")).expect("get"), Some(s.clone()));

        let links = vec![
            StreamBackend {
                rule: Some("web".to_string()),
                ..StreamBackend::primary(&sid("s-1"), "b-1")
            },
            StreamBackend {
                rule: Some("bare".to_string()),
                ..StreamBackend::primary(&sid("s-1"), "b-2")
            },
        ];
        store
            .set_stream_links(&sid("s-1"), &links)
            .expect("rule links");
        assert_eq!(store.list_stream_backends().expect("links"), links);

        let mut changed = s.clone();
        changed.tls_mode = StreamTlsMode::Passthrough;
        changed.tls_terminate = None;
        changed.upstream_tls = None;
        changed.clienthello_timeout_ms = None;
        store.update_stream(&changed).expect("update");
        assert_eq!(store.get_stream(&sid("s-1")).expect("get"), Some(changed));

        let err = store
            .set_stream_links(&sid("s-1"), &[StreamBackend::primary(&sid("s-1"), "b-1")])
            .expect_err("a TLS stream's link names a rule");
        assert!(
            matches!(&err, ConfigError::Validation(m) if m.contains("`tls`")),
            "{err}"
        );
        let twice = [links[0].clone(), links[0].clone()];
        assert!(matches!(
            store.set_stream_links(&sid("s-1"), &twice),
            Err(ConfigError::Validation(m)) if m.contains("at most one rule")
        ));
        assert!(matches!(
            store.set_stream_links(&sid("s-1"), &[StreamBackend::primary(&sid("s-9"), "b-1")]),
            Err(ConfigError::Validation(_))
        ));
        assert_eq!(store.list_stream_backends().expect("links"), links);
    }

    /// The 1.11 TLS columns and the migration-89 columns of `id`, as
    /// stored: `(tls_mode, match_rules, no_sni_acknowledged,
    /// clienthello_timeout_ms)` and `(tls_mode_ext, match_rules_ext,
    /// no_sni_acknowledged_ext, clienthello_timeout_ms_ext,
    /// silent_client_acknowledged_ext)`.
    #[allow(clippy::type_complexity)] // the two column tuples are the point of the helper
    fn stored_read_columns(
        store: &ConfigStore,
        id: &str,
    ) -> (
        (String, String, bool, Option<u32>),
        (
            Option<String>,
            Option<String>,
            Option<bool>,
            Option<u32>,
            Option<bool>,
        ),
    ) {
        store
            .conn
            .query_row(
                "SELECT tls_mode, match_rules, no_sni_acknowledged, clienthello_timeout_ms, \
                 tls_mode_ext, match_rules_ext, no_sni_acknowledged_ext, \
                 clienthello_timeout_ms_ext, silent_client_acknowledged_ext \
                 FROM streams WHERE id = ?1",
                params![id],
                |row| {
                    Ok((
                        (row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?),
                        (
                            row.get(4)?,
                            row.get(5)?,
                            row.get(6)?,
                            row.get(7)?,
                            row.get(8)?,
                        ),
                    ))
                },
            )
            .expect("test setup: the row is there")
    }

    /// Story 12.15: a detect stream stores, in the columns 1.11.x reads,
    /// a stream that reads nothing, and its detection state in the
    /// migration-89 columns, on a create and on an update; it reads back
    /// as it was written, every kind and both acknowledgements included.
    /// A stream of any other mode stores nothing there.
    #[test]
    fn a_detect_stream_stores_1_11_legal_columns_and_reads_back_whole() {
        let store = store_with_backends(&[("b-ssh", "192.0.2.10:22"), ("b-web", "192.0.2.11:443")]);
        for silent in [false, true] {
            let label = if silent { "s-silent" } else { "s-wait" };
            let s = crate::models::sample_detect_stream(label, label, 443, silent);
            store.create_stream(&s).expect("create");
            let (legacy, ext) = stored_read_columns(&store, &sid(label));
            assert_eq!(
                legacy,
                ("none".to_string(), "[]".to_string(), false, None),
                "1.11.x reads a stream that reads nothing"
            );
            assert_eq!(ext.0.as_deref(), Some("detect"));
            assert_eq!(
                serde_json::from_str::<Vec<StreamMatchRule>>(ext.1.as_deref().expect("rules"))
                    .expect("the rules decode"),
                s.match_rules
            );
            assert_eq!(ext.2, Some(s.no_sni_acknowledged));
            assert_eq!(ext.3, s.clienthello_timeout_ms);
            assert_eq!(ext.4, Some(s.silent_client_acknowledged));
            assert_eq!(store.get_stream(&sid(label)).expect("get"), Some(s.clone()));
            store.delete_stream(&sid(label)).expect("delete");
        }

        let mut s = crate::models::sample_detect_stream("s-1", "shared", 443, false);
        s.clienthello_timeout_ms = None;
        store.create_stream(&s).expect("create");
        let links = vec![
            StreamBackend {
                rule: Some("ssh".to_string()),
                ..StreamBackend::primary(&sid("s-1"), "b-ssh")
            },
            StreamBackend {
                rule: Some("tls".to_string()),
                ..StreamBackend::primary(&sid("s-1"), "b-web")
            },
        ];
        store
            .set_stream_links(&sid("s-1"), &links)
            .expect("rule links on a detect stream");
        assert_eq!(store.list_stream_backends().expect("links"), links);
        assert_eq!(store.get_stream(&sid("s-1")).expect("get"), Some(s.clone()));
        let err = store
            .set_stream_links(&sid("s-1"), &[StreamBackend::primary(&sid("s-1"), "b-ssh")])
            .expect_err("a detect stream's link names a rule");
        assert!(
            matches!(&err, ConfigError::Validation(m) if m.contains("`shared`")),
            "{err}"
        );

        // An update to passthrough clears the migration-89 columns and
        // stores the mode where 1.11.x reads it.
        let mut passthrough = s.clone();
        passthrough.tls_mode = StreamTlsMode::Passthrough;
        passthrough
            .match_rules
            .retain(|rule| rule.matcher.kind().reads_tls());
        store
            .set_stream_links(&sid("s-1"), &links[1..])
            .expect("the ssh link goes first");
        store.update_stream(&passthrough).expect("to passthrough");
        let (legacy, ext) = stored_read_columns(&store, &sid("s-1"));
        assert_eq!(legacy.0, "passthrough");
        assert_eq!(ext, (None, None, None, None, None));
        assert_eq!(
            store.get_stream(&sid("s-1")).expect("get"),
            Some(passthrough)
        );

        // And back to detect.
        store.update_stream(&s).expect("back to detect");
        let (legacy, ext) = stored_read_columns(&store, &sid("s-1"));
        assert_eq!(legacy.0, "none");
        assert_eq!(ext.0.as_deref(), Some("detect"));
        assert_eq!(store.get_stream(&sid("s-1")).expect("get"), Some(s));
    }

    /// What a node rolled back to 1.11.x can leave in a detect row, and
    /// what this release reads after the roll-forward. 1.11.x writes the
    /// 1.11 columns and never the migration-89 ones; its API refuses a
    /// write while the links name rules, so the edits here are the row
    /// shapes it can still produce (a switch to passthrough replaces the
    /// links in the same write).
    #[test]
    fn an_edit_made_while_rolled_back_decides_the_read_mode() {
        let store = store_with_backends(&[]);
        let s = crate::models::sample_detect_stream("s-1", "shared", 443, true);
        store.create_stream(&s).expect("create");
        let rolled_back_edit = |sql: &str| {
            store
                .conn
                .execute(
                    &format!("UPDATE streams SET {sql} WHERE id = ?1"),
                    params![sid("s-1")],
                )
                .expect("test setup: a 1.11.x edit");
            store.get_stream(&sid("s-1")).expect("reads").expect("kept")
        };

        // An edit of another field leaves the stream a detect one.
        let read = rolled_back_edit("idle_timeout_s = 30");
        assert_eq!(read.tls_mode, StreamTlsMode::Detect);
        assert_eq!(read.match_rules, s.match_rules);
        assert!(read.silent_client_acknowledged);
        assert_eq!(read.idle_timeout_s, 30);

        // A switch to passthrough with a rule of its own is what the row
        // means: the stale detection columns are not read.
        let tls_rule = serde_json::to_string(&vec![crate::models::sample_detect_rule(
            crate::models::StreamMatcherKind::Tls,
        )])
        .expect("test setup: a 1.11 rule");
        let read = rolled_back_edit(&format!(
            "tls_mode = 'passthrough', match_rules = '{tls_rule}', clienthello_timeout_ms = 3000"
        ));
        assert_eq!(read.tls_mode, StreamTlsMode::Passthrough);
        assert_eq!(read.match_rules.len(), 1);
        assert_eq!(read.clienthello_timeout_ms, Some(3_000));
        assert!(!read.silent_client_acknowledged && !read.no_sni_acknowledged);
        read.validate().expect("a valid passthrough stream");
        // The next write here clears them.
        store.update_stream(&read).expect("a 1.12.0 write");
        assert_eq!(
            stored_read_columns(&store, &sid("s-1")).1,
            (None, None, None, None, None)
        );
    }

    /// A 1.11.x binary can switch a detect stream to UDP: the row then
    /// holds the 1.11 columns of a UDP stream beside the stale detection
    /// columns, which are not read on a UDP row.
    #[test]
    fn a_detect_stream_switched_to_udp_while_rolled_back_reads_as_udp() {
        let store = store_with_backends(&[]);
        let detect = crate::models::sample_detect_stream("s-1", "shared", 443, true);
        store.create_stream(&detect).expect("create");
        let detection = stored_read_columns(&store, &sid("s-1")).1;
        let switched = sample_stream("s-1", "shared", StreamProtocol::Udp, 443);
        store
            .update_stream(&switched)
            .expect("test setup: the 1.11 columns of the switch");
        // 1.11.x never names the migration-89 columns: they stay as the
        // detect stream left them.
        store
            .conn
            .execute(
                "UPDATE streams SET tls_mode_ext = ?2, match_rules_ext = ?3, \
                 no_sni_acknowledged_ext = ?4, clienthello_timeout_ms_ext = ?5, \
                 silent_client_acknowledged_ext = ?6 WHERE id = ?1",
                params![
                    sid("s-1"),
                    detection.0,
                    detection.1,
                    detection.2,
                    detection.3,
                    detection.4
                ],
            )
            .expect("test setup: the stale detection columns");
        assert_eq!(stored_read_columns(&store, &sid("s-1")).1, detection);

        let read = store.get_stream(&sid("s-1")).expect("reads").expect("kept");
        assert_eq!(read.protocol, StreamProtocol::Udp);
        assert_eq!(read.tls_mode, StreamTlsMode::None);
        assert!(read.match_rules.is_empty());
        assert!(!read.silent_client_acknowledged && !read.no_sni_acknowledged);
        assert_eq!(read.clienthello_timeout_ms, None);
        read.validate().expect("a valid UDP stream");
        store.update_stream(&read).expect("a 1.12.0 write");
        assert_eq!(
            stored_read_columns(&store, &sid("s-1")).1,
            (None, None, None, None, None)
        );
    }

    /// A detection row a later release wrote, whose mode or rules this
    /// binary does not know, reads as the stream its 1.11 columns
    /// describe rather than failing the whole list; a `tls_mode` no
    /// release writes stays corrupt.
    #[test]
    fn unknown_detection_columns_read_as_the_1_11_columns() {
        let store = store_with_backends(&[]);
        store
            .create_stream(&crate::models::sample_detect_stream(
                "s-1", "shared", 443, false,
            ))
            .expect("create");
        for sql in [
            "tls_mode_ext = 'from_a_later_release'",
            "tls_mode_ext = 'detect', \
             match_rules_ext = '[{\"name\":\"x\",\"matcher\":{\"kind\":\"from_a_later_release\"}}]'",
        ] {
            store
                .conn
                .execute(
                    &format!("UPDATE streams SET {sql} WHERE id = ?1"),
                    params![sid("s-1")],
                )
                .expect("test setup: a later release wrote the row");
            let listed = store.list_streams().expect("the list holds");
            assert_eq!(listed[0].tls_mode, StreamTlsMode::None, "{sql}");
            assert!(listed[0].match_rules.is_empty(), "{sql}");
        }
        store
            .conn
            .execute(
                "UPDATE streams SET tls_mode = 'nonsense' WHERE id = ?1",
                params![sid("s-1")],
            )
            .expect("test setup: a damaged row");
        assert!(matches!(store.list_streams(), Err(ConfigError::Corrupt(_))));
    }

    #[test]
    fn every_source_control_and_the_link_cap_round_trip() {
        let store = store_with_backends(&[("b-1", "192.0.2.10:5432"), ("b-2", "192.0.2.20:5432")]);
        let mut s = sample_stream("s-1", "pg", StreamProtocol::Tcp, 5432);
        s.source_allow_cidrs = vec!["192.0.2.0/24".to_string(), "2001:db8::/32".to_string()];
        s.source_deny_cidrs = vec!["192.0.2.66".to_string()];
        s.geoip = Some(GeoIpConfig {
            mode: GeoIpMode::Allowlist,
            countries: vec!["fr".to_string(), " DE ".to_string(), "FR".to_string()],
        });
        s.source_max_connections = Some(16);
        s.max_pending_connections = 32;
        s.source_open_rate = Some(5);
        s.open_rate = Some(500);
        store.create_stream(&s).expect("create");
        let stored = store.get_stream(&sid("s-1")).expect("get").expect("kept");
        let mut expected = s.clone();
        expected.geoip = Some(GeoIpConfig {
            mode: GeoIpMode::Allowlist,
            countries: vec!["FR".to_string(), "DE".to_string()],
        });
        assert_eq!(stored, expected, "the GeoIP list is stored normalised");

        s.source_allow_cidrs.clear();
        s.geoip = None;
        s.source_open_rate = None;
        store.update_stream(&s).expect("update");
        assert_eq!(store.get_stream(&sid("s-1")).expect("get"), Some(s.clone()));

        let links = vec![
            StreamBackend {
                max_active: Some(100),
                ..StreamBackend::primary(&sid("s-1"), "b-1")
            },
            StreamBackend::primary(&sid("s-1"), "b-2"),
        ];
        store
            .set_stream_links(&sid("s-1"), &links)
            .expect("a capped and an uncapped link");
        assert_eq!(store.list_stream_backends().expect("links"), links);
        let zero = [StreamBackend {
            max_active: Some(0),
            ..StreamBackend::primary(&sid("s-1"), "b-1")
        }];
        let err = store
            .set_stream_links(&sid("s-1"), &zero)
            .expect_err("a cap of 0");
        assert!(
            matches!(&err, ConfigError::Validation(m) if m.contains("max_active")),
            "{err}"
        );
        assert_eq!(store.list_stream_backends().expect("links"), links);

        s.source_deny_cidrs = vec!["0.0.0.0/0".to_string()];
        assert!(matches!(
            store.update_stream(&s),
            Err(ConfigError::Validation(m)) if m.contains("source_deny_cidrs")
        ));
    }

    #[test]
    fn server_names_are_stored_canonical_whoever_writes_them() {
        let store = store_with_backends(&[]);
        let mut s = crate::models::sample_tls_stream("s-1", "tls", 443);
        s.match_rules[0].matcher = StreamMatcher::Tls {
            server_names: vec!["App.Example.COM.".to_string()],
            alpn: Vec::new(),
        };
        store.create_stream(&s).expect("create");
        let stored = store.get_stream(&sid("s-1")).expect("get").expect("kept");
        assert_eq!(
            stored.match_rules[0].matcher.server_names(),
            ["app.example.com".to_string()]
        );
        s.match_rules[0].matcher = StreamMatcher::Tls {
            server_names: vec!["API.example.com".to_string()],
            alpn: Vec::new(),
        };
        store.update_stream(&s).expect("update");
        let stored = store.get_stream(&sid("s-1")).expect("get").expect("kept");
        assert_eq!(
            stored.match_rules[0].matcher.server_names(),
            ["api.example.com".to_string()]
        );
    }

    #[test]
    fn the_udp_settings_round_trip_and_a_tcp_row_carries_none() {
        let store = store_with_backends(&[]);
        let mut dns = sample_stream("s-1", "dns", StreamProtocol::Udp, 53);
        // Private, so the per-source cap may go back to its default.
        dns.listen_address = "10.0.0.53".parse().expect("test setup: address");
        let udp = dns.udp.as_mut().expect("test setup: udp");
        udp.max_sessions = 9_000;
        udp.source_session_cap = Some(12);
        udp.requests_per_session = None;
        udp.responses_per_request = 0;
        udp.response_bytes_ratio = 4;
        udp.unbounded_responses = true;
        udp.source_datagram_rate = 50;
        udp.source_byte_rate = 65_507;
        udp.max_datagram_bytes = 65_507;
        dns.idle_timeout_s = 3_600;
        dns.total_timeout_s = Some(60);
        store.create_stream(&dns).expect("create");
        assert_eq!(
            store.get_stream(&sid("s-1")).expect("get"),
            Some(dns.clone())
        );

        let udp = dns.udp.as_mut().expect("test setup: udp");
        udp.source_session_cap = None;
        udp.requests_per_session = Some(1);
        udp.unbounded_responses = false;
        store.update_stream(&dns).expect("update");
        assert_eq!(store.get_stream(&sid("s-1")).expect("get"), Some(dns));

        let smtp = sample_stream("s-2", "smtp", StreamProtocol::Tcp, 25);
        store.create_stream(&smtp).expect("create");
        let nulls: i64 = store
            .conn
            .query_row(
                "SELECT COUNT(*) FROM streams WHERE id = ?1 AND udp_max_sessions IS NULL \
                 AND udp_source_session_cap IS NULL AND udp_requests_per_session IS NULL \
                 AND udp_responses_per_request IS NULL AND udp_response_bytes_ratio IS NULL \
                 AND udp_unbounded_responses IS NULL AND udp_source_datagram_rate IS NULL \
                 AND udp_source_byte_rate IS NULL AND udp_max_datagram_bytes IS NULL",
                params![sid("s-2")],
                |row| row.get(0),
            )
            .expect("count");
        assert_eq!(nulls, 1, "a TCP row stores no UDP setting");
        assert_eq!(store.get_stream(&sid("s-2")).expect("get"), Some(smtp));
    }

    #[test]
    fn a_row_whose_udp_columns_disagree_with_its_protocol_is_corrupt() {
        let store = store_with_backends(&[]);
        store
            .create_stream(&sample_stream("s-1", "dns", StreamProtocol::Udp, 53))
            .expect("create");
        store
            .create_stream(&sample_stream("s-2", "smtp", StreamProtocol::Tcp, 25))
            .expect("create");
        store
            .conn
            .execute(
                "UPDATE streams SET udp_max_sessions = NULL WHERE id = ?1",
                params![sid("s-1")],
            )
            .expect("test setup: a UDP row without its cap");
        assert!(matches!(
            store.get_stream(&sid("s-1")),
            Err(ConfigError::Corrupt(m)) if m.contains("udp_max_sessions")
        ));
        store
            .conn
            .execute(
                "UPDATE streams SET udp_max_sessions = 4096 WHERE id = ?1",
                params![sid("s-2")],
            )
            .expect("test setup: a TCP row with a UDP value");
        assert!(matches!(
            store.get_stream(&sid("s-2")),
            Err(ConfigError::Corrupt(m)) if m.contains("TCP stream carries UDP settings")
        ));
    }

    #[test]
    fn a_udp_stream_takes_a_backup() {
        let store = store_with_backends(&[("b-1", "192.0.2.10:53"), ("b-2", "192.0.2.20:53")]);
        store
            .create_stream(&sample_stream("s-1", "dns", StreamProtocol::Udp, 53))
            .expect("create");
        store
            .set_stream_backend_links(&sid("s-1"), &["b-1".to_string()], &["b-2".to_string()])
            .expect("a primary and a backup on UDP");
    }

    #[test]
    fn a_local_backend_is_refused_on_a_stream_without_the_flag() {
        let store = store_with_backends(&[("b-1", "127.0.0.1:5432")]);
        let mut s = sample_stream("s-1", "pg", StreamProtocol::Tcp, 5432);
        store.create_stream(&s).expect("create");
        let err = store
            .set_stream_backends(&sid("s-1"), &["b-1".to_string()])
            .expect_err("local");
        assert!(
            matches!(&err, ConfigError::Validation(m) if m.contains("allow_local_backend")),
            "{err}"
        );
        s.allow_local_backend = true;
        store.update_stream(&s).expect("flag on");
        store
            .set_stream_backends(&sid("s-1"), &["b-1".to_string()])
            .expect("with the flag");
        // Turning the flag off again under a local backend is refused.
        s.allow_local_backend = false;
        assert!(store.update_stream(&s).is_err());
    }

    #[test]
    fn an_import_dropping_a_stream_removes_it_and_its_links() {
        let store = store_with_backends(&[("b-1", "192.0.2.10:25")]);
        store
            .create_stream(&sample_stream("s-1", "smtp", StreamProtocol::Tcp, 25))
            .expect("create");
        store
            .set_stream_backends(&sid("s-1"), &["b-1".to_string()])
            .expect("link");
        let mut data =
            crate::import::parse_toml(&crate::export::export_to_toml(&store).expect("export"))
                .expect("parses");
        data.streams.clear();
        data.stream_backends.clear();
        crate::import::import_to_store(&store, &data).expect("imports");
        assert!(store.list_streams().expect("list").is_empty());
        assert!(store.list_stream_backends().expect("links").is_empty());
    }

    #[test]
    fn a_checked_write_inside_a_transaction_rolls_back_alone() {
        let store = store_with_backends(&[("b-1", "192.0.2.10:53")]);
        store
            .create_stream(&sample_stream("s-1", "dns", StreamProtocol::Udp, 53))
            .expect("create");
        store
            .set_stream_backends(&sid("s-1"), &["b-1".to_string()])
            .expect("link");
        insert_route(&store, "r-1", "app.example.com");
        let outcome: Result<()> = store.in_transaction(|s| {
            s.create_backend(&sample_stream_backend("b-2", "192.0.2.20:80"))?;
            assert!(s.link_route_backend("r-1", "b-1").is_err());
            s.link_route_backend("r-1", "b-2")
        });
        outcome.expect("the refused link did not poison the transaction");
        assert_eq!(
            store.list_backends_for_route("r-1").expect("links"),
            vec!["b-2"]
        );
    }
}
