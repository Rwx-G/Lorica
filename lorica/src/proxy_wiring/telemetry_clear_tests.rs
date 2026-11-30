//! The worker's half of a telemetry clear: what it hands over and what
//! it drops before the supervisor clears the store.

use std::sync::Arc;

use chrono::{Duration, Utc};
use lorica_api::logs::LogEntry;
use lorica_command::{
    command, Command, CommandType, IncomingCommand, ResponseStatus, TelemetryClear,
};
use lorica_config::ConfigStore;

use super::worker_rpc::handle_telemetry_clear;

fn clear_command(clear: TelemetryClear) -> Command {
    Command::rpc(
        7,
        CommandType::TelemetryClear,
        command::Payload::TelemetryClear(clear),
    )
}

/// Run the handler on `clear` and return the status it replied with.
async fn run(
    clear: TelemetryClear,
    log_store: &lorica_api::server::LogStoreSlot,
    sla: &lorica_bench::SlaCollector,
) -> ResponseStatus {
    let (tx_out, mut rx_out) = tokio::sync::mpsc::channel(8);
    let inc = IncomingCommand::for_test(clear_command(clear), tx_out);
    handle_telemetry_clear(inc, log_store, sla, 0).await;
    let reply = rx_out.recv().await.expect("the handler replies");
    match reply.kind {
        Some(lorica_command::envelope::Kind::Response(resp)) => resp.typed_status(),
        other => panic!("expected a response, got {other:?}"),
    }
}

fn stored_requests(store: &ConfigStore, route_id: &str) -> i64 {
    let now = Utc::now();
    store
        .query_sla_buckets(
            route_id,
            &(now - Duration::hours(1)),
            &(now + Duration::hours(1)),
            "passive",
        )
        .expect("buckets")
        .iter()
        .map(|b| b.request_count)
        .sum()
}

#[tokio::test]
async fn a_route_sla_clear_drops_that_route_s_unflushed_minutes_and_no_other() {
    let sla = lorica_bench::SlaCollector::new();
    sla.record("cleared", 200, 10);
    sla.record("kept", 200, 10);

    let status = run(
        TelemetryClear {
            sla_route_id: "cleared".into(),
            ..Default::default()
        },
        &lorica_api::server::LogStoreSlot::default(),
        &sla,
    )
    .await;
    assert_eq!(status, ResponseStatus::Ok);

    let store = ConfigStore::open_in_memory().expect("test setup: store");
    sla.flush_all(&store);
    assert_eq!(
        stored_requests(&store, "cleared"),
        0,
        "the minute came back"
    );
    assert_eq!(stored_requests(&store, "kept"), 1);
}

#[tokio::test]
async fn an_access_log_clear_lands_the_queued_rows_before_replying() {
    let dir = tempfile::tempdir().expect("test setup: tempdir");
    let log_store = Arc::new(lorica_api::log_store::LogStore::open(dir.path()).expect("store"));
    let writer = lorica_api::log_writer::spawn_log_writer(Arc::clone(&log_store));
    let slot =
        lorica_api::server::LogStoreSlot::opened(Arc::clone(&log_store), Some(writer.clone()));
    writer.enqueue_access(LogEntry {
        id: 0,
        timestamp: Utc::now().to_rfc3339(),
        method: "GET".into(),
        path: "/queued".into(),
        host: "app.example.com".into(),
        status: 200,
        latency_ms: 3,
        backend: "10.0.0.10:8080".into(),
        error: None,
        client_ip: "192.0.2.10".into(),
        is_xff: false,
        xff_proxy_ip: String::new(),
        source: String::new(),
        request_id: "req-queued".into(),
    });

    let status = run(
        TelemetryClear {
            access_logs: true,
            ..Default::default()
        },
        &slot,
        &lorica_bench::SlaCollector::new(),
    )
    .await;
    assert_eq!(status, ResponseStatus::Ok);
    assert_eq!(
        log_store.count().expect("count"),
        1,
        "the queued row is stored before the reply, so the supervisor's delete removes it"
    );
}

#[tokio::test]
async fn a_malformed_clear_is_refused() {
    let (tx_out, mut rx_out) = tokio::sync::mpsc::channel(8);
    let inc = IncomingCommand::for_test(Command::new(CommandType::TelemetryClear, 9), tx_out);
    handle_telemetry_clear(
        inc,
        &lorica_api::server::LogStoreSlot::default(),
        &lorica_bench::SlaCollector::new(),
        0,
    )
    .await;
    let reply = rx_out.recv().await.expect("the handler replies");
    match reply.kind {
        Some(lorica_command::envelope::Kind::Response(resp)) => {
            assert_eq!(resp.typed_status(), ResponseStatus::Error);
        }
        other => panic!("expected a response, got {other:?}"),
    }
}
