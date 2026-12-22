# shellcheck shell=bash
# Story 12.1 scenarios in the L4 phase (Story 12.12 Lot L): the cold
# rollback of AC #3 (D-h), in the `streams-single` profile, against the
# released 1.11.2 since Story 12.13, whose rollback cases it carries (a
# `p2c` route and stream, a transparent stream), as it carries Story
# 12.14's (a UDP-checked and a port-checked backend) and Story 12.15's (a
# detect stream). IV1 and IV2 run in the
# `cluster` profile's smoke, the hot rollback in the `hot-upgrade`
# profile's. Sourced by l4/run-l4.sh; the shared `l4s_*` helpers are
# l4/lib.sh's.
#
# The baseline is `lorica-baseline-single` (docker-compose.l4.yml): the
# released package's binary on the streams-single node's volumes,
# started through the node's own entrypoint, in a profile of its own so
# the `streams-single` profile never starts it. It carries the `l4-node`
# alias, so the client's API script and tools reach whichever binary
# runs.

L4L_BASELINE=lorica-baseline-single
L4L_BASELINE_PROFILE=streams-single-baseline
L4L_BASELINE_VERSION=1.11.2
L4L_HOST=l4l-rollback.test
L4L_STREAM_PORT=7900
L4L_P2C_PORT=7901
L4L_TRANSPARENT_PORT=7902
# Story 12.14: a TCP range stream over the port-checked portless backend,
# forwarding each port to the same port of the client, and a UDP stream
# over the UDP-checked backend.
L4L_RANGE_FIRST=7903
L4L_RANGE_LAST=7904
L4L_UDP_PORT=7905
L4L_CHECK_INTERVAL_S=5
# Story 12.15: a detect stream whose `ssh` rule forwards to the client's
# TCP echo.
L4L_DETECT_PORT=7906

l4l_baseline() {
    l4_compose --profile "$L4L_BASELINE_PROFILE" "$@"
}

# `<count> <max version>` of schema_migrations, read in <service> as the
# `lorica` user: a reader of a WAL database may create its -shm and -wal
# files, which root would leave unwritable to Lorica.
l4l_schema() {
    l4_compose exec -T -u lorica "$1" sqlite3 /var/lib/lorica/lorica.db \
        "SELECT COUNT(*) || ' ' || MAX(version) FROM schema_migrations" | tr -d '\r'
}

# The status of one request to the rollback route through l4-node:8080.
l4l_route_status() {
    l4_client python3 /tests/l4/http_loop.py get --target l4-node:8080 --host-header "$L4L_HOST" --timeout 2 \
        | tr -d '\r' | l4_client jq -r .status | tr -d '\r'
}

# The route answering 200, polled for up to 20 s; prints the last status.
l4l_wait_route() {
    local i status=000
    for i in $(seq 1 100); do
        status=$(l4l_route_status 2>/dev/null) || status=000
        [ "$status" = 200 ] && break
        sleep 0.2
    done
    echo "$status"
}

# One line echoed through a stream port of l4-node: prints the echo, or
# `refused` / `no answer`.
L4L_ECHO='import socket, sys
try:
    s = socket.create_connection(("l4-node", int(sys.argv[1])), timeout=3)
    s.sendall(b"rollback\n")
    data = s.recv(64)
    print(data.decode().strip() or "closed")
except ConnectionRefusedError:
    print("refused")
except OSError as e:
    print(f"no answer ({e.__class__.__name__})")
'

# Usage: l4l_echo [<port>] (default: the plain stream's)
l4l_echo() {
    l4_client python3 -c "$L4L_ECHO" "${1:-$L4L_STREAM_PORT}" | tr -d '\r'
}

# One datagram echoed through a UDP stream port of l4-node: prints the
# echo, or `no answer`.
L4L_UDP_ECHO='import socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(3)
    try:
        s.sendto(b"rollback", ("l4-node", int(sys.argv[1])))
        print(s.recvfrom(64)[0].decode().strip() or "empty")
    except OSError as e:
        print(f"no answer ({e.__class__.__name__})")
'

l4l_udp_echo() {
    l4_client python3 -c "$L4L_UDP_ECHO" "$L4L_UDP_PORT" | tr -d '\r'
}

# An SSH version line through the detect stream's port: prints the echo
# (the line itself), or `closed` / `no answer`.
L4L_SSH_LINE='import socket, sys
try:
    s = socket.create_connection(("l4-node", int(sys.argv[1])), timeout=3)
    s.sendall(b"SSH-2.0-l4l-rollback\r\n")
    data = s.recv(64)
    print(data.decode().strip() or "closed")
except ConnectionResetError:
    print("closed")
except OSError as e:
    print(f"no answer ({e.__class__.__name__})")
'

l4l_detect_echo() {
    l4_client python3 -c "$L4L_SSH_LINE" "$L4L_DETECT_PORT" | tr -d '\r'
}

# `<tls_mode>|<match_rules>|<no_sni_acknowledged>|<clienthello_timeout_ms>|<tls_mode_ext>`
# of a stream row: the 1.11 columns, then the one 1.11.x never reads.
l4l_stored_detect() {
    l4_compose exec -T -u lorica "$1" sqlite3 /var/lib/lorica/lorica.db \
        "SELECT tls_mode || '|' || match_rules || '|' || no_sni_acknowledged || '|' || IFNULL(clienthello_timeout_ms, '') || '|' || IFNULL(tls_mode_ext, '') FROM streams WHERE id = '$2'" | tr -d '\r'
}

# Every stream port of Story 12.14's cases, echoed: `<range first>
# <range last> <udp>` echoes, `rollback` each when all three serve.
l4l_checked_echoes() {
    echo "$(l4l_echo "$L4L_RANGE_FIRST") $(l4l_echo "$L4L_RANGE_LAST") $(l4l_udp_echo)"
}

# A backend's check as the API reads it: `[health_check,
# health_check_port, health_check_enabled]`.
l4l_check() {
    l4_api GET "/api/v1/backends/$1" | l4_client jq -c '[.data.health_check, .data.health_check_port, .data.health_check_enabled]' | tr -d '\r'
}

l4l_health() {
    l4_api GET "/api/v1/backends/$1" | l4_client jq -r .data.health_status | tr -d '\r'
}

# `<health_check_enabled>|<health_check_enabled_ext>|<health_check_port>`
# of a backend row, read in <service> as l4l_schema reads.
l4l_stored_check() {
    l4_compose exec -T -u lorica "$1" sqlite3 /var/lib/lorica/lorica.db \
        "SELECT health_check_enabled || '|' || IFNULL(health_check_enabled_ext, '') || '|' || IFNULL(health_check_port, '') FROM backends WHERE id = '$2'" | tr -d '\r'
}

# Delete the backends of Story 12.14's cases by name, so their checks do
# not run on under the profile's later scenarios, and Story 12.15's.
L4L_DELETE_CHECKED_SCRIPT='
api GET /api/v1/backends | jq -r ".data.backends[] | select(.name == \"l4l-udp-check\" or .name == \"l4l-port-check\" or .name == \"l4l-detect-echo\") | .id" |
while read -r b; do
    api DELETE "/api/v1/backends/$b" >/dev/null || true
done
'

# A stream as the API reads it, keys sorted, without its bind state and
# its `updated_at` (the save under the release moves it).
l4l_stream() {
    l4_api GET "/api/v1/streams/$1" | l4_client jq -cS '.data | del(.bind, .updated_at)' | tr -d '\r'
}

# One field of a stream, or of the rollback route, as the API reads it.
l4l_stream_field() {
    l4_api GET "/api/v1/streams/$1" | l4_client jq -c ".data.$2" | tr -d '\r'
}

l4l_route_field() {
    l4_api GET /api/v1/routes | l4_client jq -c --arg h "$L4L_HOST" ".data.routes[] | select(.hostname == \$h) | .$1" | tr -d '\r'
}

l4l_route_id() {
    l4_api GET /api/v1/routes | l4_client jq -r --arg h "$L4L_HOST" '.data.routes[] | select(.hostname == $h) | .id' | tr -d '\r'
}

# On the scenario's exit: the baseline container goes, and the node comes
# back if the scenario ended while it was stopped, so a failure here
# leaves the next scenario of the profile a node to run against.
l4l_restore() {
    l4l_baseline rm -sf "$L4L_BASELINE" >/dev/null 2>&1 || true
    if [ -z "$(l4_compose ps -q --status running "$L4_NODE" 2>/dev/null)" ]; then
        l4s_restart_node
    fi
    local route
    route=$(l4l_route_id 2>/dev/null) || route=""
    [ -z "$route" ] || l4_api DELETE "/api/v1/routes/${route}" >/dev/null 2>&1 || true
    l4s_cleanup_streams l4l-
    l4s_client_script "$L4L_DELETE_CHECKED_SCRIPT" >/dev/null 2>&1 || true
}
# Wait until the API on l4-node answers, whichever binary serves it.
l4l_wait_api() {
    local service="$1" i
    for i in $(seq 1 60); do
        if l4_compose exec -T "$service" sh -c 'curl -skf https://127.0.0.1:19443/ >/dev/null' >/dev/null 2>&1; then
            return 0
        fi
        sleep 2
    done
    return 1
}

# AC #3 (D-h) with Story 12.13's cases: this tree has migrated the node's
# database and holds a backend with an HTTP check on `/h`, one with a
# send/expect check, a `p2c` route, and three streams on the second
# backend: a plain one, a `p2c` one and a transparent one, which this
# node, without CAP_NET_RAW, holds failed with `transparent_capability`.
# The node is stopped and the released 1.11.2 runs on the same volume:
# it starts, applies no migration, serves the route and reads it as
# `least_conn`, binds and serves all three streams (the `p2c` one as
# `least_conn`, the transparent one from the node's own address, the
# column unknown to it), and lists both backends. Through its API the
# first backend's path becomes `/x`, the route is moved to `round_robin`
# and the `p2c` stream is saved unchanged. Stopped, and this tree started
# again: the first backend reads `http /x`, the send/expect check is
# unchanged, the route reads `round_robin` (the edit made on 1.11.2
# wins over the stale `p2c` it left beside it), the three streams read
# as before the rollback (`p2c` and transparent included), the plain and
# `p2c` streams bind and echo, and the transparent one is failed again
# with `transparent_capability`.
#
# Story 12.14's cases ride the same round trip: a backend checked by
# `udp_send_expect` behind a UDP stream, and a portless one checked by a
# TCP connect on its health_check_port behind a TCP range stream, both
# healthy and stored with the legacy `health_check_enabled` 0 and
# `health_check_enabled_ext` naming why (2 for the UDP kind, 1 for the
# check port), beside the send/expect backend stored as
# 1.11.x stores it. 1.11.2 reads both checks as off, counts no failed
# probe for either over the threshold's intervals, and serves both
# streams through them; back on this tree both checks read as before,
# on, and both backends are healthy and serve again.
#
# Story 12.15's case rides it too: a detect stream with an `ssh` rule to
# the client's echo, through a backend of its own (a backend linked to
# it cannot be saved under 1.11.2, nor can a stream sharing it, see
# below), stored with its 1.11 columns at 1.11-legal values
# (`none`, `[]`, 0, no timeout) and `detect` in `tls_mode_ext`. 1.11.2
# lists every stream, reads it as mode `none`, binds it and ends its
# connections `no_healthy_backend` (its links ask for a rule the stream
# no longer has), and refuses 422 a save of it and an edit of its backend
# (its links name a rule a mode-none stream may not carry,
# RuleOnNonTlsStream); back on this tree it reads as before, binds and
# routes the SSH line to the echo again.
scenario_12_1_ac3_rollback_cold_1_11_2() {
    local client_ip http echo stream p2c transparent hc_http hc_se schema_new version schema_old \
        status_old route_lb_old p2c_lb_old echo_old echo_p2c_old echo_tr_old listed path_old \
        schema_back hc_http_back hc_se_back route_lb_back bound echo_back echo_p2c_back failed_back \
        stream_before p2c_before tr_before stream_after p2c_after tr_after route id \
        udp_checked port_checked range udp_stream udp_check port_check stored_udp stored_port stored_se \
        echoes checks_old health_old failures_old echoes_old checks_back health_back echoes_back port \
        detect stored_detect detect_line detect_before streams_old detect_mode_old detect_line_old \
        detect_nhb_old detect_save_old detect_after detect_line_back detect_echo detect_backend_old
    trap l4l_restore EXIT
    l4s_cleanup_streams l4l-
    l4s_client_script "$L4L_DELETE_CHECKED_SCRIPT" >/dev/null 2>&1 || true
    l4s_echo_backends
    l4s_client_daemon tcp "$L4S_HTTP_PORT" python3 /tests/l4/http_loop.py serve --port "$L4S_HTTP_PORT"
    for port in "$L4L_RANGE_FIRST" "$L4L_RANGE_LAST"; do
        l4s_client_daemon tcp "$port" socat "TCP-LISTEN:${port},fork,reuseaddr" EXEC:cat
    done
    client_ip=$(l4s_client_ip)

    http=$(l4s_create_backend "{\"name\":\"l4l-http-check\",\"address\":\"${client_ip}:${L4S_HTTP_PORT}\",\"health_check_enabled\":false,\"health_check\":{\"kind\":\"http\",\"path\":\"/h\"}}") \
        || fail "backend with an HTTP check refused: ${http}"
    echo=$(l4s_create_backend "{\"name\":\"l4l-send-expect\",\"address\":\"${client_ip}:${L4S_TCP_ECHO_PORT}\",\"health_check_enabled\":true,\"health_check_interval_s\":5,\"health_check\":{\"kind\":\"tcp_send_expect\",\"send\":{\"text\":\"PING\\r\\n\"},\"expect\":[{\"match\":\"prefix\",\"bytes\":{\"text\":\"PING\"}}],\"timeout_ms\":2000}}") \
        || fail "backend with a send/expect check refused: ${echo}"
    l4s_client_script 'api POST /api/v1/routes "$1" >/dev/null' \
        "{\"hostname\":\"${L4L_HOST}\",\"backend_ids\":[\"${http}\"],\"load_balancing\":\"p2c\"}" || fail "p2c route create refused"
    local base="\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"backend_ids\":[\"${echo}\"]"
    stream=$(l4s_create_stream "{\"name\":\"l4l-cold-stream\",${base},\"port_first\":${L4L_STREAM_PORT}}") \
        || fail "stream create refused: ${stream}"
    p2c=$(l4s_create_stream "{\"name\":\"l4l-p2c-stream\",${base},\"port_first\":${L4L_P2C_PORT},\"load_balancing\":\"p2c\"}") \
        || fail "p2c stream create refused: ${p2c}"
    transparent=$(l4s_create_stream "{\"name\":\"l4l-transparent-stream\",${base},\"port_first\":${L4L_TRANSPARENT_PORT},\"transparent\":true}") \
        || fail "transparent stream create refused: ${transparent}"
    udp_checked=$(l4s_create_backend "{\"name\":\"l4l-udp-check\",\"address\":\"${client_ip}:${L4S_UDP_ECHO_PORT}\",\"health_check_enabled\":true,\"health_check_interval_s\":${L4L_CHECK_INTERVAL_S},\"health_check\":{\"kind\":\"udp_send_expect\",\"send\":{\"text\":\"l4l\"},\"expect\":[{\"match\":\"prefix\",\"bytes\":{\"text\":\"l4l\"}}],\"timeout_ms\":1000}}") \
        || fail "backend with a UDP check refused: ${udp_checked}"
    port_checked=$(l4s_create_backend "{\"name\":\"l4l-port-check\",\"address\":\"${client_ip}\",\"health_check_enabled\":true,\"health_check_interval_s\":${L4L_CHECK_INTERVAL_S},\"health_check_port\":${L4S_TCP_ECHO_PORT}}") \
        || fail "portless backend with a check port refused: ${port_checked}"
    range=$(l4s_create_stream "{\"name\":\"l4l-range-stream\",\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"port_first\":${L4L_RANGE_FIRST},\"port_last\":${L4L_RANGE_LAST},\"backend_ids\":[\"${port_checked}\"]}") \
        || fail "range stream create refused: ${range}"
    # On 0.0.0.0, which both binaries can bind, with the explicit
    # per-source cap the listen-address rule asks of a wildcard.
    udp_stream=$(l4s_create_stream "{\"name\":\"l4l-udp-stream\",\"protocol\":\"udp\",\"listen_address\":\"0.0.0.0\",\"port_first\":${L4L_UDP_PORT},\"backend_ids\":[\"${udp_checked}\"],\"udp\":{\"source_session_cap\":16}}") \
        || fail "UDP stream create refused: ${udp_stream}"
    detect_echo=$(l4s_create_backend "{\"name\":\"l4l-detect-echo\",\"address\":\"${client_ip}:${L4S_TCP_ECHO_PORT}\",\"health_check_enabled\":false}") \
        || fail "the detect stream's backend was refused: ${detect_echo}"
    detect=$(l4s_create_stream "{\"name\":\"l4l-detect-stream\",\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"port_first\":${L4L_DETECT_PORT},\"tls_mode\":\"detect\",\"match_rules\":[{\"name\":\"ssh\",\"matcher\":{\"kind\":\"ssh\"},\"backend_ids\":[\"${detect_echo}\"]}]}") \
        || fail "detect stream create refused: ${detect}"
    l4s_wait_bind "$detect" bound 5 >/dev/null || fail "the detect stream did not bind under this tree"
    detect_line=$(l4l_detect_echo)
    [ "$detect_line" = SSH-2.0-l4l-rollback ] || fail "the detect stream did not route the SSH line to the echo under this tree: ${detect_line}"
    stored_detect=$(l4l_stored_detect "$L4_NODE" "$detect")
    [ "$stored_detect" = "none|[]|0||detect" ] \
        || fail "the detect stream is stored as ${stored_detect} (tls_mode|match_rules|no_sni_acknowledged|clienthello_timeout_ms|tls_mode_ext), not none|[]|0||detect"
    detect_before=$(l4l_stream "$detect")
    l4s_wait_bind "$range" bound 5 >/dev/null || fail "the range stream did not bind under this tree"
    l4s_wait_bind "$udp_stream" bound 5 >/dev/null || fail "the UDP stream did not bind under this tree"
    l4s_wait_health "$udp_checked" healthy 30 >/dev/null || fail "the UDP-checked backend never read healthy under this tree"
    l4s_wait_health "$port_checked" healthy 30 >/dev/null || fail "the port-checked backend never read healthy under this tree"
    echoes=$(l4l_checked_echoes)
    [ "$echoes" = "rollback rollback rollback" ] || fail "the range and UDP streams did not echo under this tree: ${echoes}"
    udp_check=$(l4l_check "$udp_checked")
    port_check=$(l4l_check "$port_checked")
    stored_udp=$(l4l_stored_check "$L4_NODE" "$udp_checked")
    stored_port=$(l4l_stored_check "$L4_NODE" "$port_checked")
    stored_se=$(l4l_stored_check "$L4_NODE" "$echo")
    [ "$stored_udp" = "0|2|" ] || fail "the UDP-checked backend is stored as ${stored_udp} (enabled|ext|port), not 0|2|"
    [ "$stored_port" = "0|1|${L4S_TCP_ECHO_PORT}" ] || fail "the port-checked backend is stored as ${stored_port}, not 0|1|${L4S_TCP_ECHO_PORT}"
    [ "$stored_se" = "1||" ] || fail "the send/expect backend, a check 1.11.x runs, is stored as ${stored_se}, not 1||"
    l4s_wait_bind "$stream" bound 5 >/dev/null || fail "the plain stream did not bind under this tree"
    l4s_wait_bind "$p2c" bound 5 >/dev/null || fail "the p2c stream did not bind under this tree"
    l4s_wait_bind "$transparent" failed 10 >/dev/null || fail "the transparent stream is not failed on a node without CAP_NET_RAW"
    [ "$(l4l_echo)" = rollback ] || fail "the plain stream did not echo under this tree: $(l4l_echo)"
    [ "$(l4l_echo "$L4L_P2C_PORT")" = rollback ] || fail "the p2c stream did not echo under this tree: $(l4l_echo "$L4L_P2C_PORT")"
    [ "$(l4l_wait_route)" = 200 ] || fail "the p2c route did not answer under this tree"
    [ "$(l4l_route_field load_balancing)" = '"p2c"' ] || fail "the route reads $(l4l_route_field load_balancing) under this tree"
    hc_http=$(l4_api GET "/api/v1/backends/${http}" | l4_client jq -c '[.data.health_check, .data.health_check_path]' | tr -d '\r')
    hc_se=$(l4_api GET "/api/v1/backends/${echo}" | l4_client jq -c '[.data.health_check, .data.health_check_path]' | tr -d '\r')
    stream_before=$(l4l_stream "$stream")
    p2c_before=$(l4l_stream "$p2c")
    tr_before=$(l4l_stream "$transparent")
    [ "$hc_http" = '[{"kind":"http","path":"/h"},"/h"]' ] || fail "the HTTP check reads ${hc_http} under this tree"
    [ "$(l4l_stream_field "$p2c" load_balancing)" = '"p2c"' ] || fail "the p2c stream reads $(l4l_stream_field "$p2c" load_balancing)"
    [ "$(l4l_stream_field "$transparent" transparent)" = true ] || fail "the transparent stream reads transparent $(l4l_stream_field "$transparent" transparent)"
    schema_new=$(l4l_schema "$L4_NODE")

    # The release on the same volume.
    l4_compose stop "$L4_NODE" >/dev/null 2>&1
    l4l_baseline up -d --no-deps "$L4L_BASELINE" >/dev/null 2>&1 || fail "the ${L4L_BASELINE_VERSION} container did not start"
    l4l_wait_api "$L4L_BASELINE" || { l4_dump_node_log "$L4L_BASELINE"; fail "${L4L_BASELINE_VERSION} did not answer its API on this tree's database"; }
    version=$(l4_compose exec -T "$L4L_BASELINE" lorica --version | tr -d '\r')
    [ "$version" = "lorica ${L4L_BASELINE_VERSION}" ] || fail "the baseline container runs ${version}"
    schema_old=$(l4l_schema "$L4L_BASELINE")
    [ "$schema_old" = "$schema_new" ] || fail "${version} changed schema_migrations: ${schema_new} before, ${schema_old} under it"
    status_old=$(l4l_wait_route)
    [ "$status_old" = 200 ] || fail "${version} did not serve the p2c route (status ${status_old})"
    route_lb_old=$(l4l_route_field load_balancing)
    [ "$route_lb_old" = '"least_conn"' ] || fail "${version} reads the p2c route as ${route_lb_old}, not least_conn"
    p2c_lb_old=$(l4l_stream_field "$p2c" load_balancing)
    [ "$p2c_lb_old" = '"least_conn"' ] || fail "${version} reads the p2c stream as ${p2c_lb_old}, not least_conn"
    for id in "$stream" "$p2c" "$transparent"; do
        bound=$(l4s_wait_bind "$id" bound 10) || fail "${version} did not bind stream ${id}: ${bound}"
    done
    echo_old=$(l4l_echo)
    echo_p2c_old=$(l4l_echo "$L4L_P2C_PORT")
    echo_tr_old=$(l4l_echo "$L4L_TRANSPARENT_PORT")
    [ "$echo_old" = rollback ] && [ "$echo_p2c_old" = rollback ] && [ "$echo_tr_old" = rollback ] \
        || fail "${version} did not serve every stream: plain '${echo_old}', p2c '${echo_p2c_old}', transparent '${echo_tr_old}'"
    listed=$(l4_api GET /api/v1/backends | l4_client jq -r --arg a "$http" --arg b "$echo" \
        '[.data.backends[] | select(.id == $a or .id == $b)] | length' | tr -d '\r')
    [ "$listed" = 2 ] || fail "${version} lists ${listed} of the two backends"
    path_old=$(l4_api GET "/api/v1/backends/${echo}" | l4_client jq -c .data.health_check_path | tr -d '\r')
    checks_old="$(l4_api GET "/api/v1/backends/${udp_checked}" | l4_client jq -c .data.health_check_enabled | tr -d '\r') $(l4_api GET "/api/v1/backends/${port_checked}" | l4_client jq -c .data.health_check_enabled | tr -d '\r')"
    [ "$checks_old" = "false false" ] || fail "${version} reads the UDP-checked and port-checked backends' checks as ${checks_old}, not both off"
    for id in "$range" "$udp_stream" "$detect"; do
        bound=$(l4s_wait_bind "$id" bound 10) || fail "${version} did not bind stream ${id}: ${bound}"
    done
    streams_old=$(l4_api GET /api/v1/streams | l4_client jq -r \
        --arg a "$stream" --arg b "$p2c" --arg c "$transparent" --arg d "$range" --arg e "$udp_stream" --arg f "$detect" \
        '[.data.streams[] | select(.id == $a or .id == $b or .id == $c or .id == $d or .id == $e or .id == $f)] | length' | tr -d '\r')
    [ "$streams_old" = 6 ] || fail "${version} lists ${streams_old} of the six streams"
    detect_mode_old=$(l4l_stream_field "$detect" tls_mode)
    [ "$detect_mode_old" = '"none"' ] || fail "${version} reads the detect stream's tls_mode as ${detect_mode_old}, not none"
    detect_line_old=$(l4l_detect_echo)
    case "$detect_line_old" in SSH-*) fail "${version} forwarded the detect stream's SSH line: ${detect_line_old}" ;; esac
    detect_nhb_old=$(l4s_wait_reason "$detect" no_healthy_backend 1)
    [ "$detect_nhb_old" -ge 1 ] || fail "${version} ended no detect-stream connection no_healthy_backend (client read '${detect_line_old}')"
    # Past the threshold's probes at the checks' interval: a probe 1.11.2
    # ran would have failed (a UDP service, a portless address) and taken
    # the backend out of the pool by now.
    sleep $(( 3 * L4L_CHECK_INTERVAL_S + 3 ))
    health_old="$(l4l_health "$udp_checked") $(l4l_health "$port_checked")"
    failures_old="$(l4s_probe_failures "$udp_checked") $(l4s_probe_failures "$port_checked")"
    echoes_old=$(l4l_checked_echoes)
    [ "$failures_old" = "0 0" ] || fail "${version} counted failed probes for the UDP-checked and port-checked backends: ${failures_old}"
    case "$health_old" in *down*) fail "${version} holds a checked backend down (UDP, port): ${health_old}" ;; esac
    [ "$echoes_old" = "rollback rollback rollback" ] \
        || fail "${version} did not serve the range and UDP streams through their checked backends: ${echoes_old}"
    l4_api PUT "/api/v1/backends/${http}" '{"health_check_path":"/x"}' >/dev/null || fail "${version} refused the path edit"
    # An operator's edit of the route's balancing, and a save of the
    # stream that rewrites its row from what 1.11.2 read (least_conn).
    route=$(l4l_route_id)
    l4_api PUT "/api/v1/routes/${route}" '{"load_balancing":"round_robin"}' >/dev/null || fail "${version} refused the route edit"
    l4_api PUT "/api/v1/streams/${p2c}" '{"name":"l4l-p2c-stream"}' >/dev/null || fail "${version} refused saving the p2c stream"
    # A save of the detect stream, and an edit of its backend: its links
    # name a rule a mode-none stream may not carry (RuleOnNonTlsStream),
    # so 1.11.2 refuses both, naming the stream.
    detect_save_old=$(l4s_client_script 'api_try PUT "/api/v1/streams/$1" "{\"name\":\"l4l-detect-stream\"}" | tr "\n" " "' "$detect" | tr -d '\r')
    case "$detect_save_old" in 422\ *l4l-detect-stream*) ;; *) fail "${version} did not refuse 422 a save of the detect stream: ${detect_save_old}" ;; esac
    detect_backend_old=$(l4s_client_script 'api_try PUT "/api/v1/backends/$1" "{\"name\":\"l4l-detect-echo\"}" | tr "\n" " "' "$detect_echo" | tr -d '\r')
    case "$detect_backend_old" in 422\ *l4l-detect-stream*) ;; *) fail "${version} did not refuse 422 an edit of the detect stream's backend: ${detect_backend_old}" ;; esac

    # This tree again.
    l4l_baseline stop "$L4L_BASELINE" >/dev/null 2>&1
    l4l_baseline rm -f "$L4L_BASELINE" >/dev/null 2>&1
    l4s_restart_node
    schema_back=$(l4l_schema "$L4_NODE")
    hc_http_back=$(l4_api GET "/api/v1/backends/${http}" | l4_client jq -c '[.data.health_check, .data.health_check_path]' | tr -d '\r')
    hc_se_back=$(l4_api GET "/api/v1/backends/${echo}" | l4_client jq -c '[.data.health_check, .data.health_check_path]' | tr -d '\r')
    route_lb_back=$(l4l_route_field load_balancing)
    stream_after=$(l4l_stream "$stream")
    p2c_after=$(l4l_stream "$p2c")
    tr_after=$(l4l_stream "$transparent")
    bound=$(l4s_wait_bind "$stream" bound 10) || fail "the plain stream did not bind again under this tree: ${bound}"
    l4s_wait_bind "$p2c" bound 10 >/dev/null || fail "the p2c stream did not bind again under this tree"
    failed_back=$(l4s_wait_bind "$transparent" failed 10) || fail "the transparent stream is not failed again under this tree: ${failed_back}"
    echo_back=$(l4l_echo)
    echo_p2c_back=$(l4l_echo "$L4L_P2C_PORT")
    checks_back="$(l4l_check "$udp_checked") $(l4l_check "$port_checked")"
    [ "$checks_back" = "${udp_check} ${port_check}" ] \
        || fail "the UDP-checked and port-checked backends changed across the rollback: ${udp_check} ${port_check} then ${checks_back}"
    [ "$(l4l_stored_check "$L4_NODE" "$udp_checked") $(l4l_stored_check "$L4_NODE" "$port_checked")" = "${stored_udp} ${stored_port}" ] \
        || fail "the stored checks moved across the rollback"
    l4s_wait_health "$udp_checked" healthy 30 >/dev/null || fail "the UDP-checked backend is not healthy again under this tree"
    l4s_wait_health "$port_checked" healthy 30 >/dev/null || fail "the port-checked backend is not healthy again under this tree"
    health_back="$(l4l_health "$udp_checked") $(l4l_health "$port_checked")"
    for id in "$range" "$udp_stream"; do
        l4s_wait_bind "$id" bound 10 >/dev/null || fail "stream ${id} did not bind again under this tree"
    done
    echoes_back=$(l4l_checked_echoes)
    [ "$echoes_back" = "rollback rollback rollback" ] || fail "the range and UDP streams did not echo again under this tree: ${echoes_back}"
    detect_after=$(l4l_stream "$detect")
    [ "$detect_after" = "$detect_before" ] || fail "the detect stream changed across the rollback: ${detect_before} then ${detect_after}"
    [ "$(l4l_stored_detect "$L4_NODE" "$detect")" = "$stored_detect" ] || fail "the detect stream's stored columns moved across the rollback"
    l4s_wait_bind "$detect" bound 10 >/dev/null || fail "the detect stream did not bind again under this tree"
    detect_line_back=$(l4l_detect_echo)
    [ "$detect_line_back" = SSH-2.0-l4l-rollback ] || fail "the detect stream did not route the SSH line again under this tree: ${detect_line_back}"
    [ "$(l4l_wait_route)" = 200 ] || fail "the route did not answer again under this tree"

    [ "$schema_back" = "$schema_new" ] || fail "schema_migrations moved across the round trip: ${schema_new} then ${schema_back}"
    [ "$hc_http_back" = '[{"kind":"http","path":"/x"},"/x"]' ] \
        || fail "the path edited under ${version} is not the check this tree reads: ${hc_http_back}"
    [ "$hc_se_back" = "$hc_se" ] || fail "the send/expect check changed across the rollback: ${hc_se} then ${hc_se_back}"
    [ "$route_lb_back" = '"round_robin"' ] || fail "the route moved to round_robin under ${version} reads ${route_lb_back}"
    [ "$stream_after" = "$stream_before" ] || fail "the plain stream changed across the rollback: ${stream_before} then ${stream_after}"
    [ "$p2c_after" = "$p2c_before" ] || fail "the p2c stream saved under ${version} changed: ${p2c_before} then ${p2c_after}"
    [ "$tr_after" = "$tr_before" ] || fail "the transparent stream changed across the rollback: ${tr_before} then ${tr_after}"
    case "$failed_back" in *'"kind":"transparent_capability"'*) ;; *) fail "the transparent stream failed with another kind: ${failed_back}" ;; esac
    [ "$echo_back" = rollback ] && [ "$echo_p2c_back" = rollback ] \
        || fail "the streams bound again but did not echo: plain '${echo_back}', p2c '${echo_p2c_back}'"
    pass "schema_migrations ${schema_new} (count, max) unchanged by ${version}, which served the p2c route (200) as ${route_lb_old}, bound and echoed the plain, p2c (read as ${p2c_lb_old}) and transparent streams, and listed both backends (send/expect one with health_check_path ${path_old}); path set to /x, route moved to round_robin and p2c stream saved there; back on this tree: http check ${hc_http_back}, send/expect check unchanged, route round_robin, the three streams unchanged, plain and p2c bound and echoing, transparent failed with transparent_capability again; 12.14: UDP-checked and port-checked backends stored ${stored_udp} and ${stored_port} (enabled|ext|port, send/expect ${stored_se}), read by ${version} with checks ${checks_old}, health ${health_old}, failed probes ${failures_old}, range and UDP streams echoing (${echoes_old}); back: checks ${checks_back}, health ${health_back}, streams echoing; 12.15: detect stream stored ${stored_detect} (tls_mode|match_rules|no_sni_ack|timeout|tls_mode_ext), ${version} listed all ${streams_old} streams, read it as tls_mode ${detect_mode_old}, bound it, client read '${detect_line_old}' and ${detect_nhb_old} no_healthy_backend, refused its save (${detect_save_old:0:160}) and its backend's edit (${detect_backend_old:0:4}); back: unchanged, bound, SSH line routed (${detect_line_back})"
}
