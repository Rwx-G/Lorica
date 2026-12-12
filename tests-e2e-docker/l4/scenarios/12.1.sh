# shellcheck shell=bash
# Story 12.1 scenarios in the L4 phase (Story 12.12 Lot L): the cold
# rollback of AC #3 (D-h), in the `streams-single` profile, against the
# released 1.11.2 since Story 12.13, whose rollback cases it carries (a
# `p2c` route and stream, a transparent stream). IV1 and IV2 run in the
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
scenario_12_1_ac3_rollback_cold_1_11_2() {
    local client_ip http echo stream p2c transparent hc_http hc_se schema_new version schema_old \
        status_old route_lb_old p2c_lb_old echo_old echo_p2c_old echo_tr_old listed path_old \
        schema_back hc_http_back hc_se_back route_lb_back bound echo_back echo_p2c_back failed_back \
        stream_before p2c_before tr_before stream_after p2c_after tr_after route id
    trap l4l_restore EXIT
    l4s_cleanup_streams l4l-
    l4s_echo_backends
    l4s_client_daemon tcp "$L4S_HTTP_PORT" python3 /tests/l4/http_loop.py serve --port "$L4S_HTTP_PORT"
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
    l4_api PUT "/api/v1/backends/${http}" '{"health_check_path":"/x"}' >/dev/null || fail "${version} refused the path edit"
    # An operator's edit of the route's balancing, and a save of the
    # stream that rewrites its row from what 1.11.2 read (least_conn).
    route=$(l4l_route_id)
    l4_api PUT "/api/v1/routes/${route}" '{"load_balancing":"round_robin"}' >/dev/null || fail "${version} refused the route edit"
    l4_api PUT "/api/v1/streams/${p2c}" '{"name":"l4l-p2c-stream"}' >/dev/null || fail "${version} refused saving the p2c stream"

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
    pass "schema_migrations ${schema_new} (count, max) unchanged by ${version}, which served the p2c route (200) as ${route_lb_old}, bound and echoed the plain, p2c (read as ${p2c_lb_old}) and transparent streams, and listed both backends (send/expect one with health_check_path ${path_old}); path set to /x, route moved to round_robin and p2c stream saved there; back on this tree: http check ${hc_http_back}, send/expect check unchanged, route round_robin, the three streams unchanged, plain and p2c bound and echoing, transparent failed with transparent_capability again"
}
