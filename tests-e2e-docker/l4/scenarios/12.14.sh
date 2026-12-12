# shellcheck shell=bash
# Story 12.14 scenarios (Lot 5): active UDP checks (IV1, a paused
# CoreDNS), the check port on a range stream's portless backend with
# `close_on_backend_down` (IV2), the check port on a TCP backend beside
# one without it (AC #3), and the kind and portless link rules. The
# rollback case lives in 12.1.sh with the rollback it extends. Sourced
# by l4/run-l4.sh; see that file for the scenario contract. Its own
# helpers are `l4u_*`; the shared `l4s_*` helpers are l4/lib.sh's.
#
# Checks run at the loop's floor, MIN_PROBE_INTERVAL (5 s), with a 1 s
# timeout; a backend flips after HEALTH_FLIP_THRESHOLD (3) probes
# (lorica/src/health.rs). Streams listen on 7140 to 7149 and their
# names start with `l4u-`.

L4U_INTERVAL_S=5
L4U_TIMEOUT_MS=1000
L4U_FLIP_THRESHOLD=3
# What a flip may take: the threshold's probes at the interval, the last
# probe's timeout, the loop's one-second tick per probe and a second for
# the API poll (as l4/scenarios/12.7.sh allows).
L4U_FLIP_LIMIT_S=$(( L4U_FLIP_THRESHOLD * L4U_INTERVAL_S + (L4U_TIMEOUT_MS + 999) / 1000 + L4U_FLIP_THRESHOLD + 1 ))
L4U_DNS_SERVICE=coredns-2
# IV2: the range's two ports, each answered by the client's amplifier
# with a datagram of a size of its own, and the check port, an echo.
L4U_RANGE_FIRST=7144
L4U_RANGE_LAST=7145
L4U_CHECK_PORT=7149

# A UDP check of the DNS template at the scenario's interval and timeout.
L4U_DNS_CHECK="\"health_check_enabled\":true,\"health_check_interval_s\":${L4U_INTERVAL_S},\"health_check\":{\"kind\":\"udp_template\",\"template\":\"dns\",\"timeout_ms\":${L4U_TIMEOUT_MS}}"

# Clients in the client container, standard library. Subcommands:
#   dns <host> <port> <n>
#       n DNS queries for a.iv2.test, each from a socket of its own (a
#       session of its own at the proxy): a tally of who answered, `dns`
#       for a response carrying the query's ID with QR set, `echo` for
#       the query sent back unchanged, `timeout` for nothing in 2 s
#   udp <host> <port>...
#       one datagram to each port, each from a socket of its own: the
#       size of the answer per port (`<port>:<bytes>`, or `:timeout`)
#   tcp <host> <port> <n>
#       n connections sending a line: a tally of the backends' identity
#       lines (`<name>:<port>`)
L4U_CLIENT='import random, socket, struct, sys
from collections import Counter

def tally(names):
    return " ".join(f"{k}={v}" for k, v in sorted(Counter(names).items()))

def dns(host, port):
    query = struct.pack("!HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0) \
        + b"\x01a\x03iv2\x04test\x00" + struct.pack("!HH", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(2)
        try:
            s.sendto(query, (host, port))
            data = s.recvfrom(4096)[0]
        except socket.timeout:
            return "timeout"
        except OSError as e:
            return f"error{type(e).__name__}"
    if data == query:
        return "echo"
    if data[:2] == query[:2] and len(data) > 2 and data[2] & 0x80:
        return "dns"
    return "other"

def udp(host, port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        try:
            s.sendto(b"l4u-session", (host, port))
            return f"{port}:{len(s.recvfrom(4096)[0])}"
        except socket.timeout:
            return f"{port}:timeout"
        except OSError as e:
            return f"{port}:error{type(e).__name__}"

def tcp(host, port):
    try:
        with socket.create_connection((host, port), timeout=5) as s:
            s.sendall(b"hello\n")
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = s.recv(1)
                if not chunk:
                    break
                buf += chunk
    except OSError as e:
        return f"error{type(e).__name__}"
    fields = dict(f.split("=", 1) for f in buf.decode(errors="replace").split() if "=" in f)
    name = fields.get("name", "closed")
    port = fields.get("port", "-")
    return f"{name}:{port}"

cmd, args = sys.argv[1], sys.argv[2:]
if cmd == "dns":
    print(tally(dns(args[0], int(args[1])) for _ in range(int(args[2]))))
elif cmd == "udp":
    print(" ".join(udp(args[0], int(p)) for p in args[1:]))
elif cmd == "tcp":
    print(tally(tcp(args[0], int(args[1])) for _ in range(int(args[2]))))
'

l4u_client() {
    l4_client python3 -c "$L4U_CLIENT" "$@" | tr -d '\r'
}

# A stream's live session count, as the API reads it.
l4u_active() {
    l4s_client_script '
        api GET /api/v1/streams/status | jq -r --arg id "$1" \
            "[.data.streams[] | select(.id == \$id) | .counters.active // 0][0] // 0"
    ' "$1" | tr -d '\r'
}

# l4u_active, polled for up to 15 s (worker counters reach the API with
# the supervisor's 5 s heartbeat) until it reads <want>; prints the last.
l4u_wait_active() {
    local i n=""
    for i in $(seq 1 75); do
        n=$(l4u_active "$1")
        [ "$n" = "$2" ] && break
        sleep 0.2
    done
    echo "$n"
}

# The count under one end or refusal reason, polled for up to 15 s until
# it reaches <at least>; prints the last count read.
l4u_wait_reason() {
    local i n=0
    for i in $(seq 1 75); do
        n=$(l4s_reason_count "$1" "$2")
        [ "${n:-0}" -ge "$3" ] && break
        sleep 0.2
    done
    echo "${n:-0}"
}

# `<status> <body on one line>` of one API call that may be refused.
l4u_try() {
    l4s_client_script 'api_try "$@" | tr "\n" " "' "$@" | tr -d '\r'
}

# ---- IV1 -------------------------------------------------------------

# IV1: a UDP stream in front of CoreDNS, checked by `udp_template dns`,
# and the client's UDP echo, unchecked. `docker pause` freezes CoreDNS
# without closing its socket, so its queries go unanswered and no ICMP
# comes back, the hung resolver of the I/O matrix: the backend is marked
# down within the threshold's probes, by response_timeout, and every
# new session goes to the echo; unpaused, it is healthy again and
# selected again.
scenario_12_14_iv1_dns_hung_marked_down() {
    local client node_ip dns echo id before down failures during up after
    trap 'l4s_cleanup_streams l4u-iv1-; l4_compose unpause '"$L4U_DNS_SERVICE"' >/dev/null 2>&1 || true' EXIT
    l4s_cleanup_streams l4u-iv1-
    l4s_echo_backends
    client=$(l4s_client_ip)
    node_ip=$(l4s_ip l4-node)
    dns=$(l4s_create_backend "{\"address\":\"$(l4s_ip "$L4U_DNS_SERVICE"):53\",${L4U_DNS_CHECK}}") || fail "backend: ${dns}"
    echo=$(l4s_backend "${client}:${L4S_UDP_ECHO_PORT}" nocheck) || fail "backend: ${echo}"
    trap 'l4s_cleanup_streams l4u-iv1-; l4_compose unpause '"$L4U_DNS_SERVICE"' >/dev/null 2>&1 || true; l4s_delete_backend '"$dns"'; l4s_delete_backend '"$echo" EXIT
    id=$(l4s_create_stream "{\"name\":\"l4u-iv1-dns\",\"protocol\":\"udp\",\"listen_address\":\"${node_ip}\",\"port_first\":7140,\"backend_ids\":[\"${dns}\",\"${echo}\"]}") \
        || fail "UDP stream with a udp_template backend refused: ${id}"
    l4s_wait_bind "$id" bound 5 >/dev/null || fail "the DNS stream did not bind"
    l4s_wait_health "$dns" healthy 30 >/dev/null || fail "the udp_template dns backend never read healthy against a running CoreDNS"
    [ "$(l4s_probe_failures "$dns")" = 0 ] || fail "dns probes failed against a running CoreDNS: $(l4s_probe_failures "$dns") failure(s)"
    before=$(l4u_client dns "$node_ip" 7140 10)
    [ "$(l4s_count "$before" dns)" -ge 1 ] && [ "$(l4s_count "$before" echo)" -ge 1 ] \
        || fail "the stream does not balance over CoreDNS and the echo: ${before}"

    l4_compose pause "$L4U_DNS_SERVICE" >/dev/null || fail "docker pause of ${L4U_DNS_SERVICE} failed"
    down=$(l4s_wait_health "$dns" down "$L4U_FLIP_LIMIT_S") \
        || fail "the paused CoreDNS was not marked down within ${L4U_FLIP_LIMIT_S} s: ${down}"
    failures=$(l4s_probe_failures "$dns" response_timeout)
    [ "$failures" -ge "$L4U_FLIP_THRESHOLD" ] || fail "${failures} response_timeout probe failures counted for the paused CoreDNS"
    sleep 1
    during=$(l4u_client dns "$node_ip" 7140 10)
    [ "$during" = "echo=10" ] || fail "the stream still selected the paused CoreDNS: ${during}"

    l4_compose unpause "$L4U_DNS_SERVICE" >/dev/null || fail "docker unpause of ${L4U_DNS_SERVICE} failed"
    up=$(l4s_wait_health "$dns" healthy $(( L4U_FLIP_LIMIT_S + 10 ))) || fail "CoreDNS was not healthy again after the unpause: ${up}"
    sleep 1
    after=$(l4u_client dns "$node_ip" 7140 10)
    [ "$(l4s_count "$after" dns)" -ge 1 ] || fail "the stream did not select CoreDNS again: ${after}"
    pass "udp_template dns on a running CoreDNS: healthy, stream ${before}; paused (no answer, no ICMP): marked down in ${down} ms (limit ${L4U_FLIP_LIMIT_S} s: ${L4U_FLIP_THRESHOLD} x ${L4U_INTERVAL_S} s + ${L4U_TIMEOUT_MS} ms + ticks), ${failures} response_timeout probe failures, stream ${during}; unpaused: healthy in ${up} ms, stream ${after}"
}

# ---- IV2 -------------------------------------------------------------

# IV2: a UDP range stream (7144-7145) whose portless backend, the
# client, is checked by `udp_send_expect` with an empty expectation (any
# datagram back passes) on its health_check_port, an echo on 7149, with
# close_on_backend_down. Each range port is answered by an amplifier
# whose answer size names the port, so traffic is seen to go to the
# range ports, not the check port. Sessions are held open (two
# responses owed per request, one sent). Once the check port's echo is
# killed, the probe fails at once on the ICMP refusal (connect_failed),
# the backend is marked down while the range ports still answer, and
# every held session is closed with `backend_down`; a new datagram finds
# no backend. With the echo back, the backend is healthy and serves.
scenario_12_14_iv2_range_check_port_closes_sessions() {
    local client node_ip backend id opened active down refused closed left while_down up again
    client=$(l4s_client_ip)
    node_ip=$(l4s_ip l4-node)
    trap 'l4s_cleanup_streams l4u-iv2-' EXIT
    l4s_cleanup_streams l4u-iv2-
    l4s_client_daemon udp "$L4U_RANGE_FIRST" python3 /tests/l4/udp_tools.py amplify \
        --listen "${L4U_RANGE_FIRST}:1:44" --listen "${L4U_RANGE_LAST}:1:45"
    l4s_client_daemon udp "$L4U_CHECK_PORT" python3 /tests/l4/udp_hold.py serve --port "$L4U_CHECK_PORT"
    backend=$(l4s_create_backend "{\"address\":\"${client}\",\"health_check_enabled\":true,\"health_check_interval_s\":${L4U_INTERVAL_S},\"health_check_port\":${L4U_CHECK_PORT},\"health_check\":{\"kind\":\"udp_send_expect\",\"send\":{\"text\":\"l4u-check\"},\"expect\":[],\"timeout_ms\":${L4U_TIMEOUT_MS}}}") \
        || fail "portless backend with a check port refused: ${backend}"
    trap 'l4s_cleanup_streams l4u-iv2-; l4s_delete_backend '"$backend" EXIT
    id=$(l4s_create_stream "{\"name\":\"l4u-iv2-range\",\"protocol\":\"udp\",\"listen_address\":\"${node_ip}\",\"port_first\":${L4U_RANGE_FIRST},\"port_last\":${L4U_RANGE_LAST},\"backend_ids\":[\"${backend}\"],\"close_on_backend_down\":true,\"idle_timeout_s\":300,\"udp\":{\"responses_per_request\":2}}") \
        || fail "UDP range stream with close_on_backend_down refused: ${id}"
    l4s_wait_bind "$id" bound 5 >/dev/null || fail "the range stream did not bind"
    l4s_wait_health "$backend" healthy 30 >/dev/null || fail "the portless backend never read healthy through its check port"

    opened=$(l4u_client udp "$node_ip" "$L4U_RANGE_FIRST" "$L4U_RANGE_FIRST" "$L4U_RANGE_LAST" "$L4U_RANGE_LAST")
    [ "$opened" = "${L4U_RANGE_FIRST}:44 ${L4U_RANGE_FIRST}:44 ${L4U_RANGE_LAST}:45 ${L4U_RANGE_LAST}:45" ] \
        || fail "the range ports were not each answered by their own backend port: ${opened}"
    active=$(l4u_wait_active "$id" 4)
    [ "$active" = 4 ] || fail "the stream holds ${active} sessions, not the 4 opened"

    l4_client pkill -f "udp_hold.py serve --port ${L4U_CHECK_PORT}" || fail "could not stop the check port's echo"
    down=$(l4s_wait_health "$backend" down "$L4U_FLIP_LIMIT_S") \
        || fail "the backend was not marked down within ${L4U_FLIP_LIMIT_S} s of its check port closing: ${down}"
    refused=$(l4s_probe_failures "$backend" connect_failed)
    [ "$refused" -ge "$L4U_FLIP_THRESHOLD" ] || fail "${refused} connect_failed probe failures for a check port answering ICMP"
    closed=$(l4u_wait_reason "$id" backend_down 4)
    [ "$closed" -ge 4 ] || fail "${closed} session(s) ended backend_down, not the 4 held"
    left=$(l4u_wait_active "$id" 0)
    [ "$left" = 0 ] || fail "${left} session(s) still live after the backend went down"
    while_down=$(l4u_client udp "$node_ip" "$L4U_RANGE_FIRST")
    [ "$while_down" = "${L4U_RANGE_FIRST}:timeout" ] || fail "a new session was served by the down backend: ${while_down}"

    l4s_client_daemon udp "$L4U_CHECK_PORT" python3 /tests/l4/udp_hold.py serve --port "$L4U_CHECK_PORT"
    up=$(l4s_wait_health "$backend" healthy $(( L4U_FLIP_LIMIT_S + 10 ))) || fail "the backend was not healthy again with its check port back: ${up}"
    sleep 1
    again=$(l4u_client udp "$node_ip" "$L4U_RANGE_LAST")
    [ "$again" = "${L4U_RANGE_LAST}:45" ] || fail "the range stream did not serve again: ${again}"
    pass "range ${L4U_RANGE_FIRST}-${L4U_RANGE_LAST}, portless backend checked by udp_send_expect (empty expect) on port ${L4U_CHECK_PORT}: sessions ${opened}, ${active} held; check port closed: marked down in ${down} ms with ${refused} connect_failed probe failures, ${closed} sessions ended backend_down, ${left} left, new session ${while_down}; check port back: healthy in ${up} ms, ${again}"
}

# ---- AC #3 and the check-port rows of the I/O matrix ---------------------

# Three TCP-connect backends: the range backend's 7300 checked on 7315,
# tcp-backend-1's 9000 checked on 9187 (nothing listens there), and
# tcp-backend-2's 9000 with no check port. The first and third are
# healthy with no failed probe; the second is marked down by
# connect_failed probes although its traffic port answers, logs the
# check port as the probed address, and leaves the stream it shares with
# the first, whose connections still reach port 7300. Its check port
# cleared, the probe goes back to the traffic port as 1.11.2's did: it
# is healthy and selected again.
scenario_12_14_x_check_port_on_tcp_backend() {
    local node_ip range_ip one_ip two_ip since ported closed plain id port_read down refused logged before up after
    node_ip=$(l4s_ip l4-node)
    range_ip=$(l4s_ip tcp-backend-range)
    one_ip=$(l4s_ip tcp-backend-1)
    two_ip=$(l4s_ip tcp-backend-2)
    trap 'l4s_cleanup_streams l4u-cp-' EXIT
    l4s_cleanup_streams l4u-cp-
    since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    local check="\"health_check_enabled\":true,\"health_check_interval_s\":${L4U_INTERVAL_S}"
    ported=$(l4s_create_backend "{\"address\":\"${range_ip}:7300\",${check},\"health_check_port\":7315}") || fail "backend: ${ported}"
    closed=$(l4s_create_backend "{\"address\":\"${one_ip}:9000\",${check},\"health_check_port\":9187}") || fail "backend: ${closed}"
    plain=$(l4s_create_backend "{\"address\":\"${two_ip}:9000\",${check}}") || fail "backend: ${plain}"
    trap 'l4s_cleanup_streams l4u-cp-; l4s_delete_backend '"$ported"'; l4s_delete_backend '"$closed"'; l4s_delete_backend '"$plain" EXIT
    id=$(l4s_create_stream "{\"name\":\"l4u-cp-tcp\",\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"port_first\":7146,\"backend_ids\":[\"${ported}\",\"${closed}\"]}") \
        || fail "stream create refused: ${id}"
    l4s_wait_bind "$id" bound 5 >/dev/null || fail "the stream did not bind"

    down=$(l4s_wait_health "$closed" down $(( L4U_FLIP_LIMIT_S + 10 ))) \
        || fail "the backend checked on a closed port was not marked down: ${down}"
    l4s_wait_health "$ported" healthy 30 >/dev/null || fail "the backend checked on 7315 never read healthy"
    l4s_wait_health "$plain" healthy 30 >/dev/null || fail "the backend without a check port never read healthy"
    refused=$(l4s_probe_failures "$closed" connect_failed)
    [ "$refused" -ge "$L4U_FLIP_THRESHOLD" ] || fail "${refused} connect_failed probe failures for the check port 9187"
    [ "$(l4s_probe_failures "$ported")" = 0 ] && [ "$(l4s_probe_failures "$plain")" = 0 ] \
        || fail "probes failed on a backend whose probed port answers: $(l4s_probe_failures "$ported") (check port 7315), $(l4s_probe_failures "$plain") (no check port)"
    port_read=$(l4_api GET "/api/v1/backends/${ported}" | l4_client jq -c '[.data.health_check, .data.health_check_port]' | tr -d '\r')
    [ "$port_read" = '[{"kind":"tcp_connect"},7315]' ] || fail "the backend reads ${port_read}"
    logged=$(l4s_logs_since "$L4_NODE" "$since" | grep -F "$closed" | grep -F "marked down" | grep -cF "${one_ip}:9187" || true)
    [ "$logged" -ge 1 ] || fail "no 'marked down' line names the probed address ${one_ip}:9187"
    sleep 1
    before=$(l4u_client tcp "$node_ip" 7146 10)
    [ "$before" = "tcp-backend-range:7300=10" ] || fail "with one backend down, the stream reached ${before}"

    l4s_client_script 'api PUT "/api/v1/backends/$1" "{\"health_check_port\":null}" >/dev/null' "$closed" \
        || fail "clearing the check port was refused"
    up=$(l4s_wait_health "$closed" healthy $(( L4U_FLIP_LIMIT_S + 10 ))) || fail "probed on its traffic port again, the backend was not healthy: ${up}"
    sleep 1
    after=$(l4u_client tcp "$node_ip" 7146 10)
    [ "$(l4s_count "$after" tcp-backend-1:9000)" -ge 1 ] && [ "$(l4s_count "$after" tcp-backend-range:7300)" -ge 1 ] \
        || fail "the stream did not balance over both backends again: ${after}"
    pass "checked on 7315: healthy, reads ${port_read}; checked on 9187: marked down ${down} ms after the create, ${refused} connect_failed, ${logged} down line(s) with probed=${one_ip}:9187; no check port: healthy, 0 failed probes; stream ${before}; check port cleared: healthy in ${up} ms, stream ${after}"
}

# ---- The link rules of the I/O matrix ----------------------------------

# Refused 422, each naming the stream or route and the backend: a UDP
# check on a TCP stream's backend, a TCP check on a UDP stream's, a UDP
# check on a route's, a TCP check switched on for a backend a UDP stream
# already holds, a portless backend checked without a check port, and a
# range stream with close_on_backend_down over an unchecked backend.
# Accepted: a UDP check on a UDP stream's backend, and the range stream
# once its backend is checked through a check port. Only the accepted
# streams exist after, and no route.
scenario_12_14_x_kind_and_portless_link_rules() {
    local client node_ip udp_checked tcp_checked unchecked portless on_tcp on_udp on_route edit no_port close_unchecked ok_udp ok_edit ok_check ok_range left routes
    client=$(l4s_client_ip)
    node_ip=$(l4s_ip l4-node)
    trap 'l4s_cleanup_streams l4u-kr-; l4s_delete_route l4u-kr.test' EXIT
    l4s_cleanup_streams l4u-kr-
    l4s_delete_route l4u-kr.test
    l4s_echo_backends
    udp_checked=$(l4s_create_backend "{\"address\":\"${client}:${L4S_UDP_ECHO_PORT}\",${L4U_DNS_CHECK}}") || fail "backend: ${udp_checked}"
    tcp_checked=$(l4s_create_backend "{\"address\":\"${client}:${L4S_TCP_ECHO_PORT}\",\"health_check_enabled\":true,\"health_check_interval_s\":${L4U_INTERVAL_S}}") || fail "backend: ${tcp_checked}"
    unchecked=$(l4s_backend "${client}:${L4S_UDP_ECHO_PORT}" nocheck) || fail "backend: ${unchecked}"
    portless=$(l4s_backend "$client" nocheck) || fail "backend: ${portless}"
    trap 'l4s_cleanup_streams l4u-kr-; l4s_delete_route l4u-kr.test; for b in '"$udp_checked $tcp_checked $unchecked $portless"'; do l4s_delete_backend "$b"; done' EXIT

    on_tcp=$(l4u_try POST /api/v1/streams "{\"name\":\"l4u-kr-tcp\",\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"port_first\":7141,\"backend_ids\":[\"${udp_checked}\"]}")
    on_udp=$(l4u_try POST /api/v1/streams "{\"name\":\"l4u-kr-udp\",\"protocol\":\"udp\",\"listen_address\":\"${node_ip}\",\"port_first\":7142,\"backend_ids\":[\"${tcp_checked}\"]}")
    on_route=$(l4u_try POST /api/v1/routes "{\"hostname\":\"l4u-kr.test\",\"backend_ids\":[\"${udp_checked}\"]}")
    no_port=$(l4u_try POST /api/v1/backends "{\"address\":\"${client}\",\"health_check_enabled\":true}")
    close_unchecked=$(l4u_try POST /api/v1/streams "{\"name\":\"l4u-kr-range\",\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"port_first\":7147,\"port_last\":7148,\"close_on_backend_down\":true,\"backend_ids\":[\"${portless}\"]}")
    ok_udp=$(l4u_try POST /api/v1/streams "{\"name\":\"l4u-kr-udp\",\"protocol\":\"udp\",\"listen_address\":\"${node_ip}\",\"port_first\":7142,\"backend_ids\":[\"${udp_checked}\"]}")
    ok_edit=$(l4u_try POST /api/v1/streams "{\"name\":\"l4u-kr-edit\",\"protocol\":\"udp\",\"listen_address\":\"${node_ip}\",\"port_first\":7143,\"backend_ids\":[\"${unchecked}\"]}")
    edit=$(l4u_try PUT "/api/v1/backends/${unchecked}" '{"health_check_enabled":true}')
    ok_check=$(l4u_try PUT "/api/v1/backends/${portless}" "{\"health_check_enabled\":true,\"health_check_interval_s\":${L4U_INTERVAL_S},\"health_check_port\":${L4S_TCP_ECHO_PORT}}")
    ok_range=$(l4u_try POST /api/v1/streams "{\"name\":\"l4u-kr-range\",\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"port_first\":7147,\"port_last\":7148,\"close_on_backend_down\":true,\"backend_ids\":[\"${portless}\"]}")
    left=$(l4s_client_script 'api GET /api/v1/streams | jq -r "[.data.streams[] | select(.name | startswith(\"l4u-kr-\")) | .name] | sort | join(\",\")"' | tr -d '\r')
    routes=$(l4s_client_script 'api GET /api/v1/routes | jq -r "[.data.routes[] | select(.hostname == \"l4u-kr.test\")] | length"' | tr -d '\r')

    case "$on_tcp" in 422\ *"${client}:${L4S_UDP_ECHO_PORT}"*l4u-kr-tcp*"UDP health check"*) ;; *) fail "a UDP check on a TCP stream's backend was not refused 422 naming both: ${on_tcp}" ;; esac
    case "$on_udp" in 422\ *"${client}:${L4S_TCP_ECHO_PORT}"*l4u-kr-udp*tcp_connect*"does not probe over UDP"*) ;; *) fail "a TCP check on a UDP stream's backend was not refused 422 naming both: ${on_udp}" ;; esac
    case "$on_route" in 422\ *"${client}:${L4S_UDP_ECHO_PORT}"*route*"UDP health check"*) ;; *) fail "a UDP check on a route's backend was not refused 422: ${on_route}" ;; esac
    case "$edit" in 422\ *"${client}:${L4S_UDP_ECHO_PORT}"*l4u-kr-edit*"does not probe over UDP"*) ;; *) fail "switching a TCP check on for a UDP stream's backend was not refused 422: ${edit}" ;; esac
    case "$no_port" in 422\ *"${client} has no port to probe"*health_check_port*) ;; *) fail "a portless backend checked without a check port was not refused 422: ${no_port}" ;; esac
    case "$close_unchecked" in 422\ *l4u-kr-range*close_on_backend_down*"${client}"*) ;; *) fail "close_on_backend_down on a range stream over an unchecked backend was not refused 422: ${close_unchecked}" ;; esac
    case "$ok_udp" in 2xx\ *) ;; *) fail "a UDP check on a UDP stream's backend was refused: ${ok_udp}" ;; esac
    case "$ok_edit" in 2xx\ *) ;; *) fail "the UDP stream over an unchecked backend was refused: ${ok_edit}" ;; esac
    case "$ok_check" in 2xx\ *) ;; *) fail "a portless backend checked through a check port was refused: ${ok_check}" ;; esac
    case "$ok_range" in 2xx\ *) ;; *) fail "close_on_backend_down on a range stream over a backend checked through its check port was refused: ${ok_range}" ;; esac
    [ "$left" = "l4u-kr-edit,l4u-kr-range,l4u-kr-udp" ] || fail "the streams left after the refusals are '${left}'"
    [ "$routes" = 0 ] || fail "the refused route exists"
    pass "refused 422: UDP check on a TCP stream (${on_tcp:4:150}), TCP check on a UDP stream, UDP check on a route, TCP check switched on under a UDP stream, portless without a check port (${no_port:4:120}), range close_on_backend_down over an unchecked backend (${close_unchecked:4:150}); accepted: udp_template on a UDP stream, the range stream once its backend is checked on port ${L4S_TCP_ECHO_PORT}; streams left ${left}, no route"
}
