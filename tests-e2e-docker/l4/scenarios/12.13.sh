# shellcheck shell=bash
# Story 12.13 scenarios (Lot 6): transparent proxying (IV1, the PROXY
# rows of the I/O matrix, the validation rows, the failed state without
# the capability), weighted P2C on a route and on streams, and the
# worker seccomp filter. The rollback cases live in 12.1.sh with the
# rollback they extend. Sourced by l4/run-l4.sh; see that file for the
# scenario contract. Its own helpers are `l4t_*`; the shared `l4s_*`
# helpers are l4/lib.sh's.
#
# Capability: the `streams` node runs with CAP_NET_RAW ambient
# (LORICA_E2E_NET_RAW, entrypoint-streams.sh), the `streams-single` node
# without it. Routing: the transparent backend has a service of its own,
# `tcp-backend-transparent`, whose replies to a client's address are sent
# through the node (a route per address, set with its NET_ADMIN); on the
# node, the probe adds a rule delivering every packet from that backend
# locally, which is what lets the kernel hand a reply addressed to the
# client to the transparent socket. Both are removed on every exit.
# Streams listen on 7130 to 7139.

L4T_BACKEND=tcp-backend-transparent
L4T_TABLE=113
L4T_RULE_PRIORITY=113
L4T_PROXIED_SRC=198.51.100.7
L4T_P2C_HOST=l4t-p2c.test

# A TCP client in the client container, standard library. Subcommands:
#   ident <host> <port> [none|v2|local|unknown] [<src>]
#       connect, optionally send a PROXY header (v2 carrying <src>, a v2
#       LOCAL command, a v1 UNKNOWN), send a line, print the backend's
#       identity line (`closed` if the connection ended with nothing)
#   spread <host> <port> <n> <gap s>
#       n connections one after the other, <gap> apart: a tally of names
#   overlap <host> <port> <n> <gap s>
#       n connections <gap> apart, each held open until the last one is
#       made: a tally of names
#   http <host> <host header> <n> <gap s>
#       n HTTP requests on <host>:8080, <gap> apart: a tally of names
#   echo <host> <port>          one line echoed through a TCP stream
#   udp <host> <port>           one datagram echoed through a UDP stream
L4T_CLIENT='import socket, struct, sys, time
from collections import Counter

SIGNATURE = b"\r\n\r\n\x00\r\nQUIT\n"

def read_line(s):
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = s.recv(1)
        if not chunk:
            return None
        buf += chunk
    return buf.decode().strip()

def proxy_header(kind, src):
    if kind == "v2":
        body = socket.inet_aton(src) + socket.inet_aton("192.0.2.1") + struct.pack("!HH", 40000, 7131)
        return SIGNATURE + bytes([0x21, 0x11]) + struct.pack("!H", len(body)) + body
    if kind == "local":
        return SIGNATURE + bytes([0x20, 0x00]) + struct.pack("!H", 0)
    if kind == "unknown":
        return b"PROXY UNKNOWN\r\n"
    return b""

def ident(host, port, kind="none", src=""):
    try:
        with socket.create_connection((host, port), timeout=10) as s:
            header = proxy_header(kind, src)
            if header:
                s.sendall(header)
            s.sendall(b"hello\n")
            return read_line(s) or "closed"
    except OSError as e:
        return f"error {type(e).__name__}"

def name_of(line):
    for field in line.split():
        if field.startswith("name="):
            return field[5:]
    return line.split()[0] if line else "none"

def tally(names):
    return " ".join(f"{k}={v}" for k, v in sorted(Counter(names).items()))

def http_name(host, header):
    try:
        with socket.create_connection((host, 8080), timeout=10) as s:
            s.sendall(f"GET / HTTP/1.1\r\nHost: {header}\r\nConnection: close\r\n\r\n".encode())
            data = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        status = head.split(b" ")[1].decode() if head else "none"
        return name_of(body.decode()) if status == "200" else f"status{status}"
    except OSError as e:
        return f"error{type(e).__name__}"

cmd, args = sys.argv[1], sys.argv[2:]
if cmd == "ident":
    print(ident(args[0], int(args[1]), *args[2:4]))
elif cmd == "spread":
    host, port, n, gap = args[0], int(args[1]), int(args[2]), float(args[3])
    names = []
    for _ in range(n):
        names.append(name_of(ident(host, port)))
        time.sleep(gap)
    print(tally(names))
elif cmd == "overlap":
    host, port, n, gap = args[0], int(args[1]), int(args[2]), float(args[3])
    held, names = [], []
    for _ in range(n):
        try:
            s = socket.create_connection((host, port), timeout=10)
            s.sendall(b"hello\n")
            names.append(name_of(read_line(s) or "closed"))
            held.append(s)
        except OSError as e:
            names.append(f"error{type(e).__name__}")
        time.sleep(gap)
    for s in held:
        s.close()
    print(tally(names))
elif cmd == "http":
    host, header, n, gap = args[0], args[1], int(args[2]), float(args[3])
    names = []
    for _ in range(n):
        names.append(http_name(host, header))
        time.sleep(gap)
    print(tally(names))
elif cmd == "echo":
    try:
        with socket.create_connection((args[0], int(args[1])), timeout=5) as s:
            s.sendall(b"l4t\n")
            print(read_line(s) or "closed")
    except OSError as e:
        print(f"error {type(e).__name__}")
elif cmd == "udp":
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    try:
        s.sendto(b"l4t", (args[0], int(args[1])))
        print(s.recvfrom(2048)[0].decode() or "empty")
    except OSError as e:
        print(f"error {type(e).__name__}")
'

l4t_client() {
    l4_client python3 -c "$L4T_CLIENT" "$@" | tr -d '\r'
}

# Send the transparent backend's traffic for each <address> through the
# node, and deliver every packet from that backend locally on the node.
# Usage: l4t_route <backend ip> <node ip> <address>...
l4t_route() {
    local backend_ip="$1" node_ip="$2" addr
    shift 2
    l4s_probe sh -c "ip rule del priority ${L4T_RULE_PRIORITY} 2>/dev/null; ip route flush table ${L4T_TABLE} 2>/dev/null; ip rule add from ${backend_ip} lookup ${L4T_TABLE} priority ${L4T_RULE_PRIORITY} && ip route add local 0.0.0.0/0 dev lo table ${L4T_TABLE}" \
        || return 1
    for addr in "$@"; do
        l4_compose exec -T -u root "$L4T_BACKEND" ip route replace "${addr}/32" via "$node_ip" || return 1
    done
}

# Undo l4t_route. Usage: l4t_unroute <address>...
l4t_unroute() {
    local addr
    l4s_probe sh -c "ip rule del priority ${L4T_RULE_PRIORITY}; ip route flush table ${L4T_TABLE}" >/dev/null 2>&1 || true
    for addr in "$@"; do
        l4_compose exec -T -u root "$L4T_BACKEND" ip route del "${addr}/32" >/dev/null 2>&1 || true
    done
}

# One field of /proc/<pid>/status in the probe (empty when absent).
l4t_proc_field() {
    l4s_probe awk -v k="$2:" '$1 == k { print $2 }' "/proc/$1/status" | tr -d '\r'
}

# Whether CAP_NET_RAW (bit 13) is in a hexadecimal capability mask.
l4t_has_net_raw() {
    [ -n "$1" ] && [ $(( 16#$1 & 0x2000 )) -ne 0 ]
}

# A stream's `lorica_stream_transparent_fallback_total` on the node's
# /metrics (the supervisor's sum over its workers).
L4T_FALLBACK_SCRIPT='
id=$1
api GET /metrics | awk -v series="lorica_stream_transparent_fallback_total{stream_id=\"$id\"}" \
    "\$1 == series { s += \$NF } END { printf \"%d\", s }"
'

# That count, polled for up to 5 s until it reaches <at least>; prints
# the last count read. Usage: l4t_wait_fallback <stream id> <at least>
l4t_wait_fallback() {
    local i count=0
    for i in $(seq 1 25); do
        count=$(l4s_client_script "$L4T_FALLBACK_SCRIPT" "$1" | tr -d '\r')
        [ "${count:-0}" -ge "$2" ] && break
        sleep 0.2
    done
    echo "${count:-0}"
}

# `<audit rows> <alerts>` naming a stream: its `stream.bind_failed` audit
# rows, and the `stream_bind_failed` alerts of the notification history
# that carry it and the `transparent_capability` kind.
L4T_FAILED_EVENTS_SCRIPT='
id=$1
audit=$(api GET "/api/v1/audit?action=stream.bind_failed&limit=100" |
    jq -r --arg id "$id" "[.data.entries[] | select(tostring | contains(\$id))] | length")
alerts=$(api GET /api/v1/notifications/history |
    jq -r --arg id "$id" "[.data.events[] | select((tostring | contains(\$id)) and (tostring | contains(\"stream_bind_failed\")) and (tostring | contains(\"transparent_capability\")))] | length")
echo "$audit $alerts"
'

l4t_failed_events() {
    l4s_client_script "$L4T_FAILED_EVENTS_SCRIPT" "$1" | tr -d '\r'
}

# Delete the route of a host name on l4-node, if there is one.
L4T_DELETE_ROUTE_SCRIPT='
api GET /api/v1/routes | jq -r --arg h "$1" ".data.routes[] | select(.hostname == \$h) | .id" |
while read -r r; do
    api DELETE "/api/v1/routes/$r" >/dev/null || true
done
'

l4t_delete_route() {
    l4s_client_script "$L4T_DELETE_ROUTE_SCRIPT" "$1" >/dev/null 2>&1 || true
}

# ---- IV1 -------------------------------------------------------------

# IV1: with CAP_NET_RAW ambient on the node and the routing above, a
# transparent stream reaches its backend from the client's own address,
# while a plain stream to the same backend still connects from the
# node's address.
scenario_12_13_iv1_transparent_backend_sees_client() {
    local client node_ip backend_ip sup capamb backend id plain bound seen direct
    client=$(l4s_client_ip)
    node_ip=$(l4s_ip l4-node)
    backend_ip=$(l4s_ip "$L4T_BACKEND")
    trap 'l4s_cleanup_streams l4t-iv1-; l4t_unroute "'"${client}"'"' EXIT
    l4s_cleanup_streams l4t-iv1-
    sup=$(l4s_supervisor_pid)
    capamb=$(l4t_proc_field "$sup" CapAmb)
    l4t_has_net_raw "$capamb" \
        || fail "CAP_NET_RAW is not ambient on pid ${sup} (CapAmb ${capamb}): LORICA_E2E_NET_RAW did not reach entrypoint-streams.sh"
    l4t_route "$backend_ip" "$node_ip" "$client" || fail "could not route ${L4T_BACKEND}'s replies to ${client} through the node"

    backend=$(l4s_backend "${backend_ip}:9000" nocheck) || fail "backend: ${backend}"
    id=$(l4s_create_stream "{\"name\":\"l4t-iv1-transparent\",\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"port_first\":7130,\"backend_ids\":[\"${backend}\"],\"transparent\":true,\"connect_timeout_ms\":2000,\"max_connect_attempts\":1}") \
        || fail "transparent stream create refused: ${id}"
    plain=$(l4s_create_stream "{\"name\":\"l4t-iv1-plain\",\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"port_first\":7138,\"backend_ids\":[\"${backend}\"]}") \
        || fail "plain stream create refused: ${plain}"
    bound=$(l4s_wait_bind "$id" bound 5) || fail "the transparent stream did not bind with CAP_NET_RAW held: ${bound}"
    l4s_wait_bind "$plain" bound 5 >/dev/null || fail "the plain stream did not bind"

    seen=$(l4t_client ident "$node_ip" 7130)
    direct=$(l4t_client ident "$node_ip" 7138)
    [ "$seen" = "name=${L4T_BACKEND} port=9000 peer=${client}" ] \
        || fail "through the transparent stream the backend saw '${seen}', not the client ${client}"
    [ "$direct" = "name=${L4T_BACKEND} port=9000 peer=${node_ip}" ] \
        || fail "through the plain stream the backend saw '${direct}', not the node ${node_ip}"
    pass "CAP_NET_RAW ambient (CapAmb ${capamb}); transparent stream: backend saw peer ${client} (the client); plain stream: peer ${node_ip} (the node)"
}

# ---- The PROXY rows of the I/O matrix ----------------------------------

# A transparent stream accepting PROXY from the client: a v2 header
# carrying 198.51.100.7 makes the backend see 198.51.100.7; a v2 LOCAL
# command and a v1 UNKNOWN header leave no client address, so those
# connections are served from the node's address, never refused, and
# counted as transparent fallbacks.
scenario_12_13_x_transparent_proxy_address_and_local_fallback() {
    local client node_ip backend_ip backend id carried local_cmd unknown fallbacks
    client=$(l4s_client_ip)
    node_ip=$(l4s_ip l4-node)
    backend_ip=$(l4s_ip "$L4T_BACKEND")
    trap 'l4s_cleanup_streams l4t-px-; l4t_unroute "'"${client}"'" "'"${L4T_PROXIED_SRC}"'"' EXIT
    l4s_cleanup_streams l4t-px-
    l4t_route "$backend_ip" "$node_ip" "$client" "$L4T_PROXIED_SRC" \
        || fail "could not route ${L4T_BACKEND}'s replies through the node"

    backend=$(l4s_backend "${backend_ip}:9000" nocheck) || fail "backend: ${backend}"
    id=$(l4s_create_stream "{\"name\":\"l4t-px-transparent\",\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"port_first\":7131,\"backend_ids\":[\"${backend}\"],\"transparent\":true,\"proxy_protocol_accept\":true,\"proxy_protocol_trusted_cidrs\":[\"${client}/32\"],\"connect_timeout_ms\":2000,\"max_connect_attempts\":1}") \
        || fail "stream create refused: ${id}"
    l4s_wait_bind "$id" bound 5 >/dev/null || fail "the stream did not bind"

    carried=$(l4t_client ident "$node_ip" 7131 v2 "$L4T_PROXIED_SRC")
    local_cmd=$(l4t_client ident "$node_ip" 7131 local)
    unknown=$(l4t_client ident "$node_ip" 7131 unknown)
    [ "$carried" = "name=${L4T_BACKEND} port=9000 peer=${L4T_PROXIED_SRC}" ] \
        || fail "a v2 header carrying ${L4T_PROXIED_SRC}: the backend saw '${carried}'"
    [ "$local_cmd" = "name=${L4T_BACKEND} port=9000 peer=${node_ip}" ] \
        || fail "a v2 LOCAL command was not served from the node's address ${node_ip}: '${local_cmd}'"
    [ "$unknown" = "name=${L4T_BACKEND} port=9000 peer=${node_ip}" ] \
        || fail "a v1 UNKNOWN header was not served from the node's address ${node_ip}: '${unknown}'"
    fallbacks=$(l4t_wait_fallback "$id" 2)
    [ "${fallbacks:-0}" -ge 2 ] || fail "LOCAL and UNKNOWN were served from the node but counted ${fallbacks} transparent_fallback"
    pass "v2 for ${L4T_PROXIED_SRC}: backend saw ${carried##* }; v2 LOCAL: ${local_cmd##* }; v1 UNKNOWN: ${unknown##* }; ${fallbacks} transparent_fallback counted"
}

# ---- The validation rows of the I/O matrix -------------------------------

# A transparent TCP stream is accepted (the control: the field is
# known); `transparent` on a UDP stream and `transparent` beside
# `source_addresses` are refused 422 (a model rule), each naming the
# fields it breaks, and neither stream exists after. Runs on both nodes:
# validation does not depend on the capability. The UDP stream listens
# on the node's own address, as Story 12.5's do: on 0.0.0.0 it would
# also need the exposed-UDP settings, a refusal of its own.
scenario_12_13_ac2_transparent_tcp_only_no_source_addresses() {
    local node_ip ok udp both left
    trap 'l4s_cleanup_streams l4t-ac2-' EXIT
    l4s_cleanup_streams l4t-ac2-
    node_ip=$(l4s_ip l4-node)
    ok=$(l4s_client_script 'api_try POST /api/v1/streams "$1" | head -n 1' \
        '{"name":"l4t-ac2-tcp","protocol":"tcp","listen_address":"0.0.0.0","port_first":7137,"transparent":true}' | tr -d '\r')
    [ "$ok" = 2xx ] || fail "a transparent TCP stream was refused (${ok}): the refusals below would prove nothing"
    l4s_cleanup_streams l4t-ac2-
    udp=$(l4s_client_script 'api_try POST /api/v1/streams "$1" | tr "\n" " "' \
        "{\"name\":\"l4t-ac2-udp\",\"protocol\":\"udp\",\"listen_address\":\"${node_ip}\",\"port_first\":7137,\"transparent\":true}" | tr -d '\r')
    both=$(l4s_client_script 'api_try POST /api/v1/streams "$1" | tr "\n" " "' \
        "{\"name\":\"l4t-ac2-both\",\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"port_first\":7137,\"transparent\":true,\"source_addresses\":[\"${node_ip}\"]}" | tr -d '\r')
    left=$(l4s_client_script 'api GET /api/v1/streams | jq -r "[.data.streams[] | select(.name | startswith(\"l4t-ac2-\"))] | length"' | tr -d '\r')
    case "$udp" in 422\ *transparent*) ;; *) fail "transparent on UDP was not refused 422 naming the field: ${udp}" ;; esac
    case "$both" in 422\ *transparent*source_addresses*|422\ *source_addresses*transparent*) ;; *) fail "transparent with source_addresses was not refused 422 naming both: ${both}" ;; esac
    [ "$left" = 0 ] || fail "${left} refused stream(s) exist after the refusals"
    pass "transparent TCP accepted; UDP refused (${udp:0:160}); with source_addresses refused (${both:0:160})"
}

# ---- AC #3 -----------------------------------------------------------

# AC #3, on the node without CAP_NET_RAW: a stream created transparent
# and a bound stream edited to transparent are each failed with
# `transparent_capability`, with one `stream.bind_failed` audit row and
# one `stream_bind_failed` alert each, still one past a retry interval;
# another stream keeps echoing and HTTP answers 200 throughout.
scenario_12_13_ac3_no_capability_failed() {
    local sup capeff capamb client echo other edit created failed_new failed_edit events_new events_edit http still
    trap 'l4s_cleanup_streams l4t-ac3-' EXIT
    l4s_cleanup_streams l4t-ac3-
    sup=$(l4s_supervisor_pid)
    capeff=$(l4t_proc_field "$sup" CapEff)
    capamb=$(l4t_proc_field "$sup" CapAmb)
    if l4t_has_net_raw "$capeff" || l4t_has_net_raw "$capamb"; then
        fail "the ${L4_NODE} process holds CAP_NET_RAW (CapEff ${capeff}, CapAmb ${capamb}): the scenario would prove nothing"
    fi
    l4s_http_ready
    l4s_echo_backends
    client=$(l4s_client_ip)
    echo=$(l4s_backend "${client}:${L4S_TCP_ECHO_PORT}" nocheck) || fail "backend: ${echo}"
    local base="\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"backend_ids\":[\"${echo}\"]"
    other=$(l4s_create_stream "{\"name\":\"l4t-ac3-other\",${base},\"port_first\":7132}") || fail "stream create refused: ${other}"
    edit=$(l4s_create_stream "{\"name\":\"l4t-ac3-edited\",${base},\"port_first\":7133}") || fail "stream create refused: ${edit}"
    l4s_wait_bind "$other" bound 5 >/dev/null || fail "the plain stream did not bind"
    l4s_wait_bind "$edit" bound 5 >/dev/null || fail "the stream to edit did not bind"

    created=$(l4s_create_stream "{\"name\":\"l4t-ac3-created\",${base},\"port_first\":7134,\"transparent\":true}") \
        || fail "a transparent stream was refused at creation instead of failing at bind: ${created}"
    failed_new=$(l4s_wait_bind "$created" failed 10) || fail "the stream created transparent is not failed: ${failed_new}"
    case "$failed_new" in *'"kind":"transparent_capability"'*) ;; *) fail "the stream created transparent failed with another kind: ${failed_new}" ;; esac

    l4s_client_script 'api PUT "/api/v1/streams/$1" "{\"transparent\":true}" >/dev/null' "$edit" \
        || fail "the edit to transparent was refused"
    failed_edit=$(l4s_wait_bind "$edit" failed 20) || fail "the bound stream edited to transparent is not failed: ${failed_edit}"
    case "$failed_edit" in *'"kind":"transparent_capability"'*) ;; *) fail "the stream edited to transparent failed with another kind: ${failed_edit}" ;; esac

    # Past the bind retry interval (10 s) and a few reconcile passes: the
    # audit row and the alert are written on entry into the state only.
    sleep 12
    events_new=$(l4t_failed_events "$created")
    events_edit=$(l4t_failed_events "$edit")
    [ "$events_new" = "1 1" ] || fail "the stream created transparent has '${events_new}' (audit rows, alerts), not one of each"
    [ "$events_edit" = "1 1" ] || fail "the stream edited to transparent has '${events_edit}' (audit rows, alerts), not one of each"

    http=$(l4_client sh -c 'python3 /tests/l4/http_loop.py get --target l4-node:8080 --host-header "$1" | jq -r .status' \
        l4s "$L4S_HTTP_HOST" | tr -d '\r')
    still=$(l4t_client echo l4-node 7132)
    [ "$http" = 200 ] || fail "HTTP answered ${http} beside the failed streams"
    [ "$still" = l4t ] || fail "the other stream stopped echoing beside the failed ones: ${still}"
    l4s_wait_bind "$other" bound 1 >/dev/null || fail "the other stream is no longer bound"
    pass "no CAP_NET_RAW (CapEff ${capeff}); created transparent: ${failed_new#* }; edited to transparent: failed after ${failed_edit%% *} ms; one audit row and one alert each after 12 s; other stream echoing, HTTP 200"
}

# ---- AC #1 -----------------------------------------------------------

# AC #1 end to end: two backends weighted 9 and 1. A TCP stream on
# `p2c`, connections one at a time (equal loads, so the first weighted
# draw decides): the heavier gets at least 70 % and the lighter at least
# one; held open together, the load decides and the lighter gets far
# more than its weight's tenth. An HTTP route on `p2c` with the same
# backends spreads sequential requests as the stream does. A UDP stream
# on `p2c` binds and echoes.
scenario_12_13_ac1_p2c_weighted_spread() {
    local node_ip client heavy light id udp_backend udp_id seq over http heavy_n light_n udp lb route_lb
    trap 'l4s_cleanup_streams l4t-p2c-; l4t_delete_route "$L4T_P2C_HOST"' EXIT
    l4s_cleanup_streams l4t-p2c-
    l4t_delete_route "$L4T_P2C_HOST"
    node_ip=$(l4s_ip l4-node)
    client=$(l4s_client_ip)
    l4s_echo_backends
    heavy=$(l4s_create_backend "{\"address\":\"$(l4s_ip tcp-backend-2):9000\",\"health_check_enabled\":false,\"weight\":9}") || fail "backend: ${heavy}"
    light=$(l4s_create_backend "{\"address\":\"$(l4s_ip tcp-backend-3):9000\",\"health_check_enabled\":false,\"weight\":1}") || fail "backend: ${light}"
    id=$(l4s_create_stream "{\"name\":\"l4t-p2c-tcp\",\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"port_first\":7135,\"backend_ids\":[\"${heavy}\",\"${light}\"],\"load_balancing\":\"p2c\"}") \
        || fail "p2c TCP stream create refused: ${id}"
    l4s_wait_bind "$id" bound 5 >/dev/null || fail "the p2c TCP stream did not bind"
    lb=$(l4_api GET "/api/v1/streams/${id}" | l4_client jq -r .data.load_balancing | tr -d '\r')
    [ "$lb" = p2c ] || fail "the stream reads load_balancing ${lb}"

    seq=$(l4t_client spread "$node_ip" 7135 200 0.03)
    heavy_n=$(l4s_count "$seq" tcp-backend-2)
    light_n=$(l4s_count "$seq" tcp-backend-3)
    [ $(( heavy_n + light_n )) = 200 ] || fail "p2c stream, 200 sequential connections: ${seq}"
    [ "$heavy_n" -ge 140 ] && [ "$light_n" -ge 1 ] || fail "p2c stream, weights 9 and 1, 200 sequential connections: ${seq}"

    over=$(l4t_client overlap "$node_ip" 7135 30 0.05)
    [ $(( $(l4s_count "$over" tcp-backend-2) + $(l4s_count "$over" tcp-backend-3) )) = 30 ] || fail "p2c stream, 30 held connections: ${over}"
    [ "$(l4s_count "$over" tcp-backend-3)" -ge 8 ] \
        || fail "p2c stream, 30 held connections: the lighter-loaded draw did not win (${over}; weights alone give the light backend about 3)"

    route_lb=$(l4s_client_script 'api_try POST /api/v1/routes "$1" | head -n 1' \
        "{\"hostname\":\"${L4T_P2C_HOST}\",\"backend_ids\":[\"${heavy}\",\"${light}\"],\"load_balancing\":\"p2c\"}" | tr -d '\r')
    [ "$route_lb" = 2xx ] || fail "p2c route create refused: ${route_lb}"
    route_lb=$(l4s_client_script 'api GET /api/v1/routes | jq -r --arg h "$1" ".data.routes[] | select(.hostname == \$h) | .load_balancing"' "$L4T_P2C_HOST" | tr -d '\r')
    [ "$route_lb" = p2c ] || fail "the route reads load_balancing ${route_lb}"
    local i first=""
    for i in $(seq 1 50); do
        first=$(l4t_client http "$node_ip" "$L4T_P2C_HOST" 1 0)
        case "$first" in tcp-backend-[23]=1) break ;; esac
        sleep 0.2
    done
    case "$first" in tcp-backend-[23]=1) ;; *) fail "the p2c route never answered: ${first}" ;; esac
    http=$(l4t_client http "$node_ip" "$L4T_P2C_HOST" 200 0.03)
    heavy_n=$(l4s_count "$http" tcp-backend-2)
    light_n=$(l4s_count "$http" tcp-backend-3)
    [ $(( heavy_n + light_n )) = 200 ] && [ "$heavy_n" -ge 140 ] && [ "$light_n" -ge 1 ] \
        || fail "p2c route, weights 9 and 1, 200 sequential requests: ${http}"

    udp_backend=$(l4s_backend "${client}:${L4S_UDP_ECHO_PORT}" nocheck) || fail "backend: ${udp_backend}"
    udp_id=$(l4s_create_stream "{\"name\":\"l4t-p2c-udp\",\"protocol\":\"udp\",\"listen_address\":\"${node_ip}\",\"port_first\":7136,\"backend_ids\":[\"${udp_backend}\"],\"load_balancing\":\"p2c\"}") \
        || fail "p2c UDP stream create refused: ${udp_id}"
    l4s_wait_bind "$udp_id" bound 5 >/dev/null || fail "the p2c UDP stream did not bind"
    udp=$(l4t_client udp "$node_ip" 7136)
    [ "$udp" = l4t ] || fail "the p2c UDP stream did not echo: ${udp}"
    pass "p2c stream, weights 9/1: sequential ${seq}; 30 held ${over}; p2c route sequential ${http}; p2c UDP stream echoes"
}

# ---- AC #6, the raw-socket seccomp filter --------------------------------

# Every Lorica process installs the filter right after parsing its
# arguments, so the supervisor runs with no_new_privs and in seccomp
# filter mode, and each worker, which inherits that filter and installs
# its own at start, carries exactly one filter more than the supervisor;
# all on the node that holds CAP_NET_RAW, where the filter is what keeps
# the capability from opening raw sockets. The refusal itself (EPERM on
# SOCK_RAW and SOCK_PACKET; TCP, UDP and Unix sockets allowed) is
# lorica-worker's unit tests: a worker opens no socket on request.
scenario_12_13_x_worker_seccomp_filter() {
    local sup workers pid nnp mode filters sup_filters seen=""
    sup=$(l4s_supervisor_pid)
    workers=$(l4s_worker_pids)
    [ -n "$sup" ] && [ -n "${workers// /}" ] || fail "no supervisor and workers found (supervisor '${sup}', workers '${workers}')"
    sup_filters=$(l4t_proc_field "$sup" Seccomp_filters)
    [ -n "$sup_filters" ] || fail "/proc/${sup}/status has no Seccomp_filters line (kernel before 5.9?)"
    for pid in "$sup" $workers; do
        nnp=$(l4t_proc_field "$pid" NoNewPrivs)
        mode=$(l4t_proc_field "$pid" Seccomp)
        [ "$nnp" = 1 ] || fail "pid ${pid} runs without no_new_privs (NoNewPrivs ${nnp})"
        [ "$mode" = 2 ] || fail "pid ${pid} is not in seccomp filter mode (Seccomp ${mode})"
    done
    for pid in $workers; do
        filters=$(l4t_proc_field "$pid" Seccomp_filters)
        [ "$filters" = $(( sup_filters + 1 )) ] \
            || fail "worker ${pid} carries ${filters} seccomp filter(s), its supervisor ${sup_filters}: not the supervisor's plus its own"
        seen="${seen} ${pid}:${filters}"
    done
    pass "supervisor ${sup}: NoNewPrivs 1, Seccomp 2, ${sup_filters} filter(s); workers (pid:filters)${seen}, each NoNewPrivs 1 and Seccomp 2"
}
