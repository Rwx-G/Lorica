# shellcheck shell=bash
# Story 12.15 scenarios (Lot 5): protocol detection on a shared TCP port.
# IV1 (SSH, TLS and PostgreSQL on one port, random bytes refused), IV2
# with AC #2 and AC #3 (the HTTPS hairpin on 443 beside SSH, then the
# same node without loopback trusted), IV3 (the PostgreSQL matcher on an
# SSLRequest and on a StartupMessage), IV4 (PostgreSQL 17 direct SSL by
# host name, through the `tls` matcher on its SNI and ALPN), AC #4 (the
# silent client against the SMTP banner server), the detection timeouts,
# HTTP/1.x, HTTP/2, RDP and OpenVPN forwarded as bytes, and the
# validation refusals. The rollback case lives in 12.1.sh with the
# rollback it extends. Sourced by l4/run-l4.sh; see that file for the
# scenario contract. Its own helpers are `l4v_*`; the shared `l4s_*`
# helpers are l4/lib.sh's.
#
# Backends: `ssh-backend` (OpenSSH, its client key read from the
# container), `pg-ssl` (PostgreSQL 17 with SSL on, `pg-client` runs
# psql), `tls-raw-1` (answers the SHA-256 of the ClientHello it read),
# `smtp-banner`, and Lot C's `tcp-backend-*` (identity line, then echo).
# Streams listen on 443 and 7150 to 7159; their names start with `l4v-`.

L4V_IV1_PORT=7150
L4V_UNTRUSTED_PORT=7151
L4V_IV3_PORT=7152
L4V_IV4_PORT=7153
L4V_SILENT_PORT=7154
L4V_TIMEOUT_PORT=7155
L4V_BYTES_PORT=7156
L4V_RF_PORT=7157
L4V_RF_HAIRPIN_PORT=7158
# The hairpin stream takes the HTTPS port clients know; Lorica's own
# HTTPS listener is on 8443, the default the L4 entrypoints keep.
L4V_HAIRPIN_PORT=443
L4V_HTTPS_PORT=8443
L4V_HAIRPIN_HOST=l4v-hairpin.test
L4V_SILENT_AFTER_MS=1000
L4V_TIMEOUT_MS=2000
# The default read deadline, clienthello_timeout_ms unset.
L4V_DEFAULT_DEADLINE_MS=5000
L4V_PG_NAME=pg.l4v.test

# Clients in the client container, standard library. Subcommands:
#   probe <host> <port> <payload> <wait s>
#       connect, send the payload (none for `-`), and wait for the first
#       answer: `data:<first line, spaces as _>`, `closed` (a FIN or a
#       reset) or `timeout`, then ` ms=<from the send>`
#   exchange <host> <port> <payload>
#       the payload to a tcp_backend.py: `name=<backend> echo=same` when
#       the identity line is followed by the payload byte for byte (an
#       HTTP request: `name=<backend> status=<code>`), or what came back
# Payloads by name: the bytes of each protocol's opening, and `random`,
# which opens like no protocol of the set (no TLS record, no `SSH-`, no
# method, a first byte no PostgreSQL length starts with).
L4V_CLIENT='import re, socket, sys, time

PAYLOADS = {
    "-": b"",
    "random": b"\xff\xfel4v: bytes of no protocol\r\n" * 4,
    "ss": b"SS",
    "http1": b"GET / HTTP/1.1\r\nHost: l4v-bytes.test\r\n\r\n",
    "http2": b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + b"\x00\x00\x00\x04\x00\x00\x00\x00\x00",
    # TPKT (version 3, length 19), X.224 Connection Request (length
    # indicator 14, code 0xE0, references and class 0), RDP_NEG_REQ.
    "rdp": bytes.fromhex("03000013" "0ee00000000000" "0100080003000000"),
    # Length 14, P_CONTROL_HARD_RESET_CLIENT_V2 (7 << 3) on key 0, a
    # session id, an empty ack array and packet id 0.
    "openvpn": bytes.fromhex("000e38" "1122334455667788" "00" "00000000"),
}

def probe(host, port, payload, wait):
    try:
        s = socket.create_connection((host, port), timeout=wait)
    except OSError as e:
        return f"connect-{type(e).__name__} ms=0"
    with s:
        t0 = time.monotonic()
        if payload:
            s.sendall(payload)
        s.settimeout(wait)
        try:
            data = s.recv(4096)
            out = "closed" if not data else "data:" + data.decode(errors="replace").splitlines()[0].strip().replace(" ", "_")
        except socket.timeout:
            out = "timeout"
        except ConnectionResetError:
            out = "closed"
        except OSError as e:
            out = f"error-{type(e).__name__}"
        return f"{out} ms={int((time.monotonic() - t0) * 1000)}"

def exchange(host, port, payload):
    buf = b""
    try:
        with socket.create_connection((host, port), timeout=5) as s:
            s.sendall(payload)
            s.settimeout(3)
            while True:
                if payload.startswith(b"GET "):
                    head, sep, body = buf.partition(b"\r\n\r\n")
                    length = re.search(rb"Content-Length: (\d+)", head)
                    if sep and length and len(body) >= int(length.group(1)):
                        break
                elif b"\n" in buf and len(buf.split(b"\n", 1)[1]) >= len(payload):
                    break
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf += chunk
    except OSError as e:
        return f"error-{type(e).__name__} got={buf[:60]!r}"
    name = re.search(rb"name=(\S+)", buf)
    name = name.group(1).decode() if name else "none"
    if payload.startswith(b"GET "):
        status = buf.split(b" ", 2)[1].decode() if buf.startswith(b"HTTP/") else "none"
        return f"name={name} status={status}"
    echoed = buf.split(b"\n", 1)[1] if b"\n" in buf else b""
    verdict = "same" if echoed == payload else "differs"
    return f"name={name} echo={verdict}"

cmd, args = sys.argv[1], sys.argv[2:]
if cmd == "probe":
    print(probe(args[0], int(args[1]), PAYLOADS[args[2]], float(args[3])))
elif cmd == "exchange":
    print(exchange(args[0], int(args[1]), PAYLOADS[args[2]]))
'

l4v_client() {
    l4_client python3 -c "$L4V_CLIENT" "$@" | tr -d '\r'
}

# The milliseconds of a probe answer (`... ms=<n>`).
l4v_ms() {
    printf '%s' "${1##*ms=}"
}

# A stream's log rows, oldest first, once there are at least <n> (within
# 15 s: a row is written when its connection ends): a JSON array of
# {p: detected_protocol, b: backend_address, e: end_reason, r:
# refusal_reason, sni, alpn, c: client_ip}.
L4V_ROWS_SCRIPT='
id=$1 want=$2
for i in $(seq 1 75); do
    rows=$(api GET "/api/v1/stream-logs?stream_id=$id&limit=500" | jq -c "[.data.entries | sort_by(.id)[] | {p: .detected_protocol, b: .backend_address, e: .end_reason, r: .refusal_reason, sni: .sni, alpn: .alpn, c: .client_ip}]")
    [ "$(printf "%s" "$rows" | jq length)" -ge "$want" ] && break
    sleep 0.2
done
printf "%s\n" "$rows"
'

l4v_rows() {
    l4s_client_script "$L4V_ROWS_SCRIPT" "$1" "$2" | tr -d '\r'
}

# How many rows of a l4v_rows array a jq condition selects:
# l4v_count_rows <rows> <condition> [jq --arg pairs...]
l4v_count_rows() {
    local rows="$1" condition="$2"
    shift 2
    l4s_jq "$rows" "$@" "[.[] | select(${condition})] | length"
}

# psql in pg-client: `<server address> ssl=<true|false>` of the session,
# or psql's error. Usage: l4v_psql <conninfo>
l4v_psql() {
    local out
    # A refused connection is an answer here, not a failure: psql exits 2.
    out=$(l4_compose exec -T pg-client psql "$1" -Atc \
        "select host(inet_server_addr()) || ' ssl=' || ssl from pg_stat_ssl where pid = pg_backend_pid()" 2>&1) || true
    printf '%s' "$out" | tr -d '\r' | tr '\n' ' ' | sed 's/ *$//'
}

# The SSH backend's client key, into the client's /tmp/l4v-ssh-key.
l4v_ssh_key() {
    local i
    for i in $(seq 1 30); do
        l4_compose exec -T ssh-backend test -s /shared/ssh-client-key && break
        sleep 1
    done
    l4_compose exec -T ssh-backend cat /shared/ssh-client-key | tr -d '\r' \
        | l4_client sh -c 'umask 077; cat > /tmp/l4v-ssh-key && test -s /tmp/l4v-ssh-key'
}

# One SSH login through <host>:<port>: prints what the remote command
# printed (`l4v-ssh-ok`), or ssh's error.
l4v_ssh() {
    l4_client ssh -i /tmp/l4v-ssh-key -p "$2" -o BatchMode=yes -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR \
        "tester@$1" echo l4v-ssh-ok 2>&1 | tr -d '\r' | tr '\n' ' ' | sed 's/ *$//'
}

# tls_backend.py's ClientHello client: prints the raw backend's line (or
# `closed`). Usage: l4v_hello <host> <port> <sni> [<alpn,...>]
l4v_hello() {
    local extra=()
    [ -n "${4:-}" ] && extra=(--alpn "$4")
    l4_client python3 /tests/l4/tls_backend.py hello --host "$1" --port "$2" --sni "$3" "${extra[@]}" | tr -d '\r'
}

# A stream's lorica_stream_silent_client_matched_total, polled for up to
# 15 s until it reaches <at least> (the worker's counters reach the
# supervisor's /metrics with its 5 s heartbeat); prints the last read.
l4v_wait_silent_counter() {
    local i n=0
    for i in $(seq 1 75); do
        n=$(l4_api GET /metrics | tr -d '\r' | awk -v series="lorica_stream_silent_client_matched_total{stream_id=\"$1\"}" \
            'index($0, series) == 1 { s += $NF } END { print s + 0 }')
        [ "${n:-0}" -ge "$2" ] && break
        sleep 0.2
    done
    echo "${n:-0}"
}

# `<status> <body on one line>` of one API call that may be refused.
l4v_try() {
    l4s_client_script 'api_try "$@" | tr "\n" " "' "$@" | tr -d '\r'
}

# ---- IV1 -------------------------------------------------------------

# IV1 and AC #1: one detect stream with an `ssh`, a `tls` and a
# `postgresql` rule. An SSH login reaches the SSH backend, a ClientHello
# naming one.l4v.test reaches tls-raw-1, which receives it byte for byte,
# and psql reaches pg-ssl (inet_server_addr is pg-ssl's); each log row
# names its detected protocol and backend. Random bytes are closed well
# within the 5 s read deadline, refused `no_match` and counted.
scenario_12_15_iv1_ssh_tls_pg_one_port() {
    local node_ip ssh_ip tls_ip pg_ip ssh tls pg id login hello psql random counted rows
    node_ip=$(l4s_ip l4-node)
    ssh_ip=$(l4s_ip ssh-backend)
    tls_ip=$(l4s_ip tls-raw-1)
    pg_ip=$(l4s_ip pg-ssl)
    trap 'l4s_cleanup_streams l4v-iv1-' EXIT
    l4s_cleanup_streams l4v-iv1-
    l4v_ssh_key || fail "the SSH backend's client key could not be read"
    ssh=$(l4s_backend "${ssh_ip}:22" nocheck) || fail "backend: ${ssh}"
    tls=$(l4s_backend "${tls_ip}:9443" nocheck) || fail "backend: ${tls}"
    pg=$(l4s_backend "${pg_ip}:5432" nocheck) || fail "backend: ${pg}"
    trap 'l4s_cleanup_streams l4v-iv1-; for b in '"$ssh $tls $pg"'; do l4s_delete_backend "$b"; done' EXIT
    id=$(l4s_create_stream "{\"name\":\"l4v-iv1-shared\",\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"port_first\":${L4V_IV1_PORT},\"tls_mode\":\"detect\",\"match_rules\":[
        {\"name\":\"ssh\",\"matcher\":{\"kind\":\"ssh\"},\"backend_ids\":[\"${ssh}\"]},
        {\"name\":\"tls\",\"matcher\":{\"kind\":\"tls\",\"server_names\":[\"one.l4v.test\"]},\"backend_ids\":[\"${tls}\"]},
        {\"name\":\"pg\",\"matcher\":{\"kind\":\"postgresql\"},\"backend_ids\":[\"${pg}\"]}]}") \
        || fail "detect stream create refused: ${id}"
    l4s_wait_bind "$id" bound 5 >/dev/null || fail "the detect stream did not bind"

    login=$(l4v_ssh "$node_ip" "$L4V_IV1_PORT" || true)
    [ "$login" = l4v-ssh-ok ] || fail "the SSH login through the shared port failed: ${login}"
    hello=$(l4v_hello "$node_ip" "$L4V_IV1_PORT" one.l4v.test)
    case "$hello" in
        "name=tls-raw-1 sha256="*" sent="*)
            local got sent
            got=${hello#* sha256=}
            got=${got%% *}
            sent=${hello##* sent=}
            [ "$got" = "$sent" ] || fail "tls-raw-1 received a ClientHello other than the one sent: ${hello}"
            ;;
        *) fail "the ClientHello naming one.l4v.test did not reach tls-raw-1: ${hello}" ;;
    esac
    psql=$(l4v_psql "host=l4-node hostaddr=${node_ip} port=${L4V_IV1_PORT} dbname=postgres gssencmode=disable")
    case "$psql" in "${pg_ip} ssl="*) ;; *) fail "psql through the shared port did not reach pg-ssl (${pg_ip}): ${psql}" ;; esac
    random=$(l4v_client probe "$node_ip" "$L4V_IV1_PORT" random 10)
    case "$random" in closed\ *) ;; *) fail "random bytes were not closed: ${random}" ;; esac
    [ "$(l4v_ms "$random")" -lt "$L4V_DEFAULT_DEADLINE_MS" ] || fail "random bytes were closed after the read deadline: ${random}"
    counted=$(l4s_wait_reason "$id" no_match 1)
    [ "$counted" -ge 1 ] || fail "the random bytes were not counted no_match"

    rows=$(l4v_rows "$id" 4)
    [ "$(l4v_count_rows "$rows" '.p == "ssh" and .b == $b' --arg b "${ssh_ip}:22")" -ge 1 ] \
        || fail "no log row with detected_protocol ssh and backend ${ssh_ip}:22: ${rows}"
    [ "$(l4v_count_rows "$rows" '.p == "tls" and .b == $b' --arg b "${tls_ip}:9443")" -ge 1 ] \
        || fail "no log row with detected_protocol tls and backend ${tls_ip}:9443: ${rows}"
    [ "$(l4v_count_rows "$rows" '.p == "postgresql" and .b == $b' --arg b "${pg_ip}:5432")" -ge 1 ] \
        || fail "no log row with detected_protocol postgresql and backend ${pg_ip}:5432: ${rows}"
    [ "$(l4v_count_rows "$rows" '.e == "refused" and .r == "no_match" and .b == ""')" -ge 1 ] \
        || fail "no refused no_match row without a backend: ${rows}"
    pass "one detect port: SSH login (${login}), one.l4v.test ClientHello byte for byte to tls-raw-1, psql to pg-ssl (${psql}); log rows ssh, tls, postgresql each with its backend; random bytes ${random} (deadline ${L4V_DEFAULT_DEADLINE_MS} ms), ${counted} no_match counted, refused row without a backend"
}

# ---- IV2, AC #2 and AC #3 ----------------------------------------------

L4V_HAIRPIN_ROUTE_SCRIPT='
host=$1 backend=$2
bid=$(api POST /api/v1/backends "{\"name\":\"l4v-https-backend\",\"address\":\"$backend\",\"health_check_enabled\":false}" | jq -r .data.id)
cert=$(api POST /api/v1/certificates/self-signed "{\"domain\":\"$host\"}" | jq -r .data.id)
route=$(api POST /api/v1/routes "{\"hostname\":\"$host\",\"path_prefix\":\"/\",\"backend_ids\":[\"$bid\"],\"certificate_id\":\"$cert\"}" | jq -r .data.id)
echo "$bid $cert $route"
'

# HTTPS requests to <host> through <ip>:443 until one answers <status>
# (000: curl got no answer), at most <tries> half a second apart; prints
# the last status.
L4V_HTTPS_SCRIPT='
host=$1 ip=$2 want=$3 tries=$4
for i in $(seq 1 "$tries"); do
    code=$(curl -s -o /dev/null -w "%{http_code}" --max-time 5 --resolve "$host:443:$ip" "https://$host/" || true)
    [ "$code" = "$want" ] && break
    sleep 0.5
done
echo "$code"
'

l4v_https() {
    l4s_client_script "$L4V_HTTPS_SCRIPT" "$L4V_HAIRPIN_HOST" "$@" | tr -d '\r'
}

# `<rows from <client ip>> <rows from loopback>` of the hairpin route's
# access log.
l4v_access_rows() {
    l4s_client_script '
        api GET "/api/v1/logs?route=$1&limit=500" | jq -r --arg ip "$2" \
            "\"\([.data.entries[] | select(.client_ip == \$ip)] | length) \([.data.entries[] | select(.client_ip == \"127.0.0.1\")] | length)\""
    ' "$L4V_HAIRPIN_HOST" "$1" | tr -d '\r'
}

l4v_settings() {
    l4s_client_script 'api PUT /api/v1/settings "$1" >/dev/null' "$1"
}

# PROXY back to off on the HTTPS listener, then the scenario's objects.
l4v_hairpin_cleanup() {
    l4v_settings '{"proxy_protocol_https":"off","proxy_protocol_trusted_cidrs":[]}' >/dev/null 2>&1 || true
    l4s_cleanup_streams l4v-iv2-
    l4s_delete_route "$L4V_HAIRPIN_HOST"
    local id
    for id in "$@"; do
        l4s_client_script 'api DELETE "/api/v1/certificates/$1" >/dev/null 2>&1 || api DELETE "/api/v1/backends/$1" >/dev/null 2>&1 || true' "$id" \
            >/dev/null 2>&1 || true
    done
}

# IV2 and AC #2: Lorica's HTTPS listener on 8443 with PROXY `optional`
# and loopback trusted; a detect stream on 443, its proxy_protocol_send
# left off, sends TLS naming l4v-hairpin.test to 127.0.0.1:8443
# (allow_local_backend set, the reserved-port carve-out; checks off on
# the hairpin backend, whose own port is the HTTPS port) and SSH to the
# stock OpenSSH backend. The hairpin backend receives a PROXY v2 header
# whatever the stream's setting, the SSH backend none: an HTTPS request
# through 443 is served by the route and logged with the client's own
# address, none with loopback's, and an SSH login through 443 succeeds,
# which OpenSSH would refuse after a PROXY header.
# AC #3: loopback leaves the trust list. A second hairpin stream fails
# its bind with `hairpin_untrusted`; on the bound 443 stream the hairpin
# backend is excluded at connect, so HTTPS requests through it end
# `no_healthy_backend` and add no access-log row, while SSH on the same
# port still logs in.
scenario_12_15_iv2_https_hairpin_and_ssh_on_443() {
    local client node_ip ssh_ip made bid cert route hairpin ssh id code served trusted_rows access login \
        failed refused_code access_after nhb login_after second rows
    client=$(l4s_client_ip)
    node_ip=$(l4s_ip l4-node)
    ssh_ip=$(l4s_ip ssh-backend)
    trap 'l4v_hairpin_cleanup' EXIT
    l4v_hairpin_cleanup
    l4v_ssh_key || fail "the SSH backend's client key could not be read"
    l4s_client_daemon tcp "$L4S_HTTP_PORT" python3 /tests/l4/http_loop.py serve --port "$L4S_HTTP_PORT"
    l4v_settings "{\"proxy_protocol_https\":\"optional\",\"proxy_protocol_trusted_cidrs\":[\"127.0.0.1/32\"]}" \
        || fail "the HTTPS PROXY settings (optional, 127.0.0.1/32) were refused"
    made=$(l4s_client_script "$L4V_HAIRPIN_ROUTE_SCRIPT" "$L4V_HAIRPIN_HOST" "${client}:${L4S_HTTP_PORT}" 2>&1 | tr -d '\r') \
        || fail "the HTTPS route could not be made: ${made}"
    read -r bid cert route <<< "$made"
    hairpin=$(l4s_backend "127.0.0.1:${L4V_HTTPS_PORT}" nocheck) || fail "backend: ${hairpin}"
    ssh=$(l4s_backend "${ssh_ip}:22" nocheck) || fail "backend: ${ssh}"
    trap 'l4v_hairpin_cleanup '"$cert $bid $hairpin $ssh" EXIT
    local rules="\"tls_mode\":\"detect\",\"allow_local_backend\":true,\"match_rules\":[
        {\"name\":\"https\",\"matcher\":{\"kind\":\"tls\",\"server_names\":[\"${L4V_HAIRPIN_HOST}\"]},\"backend_ids\":[\"${hairpin}\"]},
        {\"name\":\"ssh\",\"matcher\":{\"kind\":\"ssh\"},\"backend_ids\":[\"${ssh}\"]}]"
    id=$(l4s_create_stream "{\"name\":\"l4v-iv2-hairpin\",\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"port_first\":${L4V_HAIRPIN_PORT},${rules}}") \
        || fail "the hairpin stream on ${L4V_HAIRPIN_PORT} was refused: ${id}"
    l4s_wait_bind "$id" bound 5 >/dev/null || fail "the hairpin stream did not bind with loopback trusted: $(l4s_wait_bind "$id" bound 1 || true)"

    served=$(l4v_https "$node_ip" 200 60)
    [ "$served" = 200 ] || fail "HTTPS through ${L4V_HAIRPIN_PORT} never answered 200 (last ${served})"
    # A worker's access-log rows reach the API a moment after the answer.
    local i
    for i in $(seq 1 30); do
        trusted_rows=$(l4v_access_rows "$client")
        [ "${trusted_rows%% *}" -ge 1 ] && break
        sleep 0.5
    done
    [ "${trusted_rows%% *}" -ge 1 ] || fail "no access-log row of ${L4V_HAIRPIN_HOST} carries the client's address ${client} (client, loopback: ${trusted_rows})"
    [ "${trusted_rows##* }" = 0 ] || fail "access-log rows of ${L4V_HAIRPIN_HOST} carry loopback: the PROXY header was not read (client, loopback: ${trusted_rows})"
    login=$(l4v_ssh "$node_ip" "$L4V_HAIRPIN_PORT" || true)
    [ "$login" = l4v-ssh-ok ] || fail "the SSH login through ${L4V_HAIRPIN_PORT} failed (did OpenSSH get a PROXY header?): ${login}"
    rows=$(l4v_rows "$id" 2)
    [ "$(l4v_count_rows "$rows" '.p == "tls" and .b == "127.0.0.1:'"${L4V_HTTPS_PORT}"'"')" -ge 1 ] \
        && [ "$(l4v_count_rows "$rows" '.p == "ssh" and .b == $b' --arg b "${ssh_ip}:22")" -ge 1 ] \
        || fail "the 443 stream's rows do not show tls to the hairpin and ssh to ${ssh_ip}:22: ${rows}"

    # AC #3: the same node without loopback in its trust list.
    l4v_settings '{"proxy_protocol_https":"optional","proxy_protocol_trusted_cidrs":["192.0.2.10/32"]}' \
        || fail "the HTTPS PROXY settings without loopback were refused"
    second=$(l4s_create_stream "{\"name\":\"l4v-iv2-untrusted\",\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"port_first\":${L4V_UNTRUSTED_PORT},${rules}}") \
        || fail "the second hairpin stream was refused by the API: ${second}"
    failed=$(l4s_wait_bind "$second" failed 10) || fail "the hairpin stream bound although loopback is not trusted: ${failed}"
    case "$failed" in *'"kind":"hairpin_untrusted"'*) ;; *) fail "the hairpin stream failed with another kind: ${failed}" ;; esac
    refused_code=$(l4v_https "$node_ip" 000 20)
    [ "$refused_code" = 000 ] || fail "HTTPS through ${L4V_HAIRPIN_PORT} still answered ${refused_code} with loopback untrusted"
    # Every worker has the new settings, and the rows of the requests
    # served before have reached the API, before the baseline.
    sleep 3
    access=$(l4v_access_rows "$client")
    for i in 1 2 3; do
        code=$(l4v_https "$node_ip" 000 1)
        [ "$code" = 000 ] || fail "an HTTPS request through ${L4V_HAIRPIN_PORT} answered ${code} with loopback untrusted"
    done
    sleep 3
    access_after=$(l4v_access_rows "$client")
    [ "$access_after" = "$access" ] || fail "requests reached the HTTPS listener through the untrusted hairpin: rows ${access} then ${access_after}"
    nhb=$(l4s_wait_reason "$id" no_healthy_backend 4)
    [ "$nhb" -ge 4 ] || fail "${nhb} connection(s) of the 443 stream ended no_healthy_backend, not the 4 refused"
    login_after=$(l4v_ssh "$node_ip" "$L4V_HAIRPIN_PORT" || true)
    [ "$login_after" = l4v-ssh-ok ] || fail "SSH through ${L4V_HAIRPIN_PORT} failed once the hairpin was untrusted: ${login_after}"
    pass "loopback trusted: HTTPS via ${L4V_HAIRPIN_PORT} answered ${served} through 127.0.0.1:${L4V_HTTPS_PORT} with the stream's proxy_protocol_send off, access-log rows (client ${client}, loopback) ${trusted_rows}; SSH via ${L4V_HAIRPIN_PORT} to stock OpenSSH ${login}, rows tls to the hairpin and ssh to ${ssh_ip}:22; loopback untrusted: second hairpin stream failed hairpin_untrusted, HTTPS via ${L4V_HAIRPIN_PORT} answered 000 and added no row (${access} then ${access_after}), ${nhb} no_healthy_backend, SSH still ${login_after}"
}

# ---- IV3 -------------------------------------------------------------

# IV3: a detect stream with only a `postgresql` rule. psql opening with
# an SSLRequest (sslmode=require) and psql opening with a plain
# StartupMessage (sslmode=disable) each reach pg-ssl, with and without
# SSL, both logged `postgresql`. A PostgreSQL 17 direct-SSL client, a
# ClientHello, finds no rule here and is refused `no_match`: IV4's path
# cannot stand in for this one.
scenario_12_15_iv3_pg_sslrequest_and_startup() {
    local node_ip pg_ip pg id ssl plain direct counted rows
    node_ip=$(l4s_ip l4-node)
    pg_ip=$(l4s_ip pg-ssl)
    trap 'l4s_cleanup_streams l4v-iv3-' EXIT
    l4s_cleanup_streams l4v-iv3-
    pg=$(l4s_backend "${pg_ip}:5432" nocheck) || fail "backend: ${pg}"
    trap 'l4s_cleanup_streams l4v-iv3-; l4s_delete_backend '"$pg" EXIT
    id=$(l4s_create_stream "{\"name\":\"l4v-iv3-pg\",\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"port_first\":${L4V_IV3_PORT},\"tls_mode\":\"detect\",\"match_rules\":[
        {\"name\":\"pg\",\"matcher\":{\"kind\":\"postgresql\"},\"backend_ids\":[\"${pg}\"]}]}") \
        || fail "detect stream create refused: ${id}"
    l4s_wait_bind "$id" bound 5 >/dev/null || fail "the detect stream did not bind"
    local conn="host=l4-node hostaddr=${node_ip} port=${L4V_IV3_PORT} dbname=postgres gssencmode=disable"
    ssl=$(l4v_psql "${conn} sslmode=require sslnegotiation=postgres")
    plain=$(l4v_psql "${conn} sslmode=disable")
    direct=$(l4v_psql "${conn} sslmode=require sslnegotiation=direct")
    [ "$ssl" = "${pg_ip} ssl=true" ] || fail "the SSLRequest client did not reach pg-ssl over SSL: ${ssl}"
    [ "$plain" = "${pg_ip} ssl=false" ] || fail "the StartupMessage client did not reach pg-ssl in clear: ${plain}"
    case "$direct" in "${pg_ip} "*) fail "a direct-SSL client reached pg-ssl through the postgresql matcher: ${direct}" ;; esac
    counted=$(l4s_wait_reason "$id" no_match 1)
    [ "$counted" -ge 1 ] || fail "the direct-SSL client was not refused no_match (${direct})"
    rows=$(l4v_rows "$id" 3)
    [ "$(l4v_count_rows "$rows" '.p == "postgresql" and .b == $b' --arg b "${pg_ip}:5432")" -ge 2 ] \
        || fail "fewer than two postgresql rows to ${pg_ip}:5432: ${rows}"
    pass "postgresql rule only: SSLRequest client ${ssl}, StartupMessage client ${plain}, both logged postgresql to ${pg_ip}:5432; direct SSL refused no_match (${counted} counted)"
}

# ---- IV4 -------------------------------------------------------------

# IV4: PostgreSQL 17 direct SSL by host name. psql names
# pg.l4v.test (host) and connects to the node's address (hostaddr), so its
# ClientHello carries that SNI and ALPN `postgresql`; a detect stream
# whose only rule is `tls` on that name and that ALPN routes it to pg-ssl
# over SSL, logged `tls` (the `tls` matcher, not `no_sni`). The same
# client opening with an SSLRequest finds no rule and is refused, and so
# are a ClientHello naming pg.l4v.test with another ALPN and a direct-SSL
# client by address, which sends no SNI.
scenario_12_15_iv4_pg17_direct_ssl_by_sni_alpn() {
    local node_ip pg_ip pg id direct request by_address other counted rows row
    node_ip=$(l4s_ip l4-node)
    pg_ip=$(l4s_ip pg-ssl)
    trap 'l4s_cleanup_streams l4v-iv4-' EXIT
    l4s_cleanup_streams l4v-iv4-
    pg=$(l4s_backend "${pg_ip}:5432" nocheck) || fail "backend: ${pg}"
    trap 'l4s_cleanup_streams l4v-iv4-; l4s_delete_backend '"$pg" EXIT
    id=$(l4s_create_stream "{\"name\":\"l4v-iv4-direct\",\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"port_first\":${L4V_IV4_PORT},\"tls_mode\":\"detect\",\"match_rules\":[
        {\"name\":\"pg-direct\",\"matcher\":{\"kind\":\"tls\",\"server_names\":[\"${L4V_PG_NAME}\"],\"alpn\":[\"postgresql\"]},\"backend_ids\":[\"${pg}\"]}]}") \
        || fail "detect stream create refused: ${id}"
    l4s_wait_bind "$id" bound 5 >/dev/null || fail "the detect stream did not bind"
    direct=$(l4v_psql "host=${L4V_PG_NAME} hostaddr=${node_ip} port=${L4V_IV4_PORT} dbname=postgres gssencmode=disable sslmode=require sslnegotiation=direct")
    [ "$direct" = "${pg_ip} ssl=true" ] || fail "the direct-SSL client by host name did not reach pg-ssl over SSL: ${direct}"
    request=$(l4v_psql "host=${L4V_PG_NAME} hostaddr=${node_ip} port=${L4V_IV4_PORT} dbname=postgres gssencmode=disable sslmode=require sslnegotiation=postgres")
    case "$request" in "${pg_ip} "*) fail "an SSLRequest client reached pg-ssl through the tls rule: ${request}" ;; esac
    by_address=$(l4v_psql "host=${node_ip} port=${L4V_IV4_PORT} dbname=postgres gssencmode=disable sslmode=require sslnegotiation=direct")
    case "$by_address" in "${pg_ip} "*) fail "a direct-SSL client by address (no SNI) reached pg-ssl: ${by_address}" ;; esac
    other=$(l4v_hello "$node_ip" "$L4V_IV4_PORT" "$L4V_PG_NAME" http/1.1)
    case "$other" in closed*) ;; *) fail "a ClientHello naming ${L4V_PG_NAME} with ALPN http/1.1 was not closed: ${other}" ;; esac
    counted=$(l4s_wait_reason "$id" no_match 3)
    [ "$counted" -ge 3 ] || fail "${counted} no_match counted, not the 3 refused clients"
    rows=$(l4v_rows "$id" 4)
    row=$(l4s_jq "$rows" -c --arg b "${pg_ip}:5432" '[.[] | select(.p == "tls" and .b == $b)][0] // empty')
    [ -n "$row" ] || fail "no log row with detected_protocol tls and backend ${pg_ip}:5432: ${rows}"
    pass "direct SSL by host name (SNI ${L4V_PG_NAME}, ALPN postgresql) through the tls rule: ${direct}, row ${row}; refused no_match: SSLRequest client, direct SSL by address (no SNI), ALPN http/1.1 (${counted} counted)"
}

# ---- AC #4 and the silent-client rows ------------------------------------

# AC #4: a detect stream behind a source allowlist (the client's address)
# with `silent_client { after_ms: 1000 }` to smtp-banner and an `http1`
# rule to tcp-backend-1. A client that sends nothing gets the server's
# 220 banner, no sooner than after_ms and before the read deadline; the
# silent counter moves and the row reads `silent_client` with the banner
# server as backend. A client that sends an HTTP request on the same port
# is detected `http1`, never taken for silent.
scenario_12_15_ac4_silent_client_to_smtp_banner() {
    local client node_ip smtp_ip web_ip smtp web id silent ms counter http rows
    client=$(l4s_client_ip)
    node_ip=$(l4s_ip l4-node)
    smtp_ip=$(l4s_ip smtp-banner)
    web_ip=$(l4s_ip tcp-backend-1)
    trap 'l4s_cleanup_streams l4v-silent-' EXIT
    l4s_cleanup_streams l4v-silent-
    smtp=$(l4s_backend "${smtp_ip}:2525" nocheck) || fail "backend: ${smtp}"
    web=$(l4s_backend "${web_ip}:9000" nocheck) || fail "backend: ${web}"
    trap 'l4s_cleanup_streams l4v-silent-; l4s_delete_backend '"$smtp"'; l4s_delete_backend '"$web" EXIT
    id=$(l4s_create_stream "{\"name\":\"l4v-silent-smtp\",\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"port_first\":${L4V_SILENT_PORT},\"tls_mode\":\"detect\",\"source_allow_cidrs\":[\"${client}/32\"],\"match_rules\":[
        {\"name\":\"smtp\",\"matcher\":{\"kind\":\"silent_client\",\"after_ms\":${L4V_SILENT_AFTER_MS}},\"backend_ids\":[\"${smtp}\"]},
        {\"name\":\"web\",\"matcher\":{\"kind\":\"http1\"},\"backend_ids\":[\"${web}\"]}]}") \
        || fail "silent-client stream behind an allowlist refused: ${id}"
    l4s_wait_bind "$id" bound 5 >/dev/null || fail "the silent-client stream did not bind"
    silent=$(l4v_client probe "$node_ip" "$L4V_SILENT_PORT" - 8)
    case "$silent" in "data:220_example.com_ESMTP ms="*) ;; *) fail "the silent client did not get the SMTP banner: ${silent}" ;; esac
    ms=$(l4v_ms "$silent")
    [ "$ms" -ge "$L4V_SILENT_AFTER_MS" ] && [ "$ms" -lt "$L4V_DEFAULT_DEADLINE_MS" ] \
        || fail "the banner came ${ms} ms after connect, outside [${L4V_SILENT_AFTER_MS}, ${L4V_DEFAULT_DEADLINE_MS})"
    http=$(l4v_client exchange "$node_ip" "$L4V_SILENT_PORT" http1)
    [ "$http" = "name=tcp-backend-1 status=200" ] || fail "an HTTP client on the silent stream was not routed by http1: ${http}"
    counter=$(l4v_wait_silent_counter "$id" 1)
    [ "$counter" -ge 1 ] || fail "lorica_stream_silent_client_matched_total did not move"
    rows=$(l4v_rows "$id" 2)
    [ "$(l4v_count_rows "$rows" '.p == "silent_client" and .b == $b' --arg b "${smtp_ip}:2525")" -ge 1 ] \
        || fail "no log row with detected_protocol silent_client and backend ${smtp_ip}:2525: ${rows}"
    [ "$(l4v_count_rows "$rows" '.p == "http1" and .b == $b' --arg b "${web_ip}:9000")" -ge 1 ] \
        || fail "no log row with detected_protocol http1 and backend ${web_ip}:9000: ${rows}"
    pass "allowlisted silent client: SMTP banner after ${ms} ms (after_ms ${L4V_SILENT_AFTER_MS}, deadline ${L4V_DEFAULT_DEADLINE_MS}), lorica_stream_silent_client_matched_total ${counter}, row silent_client to ${smtp_ip}:2525; HTTP client on the same port ${http}, row http1"
}

# ---- The detection deadline ------------------------------------------------

# The slow-client and silent-without-rule rows: a detect stream with an
# `ssh` rule and a 2 s read deadline. A client that sends nothing and
# one that sends `SS` (an SSH prefix, still undecided) are both closed at
# the deadline and end `detection_timeout`.
scenario_12_15_x_detection_timeouts() {
    local node_ip client_echo id silent slow ended
    node_ip=$(l4s_ip l4-node)
    trap 'l4s_cleanup_streams l4v-deadline-' EXIT
    l4s_cleanup_streams l4v-deadline-
    l4s_echo_backends
    client_echo=$(l4s_backend "$(l4s_client_ip):${L4S_TCP_ECHO_PORT}" nocheck) || fail "backend: ${client_echo}"
    trap 'l4s_cleanup_streams l4v-deadline-; l4s_delete_backend '"$client_echo" EXIT
    id=$(l4s_create_stream "{\"name\":\"l4v-deadline-ssh\",\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"port_first\":${L4V_TIMEOUT_PORT},\"tls_mode\":\"detect\",\"clienthello_timeout_ms\":${L4V_TIMEOUT_MS},\"match_rules\":[
        {\"name\":\"ssh\",\"matcher\":{\"kind\":\"ssh\"},\"backend_ids\":[\"${client_echo}\"]}]}") \
        || fail "detect stream create refused: ${id}"
    l4s_wait_bind "$id" bound 5 >/dev/null || fail "the detect stream did not bind"
    silent=$(l4v_client probe "$node_ip" "$L4V_TIMEOUT_PORT" - 8)
    slow=$(l4v_client probe "$node_ip" "$L4V_TIMEOUT_PORT" ss 8)
    for line in "$silent" "$slow"; do
        case "$line" in closed\ *) ;; *) fail "a client still undecided was not closed: ${line}" ;; esac
        [ "$(l4v_ms "$line")" -ge $(( L4V_TIMEOUT_MS - 100 )) ] && [ "$(l4v_ms "$line")" -lt $(( L4V_TIMEOUT_MS + 1500 )) ] \
            || fail "a client still undecided was closed off the ${L4V_TIMEOUT_MS} ms deadline: ${line}"
    done
    ended=$(l4s_wait_reason "$id" detection_timeout 2)
    [ "$ended" -ge 2 ] || fail "${ended} connection(s) ended detection_timeout, not 2"
    pass "read deadline ${L4V_TIMEOUT_MS} ms: silent client without a silent rule ${silent}, slow client sending SS ${slow}, ${ended} detection_timeout"
}

# ---- HTTP/1.x, HTTP/2, RDP and OpenVPN ------------------------------------

# The HTTP/1.x, HTTP/2, RDP and OpenVPN rows: one detect stream with a
# rule of each kind, each to a tcp_backend.py of its own. An HTTP/1.1
# request is answered by its backend; the HTTP/2 preface, an RDP
# connection request and an OpenVPN hard reset each reach theirs, which
# echoes the bytes back exactly as the client sent them (forwarded as
# bytes, read bytes replayed).
scenario_12_15_x_http_rdp_openvpn_as_bytes() {
    local node_ip b1 b2 b3 b4 id h1 h2 rdp ovpn rows
    node_ip=$(l4s_ip l4-node)
    trap 'l4s_cleanup_streams l4v-bytes-' EXIT
    l4s_cleanup_streams l4v-bytes-
    b1=$(l4s_backend "$(l4s_ip tcp-backend-1):9000" nocheck) || fail "backend: ${b1}"
    b2=$(l4s_backend "$(l4s_ip tcp-backend-2):9000" nocheck) || fail "backend: ${b2}"
    b3=$(l4s_backend "$(l4s_ip tcp-backend-3):9000" nocheck) || fail "backend: ${b3}"
    b4=$(l4s_backend "$(l4s_ip tcp-backend-range):7300" nocheck) || fail "backend: ${b4}"
    trap 'l4s_cleanup_streams l4v-bytes-; for b in '"$b1 $b2 $b3 $b4"'; do l4s_delete_backend "$b"; done' EXIT
    id=$(l4s_create_stream "{\"name\":\"l4v-bytes-kinds\",\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"port_first\":${L4V_BYTES_PORT},\"tls_mode\":\"detect\",\"match_rules\":[
        {\"name\":\"h1\",\"matcher\":{\"kind\":\"http1\"},\"backend_ids\":[\"${b1}\"]},
        {\"name\":\"h2\",\"matcher\":{\"kind\":\"http2\"},\"backend_ids\":[\"${b2}\"]},
        {\"name\":\"rdp\",\"matcher\":{\"kind\":\"rdp\"},\"backend_ids\":[\"${b3}\"]},
        {\"name\":\"ovpn\",\"matcher\":{\"kind\":\"openvpn\"},\"backend_ids\":[\"${b4}\"]}]}") \
        || fail "detect stream create refused: ${id}"
    l4s_wait_bind "$id" bound 5 >/dev/null || fail "the detect stream did not bind"
    h1=$(l4v_client exchange "$node_ip" "$L4V_BYTES_PORT" http1)
    h2=$(l4v_client exchange "$node_ip" "$L4V_BYTES_PORT" http2)
    rdp=$(l4v_client exchange "$node_ip" "$L4V_BYTES_PORT" rdp)
    ovpn=$(l4v_client exchange "$node_ip" "$L4V_BYTES_PORT" openvpn)
    [ "$h1" = "name=tcp-backend-1 status=200" ] || fail "the HTTP/1.1 request: ${h1}"
    [ "$h2" = "name=tcp-backend-2 echo=same" ] || fail "the HTTP/2 preface: ${h2}"
    [ "$rdp" = "name=tcp-backend-3 echo=same" ] || fail "the RDP connection request: ${rdp}"
    [ "$ovpn" = "name=tcp-backend-range echo=same" ] || fail "the OpenVPN hard reset: ${ovpn}"
    rows=$(l4v_rows "$id" 4)
    [ "$(l4s_jq "$rows" -r '[.[].p] | sort | join(",")')" = "http1,http2,openvpn,rdp" ] \
        || fail "the rows do not read one of each detected protocol: ${rows}"
    pass "http1 ${h1}; http2 preface ${h2}; RDP X.224 CR ${rdp}; OpenVPN hard reset v2 ${ovpn}; rows http1, http2, openvpn, rdp"
}

# ---- The refusal rows of the I/O matrix -------------------------------------

# Refused 422, each naming the stream: a silent_client rule beside an
# `ssh` rule, a silent_client rule with neither allowlist nor
# acknowledgement, an acknowledgement without the rule, an `ssh` rule on
# a passthrough stream, two `ssh` rules, an after_ms at the read
# deadline; refused 409 `stream_local_backend`: loopback on the HTTPS
# port from a stream with `source_addresses` or `transparent` (a hairpin
# leaves from the node's own loopback), and from a stream whose backend
# has checks on with no check port (probes carry no PROXY header, so a
# backend probed on the HTTPS port is no hairpin). Accepted: the
# acknowledged silent client, and the hairpin with its checks off, which
# this node's HTTPS listener (PROXY off) does not trust, so it fails its
# bind `hairpin_untrusted`.
scenario_12_15_x_validation_refusals() {
    local client node_ip b1 b2 loop probed silent_ssh unack ack_only on_passthrough twice at_deadline \
        from_source from_transparent probed_https ok_silent ok_hairpin failed left
    client=$(l4s_client_ip)
    node_ip=$(l4s_ip l4-node)
    trap 'l4s_cleanup_streams l4v-rf-' EXIT
    l4s_cleanup_streams l4v-rf-
    b1=$(l4s_backend "${client}:${L4S_TCP_ECHO_PORT}" nocheck) || fail "backend: ${b1}"
    b2=$(l4s_backend "${client}:${L4S_HTTP_PORT}" nocheck) || fail "backend: ${b2}"
    loop=$(l4s_backend "127.0.0.1:${L4V_HTTPS_PORT}" nocheck) || fail "backend: ${loop}"
    probed=$(l4s_backend "127.0.0.1:${L4V_HTTPS_PORT}") || fail "backend: ${probed}"
    trap 'l4s_cleanup_streams l4v-rf-; for b in '"$b1 $b2 $loop $probed"'; do l4s_delete_backend "$b"; done' EXIT
    local head="\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"port_first\":${L4V_RF_PORT},\"tls_mode\":\"detect\""
    local silent="{\"name\":\"quiet\",\"matcher\":{\"kind\":\"silent_client\"},\"backend_ids\":[\"${b1}\"]}"
    local ssh="{\"name\":\"ssh\",\"matcher\":{\"kind\":\"ssh\"},\"backend_ids\":[\"${b2}\"]}"
    silent_ssh=$(l4v_try POST /api/v1/streams "{\"name\":\"l4v-rf-silent-ssh\",${head},\"source_allow_cidrs\":[\"${client}/32\"],\"match_rules\":[${silent},${ssh}]}")
    unack=$(l4v_try POST /api/v1/streams "{\"name\":\"l4v-rf-unack\",${head},\"match_rules\":[${silent}]}")
    ack_only=$(l4v_try POST /api/v1/streams "{\"name\":\"l4v-rf-ack-only\",${head},\"silent_client_acknowledged\":true,\"match_rules\":[${ssh}]}")
    on_passthrough=$(l4v_try POST /api/v1/streams "{\"name\":\"l4v-rf-passthrough\",\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"port_first\":${L4V_RF_PORT},\"tls_mode\":\"passthrough\",\"match_rules\":[${ssh}]}")
    twice=$(l4v_try POST /api/v1/streams "{\"name\":\"l4v-rf-twice\",${head},\"match_rules\":[${ssh},{\"name\":\"ssh-2\",\"matcher\":{\"kind\":\"ssh\"},\"backend_ids\":[\"${b1}\"]}]}")
    at_deadline=$(l4v_try POST /api/v1/streams "{\"name\":\"l4v-rf-deadline\",${head},\"silent_client_acknowledged\":true,\"match_rules\":[{\"name\":\"quiet\",\"matcher\":{\"kind\":\"silent_client\",\"after_ms\":${L4V_DEFAULT_DEADLINE_MS}},\"backend_ids\":[\"${b1}\"]}]}")
    local hairpin_rule="{\"name\":\"https\",\"matcher\":{\"kind\":\"tls\",\"server_names\":[\"l4v-rf.test\"]},\"backend_ids\":[\"${loop}\"]}"
    local hairpin_head="\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"port_first\":${L4V_RF_HAIRPIN_PORT},\"tls_mode\":\"detect\",\"allow_local_backend\":true"
    from_source=$(l4v_try POST /api/v1/streams "{\"name\":\"l4v-rf-from-source\",${hairpin_head},\"source_addresses\":[\"${node_ip}\"],\"match_rules\":[${hairpin_rule}]}")
    from_transparent=$(l4v_try POST /api/v1/streams "{\"name\":\"l4v-rf-transparent\",${hairpin_head},\"transparent\":true,\"match_rules\":[${hairpin_rule}]}")
    probed_https=$(l4v_try POST /api/v1/streams "{\"name\":\"l4v-rf-probed\",${hairpin_head},\"match_rules\":[{\"name\":\"https\",\"matcher\":{\"kind\":\"tls\",\"server_names\":[\"l4v-rf.test\"]},\"backend_ids\":[\"${probed}\"]}]}")
    ok_silent=$(l4v_try POST /api/v1/streams "{\"name\":\"l4v-rf-acknowledged\",${head},\"silent_client_acknowledged\":true,\"match_rules\":[${silent}]}")
    ok_hairpin=$(l4v_try POST /api/v1/streams "{\"name\":\"l4v-rf-hairpin\",${hairpin_head},\"match_rules\":[${hairpin_rule}]}")
    left=$(l4s_client_script 'api GET /api/v1/streams | jq -r "[.data.streams[] | select(.name | startswith(\"l4v-rf-\")) | .name] | sort | join(\",\")"' | tr -d '\r')

    case "$silent_ssh" in 422\ *l4v-rf-silent-ssh*"silent_client rule"*"beside the ssh rule"*) ;; *) fail "silent_client beside ssh was not refused 422 naming the stream: ${silent_ssh}" ;; esac
    case "$unack" in 422\ *l4v-rf-unack*silent_client_acknowledged*) ;; *) fail "an unacknowledged silent_client without an allowlist was not refused 422: ${unack}" ;; esac
    case "$ack_only" in 422\ *l4v-rf-ack-only*silent_client_acknowledged*) ;; *) fail "silent_client_acknowledged without the rule was not refused 422: ${ack_only}" ;; esac
    case "$on_passthrough" in 422\ *l4v-rf-passthrough*"ssh matcher"*"tls_mode detect"*) ;; *) fail "an ssh rule on a passthrough stream was not refused 422: ${on_passthrough}" ;; esac
    case "$twice" in 422\ *l4v-rf-twice*"both ssh rules"*) ;; *) fail "two ssh rules were not refused 422: ${twice}" ;; esac
    case "$at_deadline" in 422\ *l4v-rf-deadline*after_ms*) ;; *) fail "after_ms at the read deadline was not refused 422: ${at_deadline}" ;; esac
    case "$from_source" in 409\ *stream_local_backend*) ;; *) fail "the hairpin with source_addresses was not refused 409 stream_local_backend: ${from_source}" ;; esac
    case "$from_transparent" in 409\ *stream_local_backend*) ;; *) fail "the transparent hairpin was not refused 409 stream_local_backend: ${from_transparent}" ;; esac
    case "$probed_https" in 409\ *stream_local_backend*) ;; *) fail "the hairpin backend probed on the HTTPS port was not refused 409 stream_local_backend: ${probed_https}" ;; esac
    case "$ok_silent" in 2xx\ *) ;; *) fail "the acknowledged silent client was refused: ${ok_silent}" ;; esac
    case "$ok_hairpin" in 2xx\ *) ;; *) fail "the hairpin with its checks off was refused: ${ok_hairpin}" ;; esac
    [ "$left" = "l4v-rf-acknowledged,l4v-rf-hairpin" ] || fail "the streams left after the refusals are '${left}'"
    failed=$(l4s_wait_bind "$(l4s_jq "${ok_hairpin#2xx }" -r .data.id)" failed 10) \
        || fail "the hairpin stream bound on a node whose HTTPS listener trusts no loopback: ${failed}"
    case "$failed" in *'"kind":"hairpin_untrusted"'*) ;; *) fail "the hairpin stream failed with another kind: ${failed}" ;; esac
    pass "refused 422: silent_client beside ssh (${silent_ssh:4:160}), unacknowledged silent_client, acknowledgement without the rule, ssh on passthrough, two ssh rules, after_ms at the deadline; refused 409: hairpin with source_addresses (${from_source:4:120}), transparent hairpin, hairpin backend probed on the HTTPS port; accepted: acknowledged silent client, hairpin with checks off, failed hairpin_untrusted on a node with HTTPS PROXY off; streams left ${left}"
}
