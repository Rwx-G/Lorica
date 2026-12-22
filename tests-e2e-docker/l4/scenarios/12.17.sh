# shellcheck shell=bash
# Story 12.17 scenario (Lot 5) in the `streams` profile: IV1, the nginx
# stream import applied end to end. Sourced by l4/run-l4.sh; see that
# file for the scenario contract. Its own helpers are `l4w_*`; the
# shared `l4s_*` helpers are l4/lib.sh's.
#
# test-runner/l4/nginx-stream-reference.conf is the reference nginx
# configuration; nginx-stream-reference.json beside it is the importer's
# output on it, the create bodies the wizard sends in the order it sends
# them, which the dashboard's Vitest suite holds equal to the importer
# (src/components/nginx-wizard/nginx-stream-reference.test.ts). This
# scenario applies that file as it stands, never a copy of it: every
# documentation address replaced by the service it stands for, every
# backend placeholder by the id its create answered.
#
# Backends: Lot C's `tcp-backend-1` to `3` and `tcp-backend-proxy`
# (identity line, then echo; the proxy one reports the PROXY source),
# `tls-raw-1` and `tls-raw-2` (answer the SHA-256 of the ClientHello)
# and `coredns` on `l4-dns` (the iv2.test zone), which only the worker
# node reaches: hence `streams` alone.

# The documentation addresses of the reference configuration and what
# each stands for: a service (its port kept), `dns` (CoreDNS on
# l4-dns), or `client` (the client's own address, as a /32). An address
# of the fixture missing here fails the scenario before anything is
# created.
L4W_ADDRESSES="192.0.2.11:9000=tcp-backend-1 192.0.2.12:9000=tcp-backend-2 192.0.2.13:9000=tcp-backend-3 192.0.2.21:9443=tls-raw-1 192.0.2.22:9443=tls-raw-2 192.0.2.30:9000=tcp-backend-proxy 192.0.2.53:53=dns 198.51.100.0/24=client"
L4W_FIXTURE=/tests/l4/nginx-stream-reference.json

# Runs in the client: <address map JSON>. Substitutes the fixture's
# addresses, refuses one left unmapped, creates the backends then the
# streams, as runStreamImport does, and prints `backend <id>` per
# backend as soon as it exists (so the caller can delete it whatever
# happens next), then `stream <port_first> <id>` per stream. A create
# answered with anything but an id stops it with the status, the answer
# and the body sent, on stderr. Substitution and both checks visit
# object keys as well as strings: a link cap is keyed by its backend.
L4W_APPLY_SCRIPT='
fixture=$1 addresses=$2
defs="def subst(\$m): walk(if type == \"object\" then with_entries(.key |= (\$m[.] // .)) elif type == \"string\" then (\$m[.] // .) else . end); def texts: .. | if type == \"object\" then keys[] elif type == \"string\" then . else empty end;"
create() {
    local out status answer id
    out=$(api_try POST "$1" "$2")
    status=$(printf "%s\n" "$out" | head -n 1)
    answer=$(printf "%s\n" "$out" | tail -n +2)
    id=$(printf "%s" "$answer" | jq -r ".data.id // empty" 2>/dev/null || true)
    if [ "$status" != 2xx ] || [ -z "$id" ]; then
        echo "POST $1 answered ${status}: ${answer} (sent ${2})" >&2
        exit 1
    fi
    printf "%s" "$id"
}
doc=$(jq --argjson m "$addresses" "$defs subst(\$m)" "$fixture")
left=$(printf "%s" "$doc" | jq -r "$defs [texts | select(test(\"^(192\\\\.0\\\\.2\\\\.|198\\\\.51\\\\.100\\\\.)\"))] | unique | join(\" \")")
if [ -n "$left" ]; then
    echo "the fixture holds addresses the scenario does not map: $left" >&2
    exit 1
fi
ids="{}"
count=$(printf "%s" "$doc" | jq ".backends | length")
for i in $(seq 0 $((count - 1))); do
    ref=$(printf "%s" "$doc" | jq -r ".backends[$i].ref")
    body=$(printf "%s" "$doc" | jq -c ".backends[$i].body")
    id=$(create /api/v1/backends "$body")
    echo "backend $id"
    ids=$(printf "%s" "$ids" | jq -c --arg r "$ref" --arg id "$id" ". + {(\$r): \$id}")
done
count=$(printf "%s" "$doc" | jq ".streams | length")
for i in $(seq 0 $((count - 1))); do
    body=$(printf "%s" "$doc" | jq -c --argjson m "$ids" "$defs .streams[$i].body | subst(\$m)")
    unresolved=$(printf "%s" "$body" | jq -r "$defs [texts | select(startswith(\"<BACKEND:\"))] | join(\" \")")
    if [ -n "$unresolved" ]; then
        echo "a stream links a backend the fixture does not create: $unresolved" >&2
        exit 1
    fi
    id=$(create /api/v1/streams "$body")
    echo "stream $(printf "%s" "$body" | jq -r .port_first) $id"
done
'

# The source outside the reference's client network: a container on
# `l4` that is not the client, so the UDP stream's allowlist and the
# PROXY stream's trusted peers both leave it out.
L4W_OUTSIDER=tcp-backend-3

# The client side of the traffic, run in the client or the outsider:
# `tally <port> <n>` opens <n> connections one after the other and
# prints the count per backend name, `name=count ...` (read with
# l4s_count); `proxied <port> <source>` sends a PROXY v1 header carrying
# <source>, then a line, and prints the line answered, or `closed`;
# `dns <port> <name>` sends one A query over UDP and prints the first
# address answered, or `none`.
L4W_CLIENT='import socket, struct, sys
from collections import Counter

HOST = "l4-node"

def read_line(s):
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = s.recv(1)
        if not chunk:
            return None
        buf += chunk
    return buf.decode().strip()

def ident(port, header=b""):
    try:
        with socket.create_connection((HOST, port), timeout=10) as s:
            s.sendall(header + b"hello\n")
            return read_line(s) or "closed"
    except OSError as e:
        return f"error {type(e).__name__}"

def name_of(line):
    for field in line.split():
        if field.startswith("name="):
            return field[5:]
    return line

def dns(port, name):
    query = struct.pack("!HHHHHH", 0x4c34, 0x0100, 1, 0, 0, 0)
    query += b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\x00"
    query += struct.pack("!HH", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(5)
        s.connect((socket.gethostbyname(HOST), port))
        s.send(query)
        try:
            answer = s.recv(4096)
        except OSError:
            return "none"
    if struct.unpack("!H", answer[6:8])[0] == 0:
        return "none"
    at = len(query)
    at += 2 if answer[at] & 0xC0 == 0xC0 else answer.index(b"\x00", at) + 1 - at
    kind, _, _, size = struct.unpack("!HHIH", answer[at:at + 10])
    rdata = answer[at + 10:at + 10 + size]
    return socket.inet_ntoa(rdata) if kind == 1 and size == 4 else "none"

cmd, args = sys.argv[1], sys.argv[2:]
if cmd == "tally":
    tally = Counter(name_of(ident(int(args[0]))) for _ in range(int(args[1])))
    print(" ".join(f"{name}={n}" for name, n in sorted(tally.items())))
elif cmd == "proxied":
    print(ident(int(args[0]), f"PROXY TCP4 {args[1]} 192.0.2.1 40000 {args[0]}\r\n".encode()))
elif cmd == "dns":
    print(dns(int(args[0]), args[1]))
'

l4w_client() {
    l4_client python3 -c "$L4W_CLIENT" "$@" | tr -d '\r'
}

l4w_outsider() {
    l4_compose exec -T "$L4W_OUTSIDER" python3 -c "$L4W_CLIENT" "$@" | tr -d '\r'
}

l4w_hello() {
    l4_client python3 /tests/l4/tls_backend.py hello --host l4-node --port "$1" --sni "$2" | tr -d '\r'
}

# What a stream of the import answered on <port>, from the apply output.
l4w_stream_id() {
    awk -v p="$2" '$1 == "stream" && $2 == p { print $3 }' "$1"
}

l4w_cleanup() {
    l4s_cleanup_streams nginxref_
    if [ -f "$1" ]; then
        awk '$1 == "backend" { print $2 }' "$1" | while read -r id; do
            l4s_delete_backend "$id"
        done
    fi
}

# IV1: the reference configuration's import, applied through the API in
# the wizard's order, binds every stream and carries traffic on each:
# round robin over three backends weighted 3, 1 and 1 (one smooth
# weighted round robin per stream in each worker, so 100 sequential
# connections land 60, 20 and 20 within a few per worker); a DNS query
# answered through the UDP stream that admits the client's network only,
# and left unanswered from the outsider, counted `source_denied`;
# one.nginxref.test passed through to tls-raw-1 and two.nginxref.test to
# tls-raw-2, each ClientHello byte for byte, and an unmapped name closed
# and counted `no_match`; a PROXY v1 header from the trusted client
# relayed to tcp-backend-proxy as the source it carried, and the same
# header from the outsider closed with nothing answered, counted
# `proxy_header_invalid`.
scenario_12_17_iv1_nginx_reference_import() {
    local applied client outsider map pair doc service address id port tally t1 t2 t3 answer denied_answer denied one two three counted proxied untrusted invalid
    applied="${L4_RESULTS}-l4w-applied"
    # Expanded now: the trap runs once the function, and its locals, are gone.
    trap "l4w_cleanup '${applied}'" EXIT
    l4w_cleanup "$applied"
    : > "$applied"
    client=$(l4s_client_ip)
    outsider=$(l4s_ip "$L4W_OUTSIDER")
    [ -n "$outsider" ] && [ "$outsider" != "$client" ] || fail "the outsider ${L4W_OUTSIDER} has no address of its own: '${outsider}', client ${client}"
    map="{"
    for pair in $L4W_ADDRESSES; do
        doc=${pair%%=*}
        service=${pair#*=}
        case "$service" in
            dns) address="${L4_DNS_IP}:${doc##*:}" ;;
            client) address="${client}/32" ;;
            *) address="$(l4s_ip "$service"):${doc##*:}" ;;
        esac
        map="${map}\"${doc}\":\"${address}\","
    done
    map="${map%,}}"
    l4s_client_script "$L4W_APPLY_SCRIPT" "$L4W_FIXTURE" "$map" > "$applied" 2>&1 \
        || fail "the fixture did not apply: $(tail -n 3 "$applied" | tr '\n' ' ')"
    while read -r _ port id; do
        l4s_wait_bind "$id" bound 5 >/dev/null || fail "the imported stream on ${port} did not bind"
    done < <(grep '^stream ' "$applied")
    for port in 7761 7762 7763 7764; do
        [ -n "$(l4w_stream_id "$applied" "$port")" ] || fail "the import created no stream on ${port}: $(tr '\n' ' ' < "$applied")"
    done

    tally=$(l4w_client tally 7761 100)
    t1=$(l4s_count "$tally" tcp-backend-1)
    t2=$(l4s_count "$tally" tcp-backend-2)
    t3=$(l4s_count "$tally" tcp-backend-3)
    [ $((t1 + t2 + t3)) -eq 100 ] || fail "100 connections through the weighted stream, not all answered by its backends: ${tally}"
    [ "$t1" -ge 50 ] && [ "$t1" -le 70 ] && [ "$t2" -ge 10 ] && [ "$t2" -le 30 ] && [ "$t3" -ge 10 ] && [ "$t3" -le 30 ] \
        || fail "weights 3, 1 and 1 over 100 connections gave ${tally}"

    answer=$(l4w_client dns 7762 a.iv2.test)
    [ "$answer" = 192.0.2.1 ] || fail "a.iv2.test through the UDP stream answered ${answer}"
    denied_answer=$(l4w_outsider dns 7762 b.iv2.test)
    [ "$denied_answer" = none ] || fail "b.iv2.test from ${outsider}, outside the allowlist, was answered ${denied_answer}"
    denied=$(l4s_wait_reason_count "$(l4w_stream_id "$applied" 7762)" source_denied 1)
    [ "${denied:-0}" -ge 1 ] || fail "the query from ${outsider} was not counted source_denied"

    one=$(l4w_hello 7763 one.nginxref.test)
    two=$(l4w_hello 7763 two.nginxref.test)
    three=$(l4w_hello 7763 three.nginxref.test)
    for line in "$one" "$two"; do
        case "$line" in
            name=*" sha256="*" sent="*)
                local got sent
                got=${line#* sha256=}
                got=${got%% *}
                sent=${line##* sent=}
                [ "$got" = "$sent" ] || fail "a backend received a ClientHello other than the one sent: ${line}"
                ;;
            *) fail "a mapped name was not forwarded: ${line}" ;;
        esac
    done
    case "$one" in name=tls-raw-1\ *) ;; *) fail "one.nginxref.test reached ${one%% *}" ;; esac
    case "$two" in name=tls-raw-2\ *) ;; *) fail "two.nginxref.test reached ${two%% *}" ;; esac
    case "$three" in closed\ *) ;; *) fail "three.nginxref.test, which the map does not name, was not closed: ${three}" ;; esac
    counted=$(l4s_wait_reason_count "$(l4w_stream_id "$applied" 7763)" no_match 1)
    [ "${counted:-0}" -ge 1 ] || fail "the unmapped name was not counted no_match"

    proxied=$(l4w_client proxied 7764 203.0.113.7)
    case "$proxied" in name=tcp-backend-proxy\ *" src=203.0.113.7") ;; *) fail "the trusted client's PROXY source did not reach the backend: ${proxied}" ;; esac
    untrusted=$(l4w_outsider proxied 7764 203.0.113.7)
    [ "$untrusted" = closed ] || fail "a PROXY header from ${outsider}, outside set_real_ip_from, was not refused: ${untrusted}"
    invalid=$(l4s_wait_reason_count "$(l4w_stream_id "$applied" 7764)" proxy_header_invalid 1)
    [ "${invalid:-0}" -ge 1 ] || fail "the header from ${outsider} was not counted proxy_header_invalid"

    pass "the reference import applied ($(grep -c '^backend ' "$applied") backends, $(grep -c '^stream ' "$applied") streams, all bound): weights 3/1/1 over 100 connections ${t1}/${t2}/${t3}; a.iv2.test over UDP answered ${answer}, from ${outsider} unanswered and ${denied} source_denied counted; one.nginxref.test to tls-raw-1, two.nginxref.test to tls-raw-2, three.nginxref.test closed and ${counted} no_match counted; PROXY source 203.0.113.7 relayed: '${proxied}', from ${outsider} closed and ${invalid} proxy_header_invalid counted"
}
