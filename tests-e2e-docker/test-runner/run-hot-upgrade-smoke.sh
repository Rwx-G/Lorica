#!/usr/bin/env bash
# =============================================================================
# Lorica hot binary-upgrade E2E smoke test (Story 8.4, IV1/IV3).
#
# Pre-requisite: docker-compose `hot-upgrade` profile is up. The
# `lorica-hot-upgrade` service runs Lorica in supervisor/workers mode
# (the zero-downtime handoff only exists in supervisor mode). The
# `shared-hot-upgrade` volume is mounted read-write in both that service
# and this runner: the entrypoint publishes the running executable at
# /shared/lorica-bin, and this runner writes the test Ed25519 public key
# at /shared/upgrade-pubkey.hex (the path it configures via
# `upgrade_signing_pubkey_path`).
#
# What this validates for real (no simulation):
#   IV1  zero dropped/refused connections and zero 5xx through the proxy
#        across the live binary swap (sustained traffic during handoff).
#   IV3  GET /api/v1/system reports a DIFFERENT proxy.pid after the swap
#        (the replacement supervisor took over).
#   ok   lorica_hot_upgrade_total{outcome="ok"} ticked on the staging.
#   IV2  a binary signed with the WRONG key is rejected 400 and the
#        running binary is unaffected (no swap, pid unchanged), and
#        lorica_hot_upgrade_total{outcome="signature_failed"} ticked.
#
# Honest scoping note on the "ok" counter: Prometheus counters are
# per-process and in-memory. The "ok" outcome is recorded by the API
# handler in the OLD supervisor at verify+stage time, before the swap.
# Once the OLD process exits, the NEW supervisor serves /metrics from a
# fresh registry (ok=0). The assertion therefore reads the counter
# during the overlap window (the OLD process is the sole mgmt server
# until the NEW API binds), which is exactly the process that performed
# the stage. This is real, not faked; it just cannot be observed after
# the OLD process is gone. See the report for details.
# =============================================================================
set -eu

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/helpers.sh"

API="${LORICA_API}"
PROXY="${LORICA_PROXY}"
BACKEND1="${BACKEND1_ADDR}"

PUBKEY_HEX_PATH="/shared/upgrade-pubkey.hex"   # path as BOTH containers see it
LORICA_BIN="/shared/lorica-bin"                # published by the entrypoint
# The entrypoint's log, which every generation writes (each inherits the
# first one's stdout): the old supervisor's handoff lines are read here.
LORICA_LOG="${LORICA_LOG:-/shared/lorica-hot-upgrade.log}"
PROXY_HOST="hot-upgrade.local"

# -------------------------------------------------------------------------
# Preflight: backend + API + published binary
# -------------------------------------------------------------------------
log "=== hot-upgrade smoke: preflight ==="
for i in $(seq 1 30); do
    curl -sf "http://$BACKEND1/healthz" >/dev/null 2>&1 && break
    sleep 1
done
ok "backend1 reachable"

for i in $(seq 1 120); do
    HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' "$API/" 2>/dev/null || true)
    [ "$HTTP_CODE" != "000" ] && [ -n "$HTTP_CODE" ] && break
    sleep 2
done
log "Lorica API reachable (HTTP $HTTP_CODE)"

for i in $(seq 1 60); do
    [ -s "$LORICA_BIN" ] && break
    sleep 1
done
[ -s "$LORICA_BIN" ] && ok "published lorica binary present ($(stat -c '%s' "$LORICA_BIN") bytes)" \
    || { fail "published binary missing at $LORICA_BIN"; print_results; }

# -------------------------------------------------------------------------
# Login + first-run password rotation
# -------------------------------------------------------------------------
ADMIN_PW=""
for i in $(seq 1 60); do
    if [ -f /shared/admin_password ]; then
        ADMIN_PW=$(tr -d '[:space:]' < /shared/admin_password)
        break
    fi
    sleep 1
done
[ -n "$ADMIN_PW" ] || { fail "no admin password"; exit 1; }

LOGIN_HEADERS=$(mktemp)
LOGIN_BODY=$(mktemp)
LOGIN_HTTP=$(curl -s -o "$LOGIN_BODY" -D "$LOGIN_HEADERS" \
    -w '%{http_code}' "$API/api/v1/auth/login" -X POST \
    -H "Content-Type: application/json" \
    -d "{\"username\":\"admin\",\"password\":\"${ADMIN_PW}\"}")
[ "$LOGIN_HTTP" = "200" ] || { fail "login HTTP $LOGIN_HTTP: $(cat "$LOGIN_BODY")"; exit 1; }
SESSION=$(grep -i 'Set-Cookie:' "$LOGIN_HEADERS" | grep -o '__Host-lorica_session=[^;]*' | head -1)
[ -n "$SESSION" ] || { fail "no session cookie returned"; exit 1; }
ok "initial login succeeded"

MUST_CHANGE=$(jq -r '.data.must_change_password // false' "$LOGIN_BODY")
if [ "$MUST_CHANGE" = "true" ]; then
    NEW_PW="HotUpgradeSmokePassword!42"
    CHANGE_JSON=$(jq -nc --arg cur "$ADMIN_PW" --arg new "$NEW_PW" \
        '{"current_password":$cur,"new_password":$new}')
    CHANGE_HTTP=$(curl -s -o /dev/null -w '%{http_code}' -b "$SESSION" \
        "$API/api/v1/auth/password" -X PUT \
        -H "Content-Type: application/json" -d "$CHANGE_JSON")
    [ "$CHANGE_HTTP" = "200" ] || { fail "password change HTTP $CHANGE_HTTP"; exit 1; }
    ok "first-run password rotated"
    RELOGIN_HEADERS=$(mktemp)
    RELOGIN_HTTP=$(curl -s -o /dev/null -D "$RELOGIN_HEADERS" \
        -w '%{http_code}' "$API/api/v1/auth/login" -X POST \
        -H "Content-Type: application/json" \
        -d "{\"username\":\"admin\",\"password\":\"${NEW_PW}\"}")
    [ "$RELOGIN_HTTP" = "200" ] || { fail "re-login HTTP $RELOGIN_HTTP"; exit 1; }
    SESSION=$(grep -i 'Set-Cookie:' "$RELOGIN_HEADERS" | grep -o '__Host-lorica_session=[^;]*' | head -1)
    rm -f "$RELOGIN_HEADERS"
fi
rm -f "$LOGIN_HEADERS" "$LOGIN_BODY"
ok "session ready"

# -------------------------------------------------------------------------
# Generate a throwaway Ed25519 keypair and drop the public key at the
# path the lorica container was seeded to read
# (upgrade_signing_pubkey_path = $PUBKEY_HEX_PATH, seeded into the config
# store by the entrypoint - the settings API does not expose that field).
# The 32-byte raw verifying key is the last 32 bytes of the DER
# SubjectPublicKeyInfo (12-byte header + 32-byte key for Ed25519). The
# upgrade handler reads the file fresh on each request, so writing it
# here (before any upload) is sufficient; the IV2 signature_failed
# assertion below confirms the key is actually wired.
# -------------------------------------------------------------------------
log "=== hot-upgrade smoke: keypair + signing-key configuration ==="
PRIV_GOOD=/tmp/hu_good.pem
PRIV_BAD=/tmp/hu_bad.pem
openssl genpkey -algorithm ed25519 -out "$PRIV_GOOD" 2>/dev/null
openssl genpkey -algorithm ed25519 -out "$PRIV_BAD" 2>/dev/null

pubkey_hex() {
    openssl pkey -in "$1" -pubout -outform DER 2>/dev/null \
        | tail -c 32 | od -An -v -tx1 | tr -d ' \n'
}
PUB_GOOD_HEX=$(pubkey_hex "$PRIV_GOOD")
[ "${#PUB_GOOD_HEX}" = "64" ] && ok "test public key derived (64 hex chars)" \
    || { fail "bad public key hex length: ${#PUB_GOOD_HEX}"; print_results; }

printf '%s' "$PUB_GOOD_HEX" > "$PUBKEY_HEX_PATH"
[ -s "$PUBKEY_HEX_PATH" ] && ok "test public key written to $PUBKEY_HEX_PATH" \
    || { fail "could not write public key to $PUBKEY_HEX_PATH"; print_results; }

# -------------------------------------------------------------------------
# Seed a backend + route so the proxy has live traffic to carry.
# -------------------------------------------------------------------------
log "=== hot-upgrade smoke: seed proxied route ==="
BACKEND=$(api_post /api/v1/backends "{
    \"name\": \"hu-backend1\",
    \"group\": \"hu\",
    \"address\": \"${BACKEND1}\",
    \"h2_upstream\": false,
    \"tls\": false
}")
BACKEND_ID=$(echo "$BACKEND" | jq -r '.data.id // empty')
[ -n "$BACKEND_ID" ] || { fail "backend create: $BACKEND"; exit 1; }
ok "backend created (id=$BACKEND_ID)"

ROUTE=$(api_post /api/v1/routes "{
    \"hostname\": \"${PROXY_HOST}\",
    \"path_prefix\": \"/\",
    \"backend_ids\": [\"${BACKEND_ID}\"],
    \"enabled\": true
}")
ROUTE_ID=$(echo "$ROUTE" | jq -r '.data.id // empty')
[ -n "$ROUTE_ID" ] || { fail "route create: $ROUTE"; exit 1; }
ok "route created (id=$ROUTE_ID, host=$PROXY_HOST)"

# Wait until the route serves 2xx before measuring anything.
proxy_code() {
    curl -s -o /dev/null -w '%{http_code}' --max-time 5 \
        -H "Host: $PROXY_HOST" "${PROXY}/" 2>/dev/null || echo 000
}
ROUTE_UP=0
for i in $(seq 1 40); do
    c=$(proxy_code)
    case "$c" in 2*) ROUTE_UP=1; break;; esac
    sleep 1
done
[ "$ROUTE_UP" = "1" ] && ok "proxy route serving 2xx (pre-upgrade)" \
    || { fail "proxy route never served 2xx before upgrade"; print_results; }

# -------------------------------------------------------------------------
# Metrics + system helpers.
# -------------------------------------------------------------------------
hu_counter() {
    # lorica_hot_upgrade_total{outcome="<arg>"} value, or 0 if absent.
    local outcome="$1" v
    v=$(curl -sf -b "$SESSION" "$API/metrics" 2>/dev/null \
        | grep "^lorica_hot_upgrade_total{" \
        | grep "outcome=\"$outcome\"" \
        | awk '{print $NF}' | head -1)
    [ -z "$v" ] && echo 0 || echo "$v"
}
system_pid() {
    api_get /api/v1/system | jq -r '.data.proxy.pid // empty' 2>/dev/null
}

OLD_PID=$(system_pid)
[ -n "$OLD_PID" ] && ok "captured running supervisor pid (proxy.pid=$OLD_PID)" \
    || { fail "could not read proxy.pid from /api/v1/system"; print_results; }

# Sign the published binary with both keys up front (Ed25519 pure mode
# needs the whole file, so -rawin reads /shared/lorica-bin directly).
sign_hex() {
    local key="$1" out=/tmp/hu_sig.bin
    openssl pkeyutl -sign -inkey "$key" -rawin -in "$LORICA_BIN" -out "$out" 2>/dev/null
    od -An -v -tx1 "$out" | tr -d ' \n'
}
SIG_GOOD=$(sign_hex "$PRIV_GOOD")
SIG_BAD=$(sign_hex "$PRIV_BAD")
[ "${#SIG_GOOD}" = "128" ] && ok "good signature is 128 hex chars (64-byte Ed25519)" \
    || { fail "good signature wrong length: ${#SIG_GOOD}"; print_results; }
[ "${#SIG_BAD}" = "128" ] && ok "wrong-key signature is 128 hex chars" \
    || fail "wrong-key signature wrong length: ${#SIG_BAD}"

upload() {
    # POST the multipart upgrade; echo the HTTP status. $1 = signature hex.
    curl -s -o /tmp/hu_resp.json -w '%{http_code}' -b "$SESSION" \
        -F "binary=@${LORICA_BIN};type=application/octet-stream" \
        -F "signature=$1" \
        "$API/api/v1/system/upgrade" 2>/dev/null || echo 000
}

# =========================================================================
# IV2: wrong-key upload is rejected; running binary unaffected.
# Done first, against the live (single) supervisor, so the
# signature_failed counter is read deterministically from that process.
# =========================================================================
log "=== hot-upgrade smoke: IV2 wrong-key rejection ==="
SIGFAIL_BEFORE=$(hu_counter signature_failed)
BAD_CODE=$(upload "$SIG_BAD")
[ "$BAD_CODE" = "400" ] && ok "wrong-key binary rejected (HTTP 400)" \
    || fail "wrong-key upload expected 400, got $BAD_CODE: $(cat /tmp/hu_resp.json 2>/dev/null)"

SIGFAIL_AFTER=$(hu_counter signature_failed)
[ "$SIGFAIL_AFTER" -gt "$SIGFAIL_BEFORE" ] 2>/dev/null \
    && ok "lorica_hot_upgrade_total{outcome=signature_failed} ticked ($SIGFAIL_BEFORE -> $SIGFAIL_AFTER)" \
    || fail "signature_failed counter did not increment ($SIGFAIL_BEFORE -> $SIGFAIL_AFTER)"

PID_AFTER_BAD=$(system_pid)
[ "$PID_AFTER_BAD" = "$OLD_PID" ] && ok "running binary unaffected by rejected upload (pid still $OLD_PID)" \
    || fail "pid changed after a rejected upload (was $OLD_PID, now $PID_AFTER_BAD)"

# Confirm the proxy still serves 2xx after the rejected upload.
case "$(proxy_code)" in
    2*) ok "proxy still serving 2xx after rejected upload";;
    *)  fail "proxy not serving 2xx after rejected upload";;
esac

# =========================================================================
# IV1 + IV3: the real zero-downtime swap under sustained traffic.
# =========================================================================
log "=== hot-upgrade smoke: IV1/IV3 live swap under traffic ==="
OK_BEFORE=$(hu_counter ok)

# sd_notify emit coverage (Story 8.4 audit): bind a datagram listener on
# the same $NOTIFY_SOCKET the lorica container points at, so we can prove
# the NEW supervisor emits `READY=1` + `MAINPID=<newpid>` after the ack.
# The socket lives on the shared volume; chmod 0777 lets the unprivileged
# lorica user (different uid than this root runner) sendto it. Bound BEFORE
# the swap so the post-handoff datagram lands.
NOTIFY_SOCK=/shared/notify.sock
NOTIFY_LOG=/shared/notify.log
rm -f "$NOTIFY_SOCK" "$NOTIFY_LOG"
python3 - "$NOTIFY_SOCK" "$NOTIFY_LOG" <<'PY' &
import socket, sys, os
sock_path, out_path = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.bind(sock_path)
os.chmod(sock_path, 0o777)
with open(out_path, "a") as f:
    while True:
        data, _ = s.recvfrom(4096)
        f.write(data.decode("utf-8", "replace") + "\n---\n")
        f.flush()
PY
NOTIFY_BG=$!
# Let the listener bind + chmod before any notify can be sent.
sleep 1

# Sustained sequential traffic in the background. Every reply code is
# appended to a file; a refused/timed-out connection records 000.
TRAFFIC_LOG=/tmp/hu_traffic.log
: > "$TRAFFIC_LOG"
# curl exit codes of the requests that failed (7 refused, 28 timeout,
# 52 empty reply, 56 reset).
TRAFFIC_ERRORS=/tmp/hu_traffic_errors.log
: > "$TRAFFIC_ERRORS"
RUN_FLAG=/tmp/hu_run_traffic
: > "$RUN_FLAG"
(
    while [ -f "$RUN_FLAG" ]; do
        c=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 \
            -H "Host: $PROXY_HOST" "${PROXY}/" 2>/dev/null) \
            || { echo "$?" >> "$TRAFFIC_ERRORS"; c=000; }
        echo "$c" >> "$TRAFFIC_LOG"
    done
) &
TRAFFIC_BG=$!
# Let a baseline of traffic flow before triggering the swap.
sleep 2

# Trigger the swap. The handler records ok then signals the supervisor.
GOOD_CODE=$(upload "$SIG_GOOD")
[ "$GOOD_CODE" = "200" ] && ok "valid binary accepted + staged (HTTP 200)" \
    || { fail "valid upload expected 200, got $GOOD_CODE: $(cat /tmp/hu_resp.json 2>/dev/null)"; }

# Read the ok counter during the overlap window (see header note). The
# OLD process holds ok=BEFORE+1 and is the sole mgmt server until the NEW
# API binds, so a tight poll observes it deterministically.
OK_MAX="$OK_BEFORE"
for i in $(seq 1 20); do
    v=$(hu_counter ok)
    [ "$v" -gt "$OK_MAX" ] 2>/dev/null && OK_MAX="$v"
    [ "$OK_MAX" -gt "$OK_BEFORE" ] 2>/dev/null && break
    sleep 1
done
[ "$OK_MAX" -gt "$OK_BEFORE" ] 2>/dev/null \
    && ok "lorica_hot_upgrade_total{outcome=ok} ticked ($OK_BEFORE -> $OK_MAX)" \
    || fail "ok counter never observed incrementing ($OK_BEFORE -> $OK_MAX)"

# IV3: the OLD supervisor keeps serving its management API for the full
# worker-drain window (up to ~30s) before exit(0), so during the overlap
# a socat-forwarded /system poll can be answered by EITHER process. Wait
# for convergence: the pid must read as a single NEW value (!= OLD) for
# several consecutive polls, which only holds once the OLD process has
# drained and exited and the NEW one is the sole mgmt server.
NEW_PID=""
CONSEC=0
NEED_CONSEC=5
for i in $(seq 1 60); do
    p=$(system_pid)
    if [ -n "$p" ] && [ "$p" != "$OLD_PID" ]; then
        if [ "$p" = "$NEW_PID" ]; then
            CONSEC=$((CONSEC+1))
        else
            NEW_PID="$p"; CONSEC=1
        fi
        [ "$CONSEC" -ge "$NEED_CONSEC" ] && break
    else
        CONSEC=0
    fi
    sleep 1
done
[ -n "$NEW_PID" ] && ok "IV3: proxy.pid changed after swap ($OLD_PID -> $NEW_PID)" \
    || fail "IV3: proxy.pid never changed from $OLD_PID within window"
[ "$CONSEC" -ge "$NEED_CONSEC" ] \
    && ok "replacement supervisor pid converged stable ($NEED_CONSEC consecutive reads = $NEW_PID)" \
    || fail "proxy.pid did not converge to a stable replacement value (last=$NEW_PID, consec=$CONSEC)"

# sd_notify emit coverage: the NEW supervisor must have sent a
# `READY=1\nMAINPID=<newpid>` datagram to $NOTIFY_SOCKET after the ack.
# Give the datagram a moment to be captured, then stop the listener.
sleep 2
kill "$NOTIFY_BG" 2>/dev/null || true
if grep -q "READY=1" "$NOTIFY_LOG" 2>/dev/null; then
    ok "sd_notify READY=1 datagram captured on \$NOTIFY_SOCKET"
else
    fail "no sd_notify READY=1 datagram captured (emit path not exercised); log: $(tr '\n' ' ' < "$NOTIFY_LOG" 2>/dev/null)"
fi
if [ -n "$NEW_PID" ] && grep -q "MAINPID=$NEW_PID" "$NOTIFY_LOG" 2>/dev/null; then
    ok "sd_notify MAINPID matches the replacement supervisor pid ($NEW_PID)"
else
    fail "sd_notify MAINPID did not match new pid $NEW_PID; log: $(tr '\n' ' ' < "$NOTIFY_LOG" 2>/dev/null)"
fi

# Stop traffic and tally. Traffic ran across the whole overlap + drain.
rm -f "$RUN_FLAG"
wait "$TRAFFIC_BG" 2>/dev/null || true

TOTAL_REQ=$(wc -l < "$TRAFFIC_LOG" | tr -d ' ')
# Failures: connection refused/timeout (000) or any non-2xx response.
FAILED_REQ=$(grep -cvE '^2[0-9][0-9]$' "$TRAFFIC_LOG" || true)
REFUSED_REQ=$(grep -c '^000$' "$TRAFFIC_LOG" || true)
SVR_ERR=$(grep -cE '^5[0-9][0-9]$' "$TRAFFIC_LOG" || true)
log "traffic during swap: total=$TOTAL_REQ failed=$FAILED_REQ refused=$REFUSED_REQ 5xx=$SVR_ERR"

[ "$TOTAL_REQ" -gt 20 ] 2>/dev/null \
    && ok "sustained traffic carried $TOTAL_REQ requests across the swap" \
    || fail "too few requests during swap ($TOTAL_REQ); window may have missed the handoff"

[ "$REFUSED_REQ" = "0" ] \
    && ok "IV1: zero refused/timed-out connections during the swap" \
    || fail "IV1: $REFUSED_REQ unanswered requests during the swap (curl exit: $(sort -u "$TRAFFIC_ERRORS" | tr '\n' ' '))"

[ "$SVR_ERR" = "0" ] \
    && ok "IV1: zero 5xx responses during the swap" \
    || fail "IV1: $SVR_ERR 5xx responses during the swap"

[ "$FAILED_REQ" = "0" ] \
    && ok "IV1: every request during the swap returned 2xx" \
    || fail "IV1: $FAILED_REQ non-2xx responses during the swap (see codes: $(sort -u "$TRAFFIC_LOG" | tr '\n' ' '))"

# Final liveness: the replacement supervisor serves both planes.
case "$(proxy_code)" in
    2*) ok "post-swap: proxy serving 2xx on the replacement supervisor";;
    *)  fail "post-swap: proxy not serving 2xx";;
esac
POST_API=$(curl -s -o /dev/null -w '%{http_code}' -b "$SESSION" "$API/api/v1/system")
[ "$POST_API" = "200" ] && ok "post-swap: management API serving on the replacement supervisor" \
    || fail "post-swap: management API not serving (HTTP $POST_API)"

# =========================================================================
# Streams across a hot upgrade (Story 12.11 Lot G, delivered by Story
# 12.12 Lot K). A second upgrade of the same binary, after the first
# one's old generation has finished, with worker_drain_timeout_s at
# 120 s and three streams bound:
#
#   12.11-iv1-stream-ssh-drained-by-upgrade
#       IV1: an SSH session through a TCP stream outlives the upgrade
#       for the drain, then ends on a FIN with drained_by_upgrade in the
#       stream log, and the old generation's drain report reaches the
#       new generation's /metrics;
#   12.11-x-stream-new-connection-after-upgrade
#       a session opened at T0 + 10 s belongs to the new generation and
#       outlives the old one, and the management API answers from the
#       new binary while the old one drains;
#   12.11-x-udp-across-upgrade
#       one UDP query every 50 ms across the upgrade on a bounded
#       stream, every one answered within 1 s, no binding_draining drop;
#   12.11-x-fd-transfer-past-32
#       a 64-port TCP range and a UDP stream in the transfer table, the
#       upgrade completes, every port answers afterwards.
#
# Each prints its one L4-SCENARIO line (Story 12.12 D-c) at the end.
# Everything this section creates is named `l4k-`, and it is removed at
# the end, the drain setting restored.
#
# Since Story 12.16 an upgrade hands an SSH session and a UDP session to
# the new generation instead of draining them. The SSH and UDP streams
# of this section are created with `transfer_on_upgrade: false`, so they
# keep proving the 1.11.0 drain: the preview names `stream_setting` as
# what decided, and no `transferred` row is written. The live transfer
# itself is the next section's.
# =========================================================================
log "=== hot-upgrade smoke: streams across an upgrade (Story 12.11 Lot G) ==="
# Every check below records its outcome; `-e` would end the section at
# the first failing probe and lose the scenario lines.
set +e

STREAM_HOST="${LORICA_STREAM_HOST}"
SSH_HOST="${SSH_BACKEND_HOST}"
L4_BACKENDS="${L4_BACKENDS_HOST}"
DRAIN_S=120
SSH_PORT=2222
UDP_PORT=5300
RANGE_FIRST=7400
RANGE_LAST=7463
K_IV1=12.11-iv1-stream-ssh-drained-by-upgrade
K_NEW=12.11-x-stream-new-connection-after-upgrade
K_UDP=12.11-x-udp-across-upgrade
K_FDS=12.11-x-fd-transfer-past-32
K_ALL="$K_IV1 $K_NEW $K_UDP $K_FDS"
K_DIR=/tmp/l4k
rm -rf "$K_DIR"
mkdir -p "$K_DIR"
declare -A K_FAILED=()
declare -A K_NOTE=()

k_ok() { ok "[$1] $2"; }
k_fail() {
    fail "[$1] $2"
    K_FAILED[$1]="${K_FAILED[$1]:+${K_FAILED[$1]}; }$2"
}
k_fail_all() {
    local name
    for name in $K_ALL; do k_fail "$name" "$1"; done
}
k_note() { K_NOTE[$1]="${K_NOTE[$1]:+${K_NOTE[$1]}; }$2"; }
k_line() {
    local name="$1" status=PASS detail
    detail="${K_NOTE[$name]:--}"
    if [ -n "${K_FAILED[$name]:-}" ]; then
        status=FAIL
        detail="${K_FAILED[$name]}"
    fi
    printf 'L4-SCENARIO %s %s %s\n' "$name" "$status" "$(printf '%s' "$detail" | tr '\r\n\t' '   ')"
}
k_now() { date +%s; }
k_sleep_until() {
    local wait=$(( $1 - $(k_now) ))
    [ "$wait" -gt 0 ] && sleep "$wait"
}
k_ip() {
    python3 -c 'import socket, sys; print(socket.gethostbyname(sys.argv[1]))' "$1" 2>/dev/null
}
k_metrics() { curl -sf -b "$SESSION" "$API/metrics" 2>/dev/null; }
# The value of one series, or empty: $1 family, then label="value"
# fragments every one of which the series must carry.
k_series() {
    local family="$1" lines
    shift
    lines=$(k_metrics | grep "^${family}{")
    local fragment
    for fragment in "$@"; do
        lines=$(printf '%s\n' "$lines" | grep -F "$fragment")
    done
    printf '%s\n' "$lines" | awk 'NF {print $NF}' | head -1
}
k_preview() { api_get /api/v1/system/upgrade/preview; }
k_bind_state() {
    api_get /api/v1/streams/status \
        | jq -r --arg id "$1" '[.data.streams[] | select(.id == $id) | .bind.state // "none"][0] // "absent"'
}
k_wait_bound() {
    local i
    for i in $(seq 1 50); do
        [ "$(k_bind_state "$1")" = bound ] && return 0
        sleep 0.2
    done
    return 1
}
k_backend() {
    api_post /api/v1/backends \
        "{\"name\":\"$1\",\"group\":\"l4k\",\"address\":\"$2\",\"health_check_enabled\":false}" \
        | jq -r '.data.id // empty'
}
k_stream() {
    local answer
    answer=$(api_post /api/v1/streams "$1")
    printf '%s' "$answer" | jq -r '.data.id // empty' 2>/dev/null | grep . \
        || { printf 'refused: %s' "$(printf '%s' "$answer" | head -c 300)"; return 1; }
}
# Session $1: an SSH command printing the remote clock every second,
# its stdout, stderr and exit code under $K_DIR/$1.*.
k_ssh() {
    ssh -i "$K_DIR/client_key" -p "$SSH_PORT" -o BatchMode=yes \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o ConnectTimeout=10 "tester@${STREAM_HOST}" \
        'while sleep 1; do date +%s; done' \
        > "$K_DIR/$1.out" 2> "$K_DIR/$1.err" < /dev/null
    echo $? > "$K_DIR/$1.code"
}
k_last_tick() { tail -n 1 "$K_DIR/$1.out" 2>/dev/null | tr -dc '0-9'; }

# Every port of the range answers as itself: port N reaches backend
# port N, whose first line names it.
K_RANGE_CHECK='
import socket, sys
host, first, last = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
bad = []
for port in range(first, last + 1):
    try:
        with socket.create_connection((host, port), timeout=3) as s:
            s.settimeout(3)
            s.sendall(b"x\n")
            got = b""
            while b"\n" not in got:
                chunk = s.recv(256)
                if not chunk:
                    break
                got += chunk
        if not got.startswith(b"name=hu-range port=%d " % port):
            bad.append("%d:%r" % (port, got[:40]))
    except OSError as e:
        bad.append("%d:%s" % (port, e))
print("ok %d" % (last - first + 1) if not bad else "bad " + " ".join(bad[:8]))
'
# One datagram echoed through the UDP stream.
K_UDP_ONCE='
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(1)
s.connect((sys.argv[1], int(sys.argv[2])))
for attempt in range(5):
    probe = b"once %d" % attempt
    try:
        s.send(probe)
        if s.recv(2048) == probe:
            print("ok")
            sys.exit(0)
    except OSError:
        pass
print("no echo in 5 tries")
sys.exit(1)
'
# One query every 50 ms from one socket for the duration, each owed its
# echo within 1 s. The socket is connected, so an answer from any other
# address than the one queried is dropped by the kernel and counts lost.
K_UDP_SERIES='
import json, socket, sys, time
host, port, duration = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
interval, timeout = 0.05, 1.0
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.connect((host, port))
s.setblocking(False)
sent, answered, late, errors = {}, set(), 0, 0
start = time.monotonic()
n = 0
while True:
    now = time.monotonic()
    if now - start >= duration + timeout:
        break
    if now - start < duration and now >= start + n * interval:
        sent[n] = now
        try:
            s.send(b"q %d" % n)
        except OSError:
            errors += 1
        n += 1
    try:
        while True:
            data = s.recv(2048)
            k = int(data.split()[1])
            if k in sent and k not in answered:
                if time.monotonic() - sent[k] <= timeout:
                    answered.add(k)
                else:
                    late += 1
    except (BlockingIOError, ValueError, IndexError):
        pass
    except OSError:
        errors += 1
    time.sleep(0.002)
lost = sorted(k for k in sent if k not in answered)
print(json.dumps({"sent": len(sent), "answered": len(answered), "lost": len(lost),
                  "late": late, "errors": errors, "first_lost": lost[:10]}))
'

# ---- Setup -----------------------------------------------------------
K_SETUP=ok
# The first upgrade's old generation drains until idle; this upgrade
# starts once it is gone, so the preview's previous_generation below is
# this upgrade's own.
for i in $(seq 1 120); do
    [ "$(k_preview | jq -r '.data.previous_generation')" = null ] && break
    sleep 1
done
if [ "$(k_preview | jq -r '.data.previous_generation')" = null ]; then
    ok "the first upgrade's old generation has finished its drain"
else
    k_fail_all "the first upgrade's old generation still drains after 120 s"
    K_SETUP=failed
fi
GEN2_PID=$(system_pid)

DRAIN_BEFORE=$(api_get /api/v1/settings | jq -r '.data.worker_drain_timeout_s')
api_put /api/v1/settings "{\"worker_drain_timeout_s\":${DRAIN_S}}" >/dev/null
if [ "$(api_get /api/v1/settings | jq -r '.data.worker_drain_timeout_s')" = "$DRAIN_S" ]; then
    ok "worker_drain_timeout_s set to ${DRAIN_S} (was ${DRAIN_BEFORE})"
else
    k_fail_all "worker_drain_timeout_s could not be set to ${DRAIN_S}"
    K_SETUP=failed
fi

for i in $(seq 1 60); do
    [ -s /shared/ssh-client-key ] && break
    sleep 1
done
cp /shared/ssh-client-key "$K_DIR/client_key" 2>/dev/null && chmod 0600 "$K_DIR/client_key"
[ -s "$K_DIR/client_key" ] || { k_fail_all "the ssh backend published no client key"; K_SETUP=failed; }

SSH_IP=$(k_ip "$SSH_HOST")
BACKENDS_IP=$(k_ip "$L4_BACKENDS")
SSH_BID=$(k_backend l4k-ssh "${SSH_IP}:22")
UDP_BID=$(k_backend l4k-udp-echo "${BACKENDS_IP}:${UDP_PORT}")
RANGE_BID=$(k_backend l4k-range "${BACKENDS_IP}")
if [ -n "$SSH_BID" ] && [ -n "$UDP_BID" ] && [ -n "$RANGE_BID" ]; then
    ok "backends created: ssh ${SSH_IP}:22, udp echo ${BACKENDS_IP}:${UDP_PORT}, range ${BACKENDS_IP}"
else
    k_fail_all "backend create failed (ssh='$SSH_BID' udp='$UDP_BID' range='$RANGE_BID')"
    K_SETUP=failed
fi

SSH_SID=$(k_stream "{\"name\":\"l4k-ssh\",\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"port_first\":${SSH_PORT},\"backend_ids\":[\"${SSH_BID}\"],\"transfer_on_upgrade\":false}") \
    || { k_fail_all "ssh stream: $SSH_SID"; K_SETUP=failed; }
# An exposed UDP listen address needs a source allowlist or an explicit
# source session cap (docs/streams.md, the listen-address rule). Setting
# `udp` keeps the default bounds, so the stream expects responses and
# its drain policy is relay_in_flight; opted out of the live transfer,
# that is also what the upgrade does.
UDP_SID=$(k_stream "{\"name\":\"l4k-udp\",\"protocol\":\"udp\",\"listen_address\":\"0.0.0.0\",\"port_first\":${UDP_PORT},\"backend_ids\":[\"${UDP_BID}\"],\"udp\":{\"source_session_cap\":64},\"transfer_on_upgrade\":false}") \
    || { k_fail_all "udp stream: $UDP_SID"; K_SETUP=failed; }
RANGE_SID=$(k_stream "{\"name\":\"l4k-range\",\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"port_first\":${RANGE_FIRST},\"port_last\":${RANGE_LAST},\"backend_ids\":[\"${RANGE_BID}\"]}") \
    || { k_fail_all "range stream: $RANGE_SID"; K_SETUP=failed; }
for sid in "$SSH_SID" "$UDP_SID" "$RANGE_SID"; do
    [ "$K_SETUP" = ok ] || break
    if ! k_wait_bound "$sid"; then
        k_fail_all "stream $sid not bound within 10 s ($(k_bind_state "$sid"))"
        K_SETUP=failed
    fi
done

if [ "$K_SETUP" = ok ]; then
    ok "three streams bound: ssh :${SSH_PORT}, udp :${UDP_PORT}, tcp :${RANGE_FIRST}-${RANGE_LAST}"

    # ---- Before the upgrade --------------------------------------------
    RANGE_BEFORE=$(python3 -c "$K_RANGE_CHECK" "$STREAM_HOST" "$RANGE_FIRST" "$RANGE_LAST")
    [ "$RANGE_BEFORE" = "ok 64" ] \
        && k_ok "$K_FDS" "all 64 range ports answer before the upgrade" \
        || k_fail "$K_FDS" "range before the upgrade: $RANGE_BEFORE"
    UDP_BEFORE=$(python3 -c "$K_UDP_ONCE" "$STREAM_HOST" "$UDP_PORT")
    [ "$UDP_BEFORE" = ok ] \
        && k_ok "$K_UDP" "the UDP stream echoes before the upgrade" \
        || k_fail "$K_UDP" "the UDP stream before the upgrade: $UDP_BEFORE"

    k_ssh a &
    SSH_A=$!
    for i in $(seq 1 30); do
        [ "$(wc -l < "$K_DIR/a.out" 2>/dev/null || echo 0)" -ge 2 ] && break
        sleep 0.5
    done
    if [ "$(wc -l < "$K_DIR/a.out" 2>/dev/null || echo 0)" -ge 2 ]; then
        k_ok "$K_IV1" "session A prints the remote clock through the stream"
    else
        k_fail "$K_IV1" "session A never printed: $(tr '\n' ' ' < "$K_DIR/a.err" 2>/dev/null | head -c 300)"
    fi

    PREVIEW=$(k_preview)
    P_DRAIN=$(printf '%s' "$PREVIEW" | jq -r '.data.drain_timeout_s')
    P_HANDOFF=$(printf '%s' "$PREVIEW" | jq -r '.data.handoff_available')
    P_SSH=$(printf '%s' "$PREVIEW" | jq -c --arg id "$SSH_SID" '[.data.streams[] | select(.stream_id == $id) | {established, on_upgrade, transfer}][0]')
    P_UDP=$(printf '%s' "$PREVIEW" | jq -c --arg id "$UDP_SID" '[.data.streams[] | select(.stream_id == $id) | {on_upgrade, transfer}][0]')
    if [ "$P_DRAIN" = "$DRAIN_S" ] && [ "$P_HANDOFF" = true ] \
        && [ "$P_SSH" = '{"established":1,"on_upgrade":"drain","transfer":"stream_setting"}' ]; then
        k_ok "$K_IV1" "preview: drain_timeout_s=${P_DRAIN}, the ssh stream established=1 on_upgrade=drain, decided by stream_setting"
    else
        k_fail "$K_IV1" "preview answered drain=${P_DRAIN} handoff=${P_HANDOFF} ssh=${P_SSH}"
    fi
    [ "$P_UDP" = '{"on_upgrade":"relay_in_flight","transfer":"stream_setting"}' ] \
        && k_ok "$K_UDP" "preview: the bounded UDP stream is relay_in_flight, decided by stream_setting" \
        || k_fail "$K_UDP" "preview: the UDP stream ${P_UDP}"

    # ---- The upgrade at T0 ---------------------------------------------
    python3 -c "$K_UDP_SERIES" "$STREAM_HOST" "$UDP_PORT" 35 > "$K_DIR/udp.json" 2>&1 &
    UDP_BG=$!
    sleep 3
    T0=$(k_now)
    UP_CODE=$(upload "$SIG_GOOD")
    if [ "$UP_CODE" = "200" ]; then
        ok "second upgrade accepted at T0=${T0} (HTTP 200)"
    else
        k_fail_all "second upgrade answered HTTP ${UP_CODE}: $(head -c 300 /tmp/hu_resp.json 2>/dev/null)"
    fi

    GEN3_PID=""
    for i in $(seq 1 40); do
        p=$(system_pid)
        if [ -n "$p" ] && [ "$p" != "$GEN2_PID" ]; then
            GEN3_PID="$p"
            break
        fi
        sleep 0.25
    done
    HANDOFF_S=$(( $(k_now) - T0 ))
    if [ -n "$GEN3_PID" ]; then
        ok "the management API answers from the new supervisor ${GEN3_PID} ${HANDOFF_S} s after T0"
    else
        k_fail_all "proxy.pid still ${GEN2_PID} 10 s after T0"
    fi

    k_sleep_until $(( T0 + 10 ))
    k_ssh b &
    SSH_B=$!

    k_sleep_until $(( T0 + 15 ))
    DURING_PREVIOUS=$(k_preview | jq -r '.data.previous_generation.pid // empty')
    DURING_PID=$(system_pid)
    if [ -n "$GEN3_PID" ] && [ "$DURING_PID" = "$GEN3_PID" ] && [ "$DURING_PREVIOUS" = "$GEN2_PID" ]; then
        k_ok "$K_NEW" "at T0+15 s the API answers from ${GEN3_PID} while the preview names ${GEN2_PID} as draining"
        k_note "$K_NEW" "API during the drain answered by the new supervisor ${GEN3_PID}, preview naming ${GEN2_PID} as the previous generation"
    else
        k_fail "$K_NEW" "at T0+15 s system pid=${DURING_PID} previous_generation=${DURING_PREVIOUS} (old ${GEN2_PID}, new ${GEN3_PID})"
    fi

    # ---- The fd transfer: every port of both streams, new generation ---
    RANGE_AFTER=$(python3 -c "$K_RANGE_CHECK" "$STREAM_HOST" "$RANGE_FIRST" "$RANGE_LAST")
    UDP_AFTER=$(python3 -c "$K_UDP_ONCE" "$STREAM_HOST" "$UDP_PORT")
    if [ "$RANGE_AFTER" = "ok 64" ] && [ "$UDP_AFTER" = ok ] && [ -n "$GEN3_PID" ]; then
        k_ok "$K_FDS" "after the upgrade all 64 range ports and the UDP stream answer"
    else
        k_fail "$K_FDS" "after the upgrade: range '${RANGE_AFTER}', udp '${UDP_AFTER}'"
    fi
    COMPLETED=$(hu_counter completed)
    if [ "$COMPLETED" = "1" ]; then
        k_ok "$K_FDS" "the new generation recorded lorica_hot_upgrade_total{outcome=completed} 1"
        k_note "$K_FDS" "a 64-port TCP stream, the ssh stream and a UDP stream handed over (a table past 32 fds), upgrade completed, 64 of 64 ports and the UDP stream answering"
    else
        k_fail "$K_FDS" "lorica_hot_upgrade_total{outcome=completed} on the new generation is '${COMPLETED}'"
    fi

    # ---- UDP across the upgrade ------------------------------------------
    wait "$UDP_BG"
    UDP_RESULT=$(tail -n 1 "$K_DIR/udp.json")
    UDP_SENT=$(printf '%s' "$UDP_RESULT" | jq -r '.sent // 0' 2>/dev/null)
    UDP_LOST=$(printf '%s' "$UDP_RESULT" | jq -r '.lost // "?"' 2>/dev/null)
    UDP_LATE=$(printf '%s' "$UDP_RESULT" | jq -r '.late // "?"' 2>/dev/null)
    if [ "${UDP_SENT:-0}" -ge 600 ] 2>/dev/null && [ "$UDP_LOST" = 0 ] && [ "$UDP_LATE" = 0 ]; then
        k_ok "$K_UDP" "${UDP_SENT} queries 50 ms apart across the upgrade, every one answered within 1 s"
    else
        k_fail "$K_UDP" "queries across the upgrade: ${UDP_RESULT}"
    fi
    DRAINING_DROPS=$(k_series lorica_stream_datagrams_dropped_total "stream_id=\"${UDP_SID}\"" 'reason="binding_draining"')
    if [ -z "$DRAINING_DROPS" ] || [ "$DRAINING_DROPS" = 0 ]; then
        k_ok "$K_UDP" "no binding_draining drop on the new generation (${DRAINING_DROPS:-no series})"
        k_note "$K_UDP" "${UDP_SENT} queries every 50 ms from T0-3 s to T0+32 s, 0 lost, 0 late, no binding_draining drop"
    else
        k_fail "$K_UDP" "lorica_stream_datagrams_dropped_total{reason=binding_draining} is ${DRAINING_DROPS}"
    fi

    # ---- IV1: session A through the drain --------------------------------
    k_sleep_until $(( T0 + 115 ))
    A_TICK=$(k_last_tick a)
    if kill -0 "$SSH_A" 2>/dev/null && [ "${A_TICK:-0}" -ge $(( T0 + 113 )) ]; then
        k_ok "$K_IV1" "session A still prints at T0+115 s (last tick T0+$(( A_TICK - T0 )) s)"
    else
        k_fail "$K_IV1" "session A at T0+115 s: last tick ${A_TICK:-none} (T0 ${T0}), exit $(cat "$K_DIR/a.code" 2>/dev/null || echo running)"
    fi
    while [ ! -f "$K_DIR/a.code" ] && [ "$(k_now)" -lt $(( T0 + 150 )) ]; do
        sleep 0.5
    done
    A_END=$(k_now)
    A_TICK=$(k_last_tick a)
    if [ -f "$K_DIR/a.code" ]; then
        k_ok "$K_IV1" "session A ended at T0+$(( A_END - T0 )) s, last tick T0+$(( ${A_TICK:-0} - T0 )) s, ssh exit $(cat "$K_DIR/a.code")"
    else
        k_fail "$K_IV1" "session A still open at T0+150 s"
        kill "$SSH_A" 2>/dev/null
    fi
    if grep -q "closed by remote host" "$K_DIR/a.err" 2>/dev/null; then
        k_ok "$K_IV1" "ssh reports the connection closed by remote host (a FIN)"
    else
        k_fail "$K_IV1" "ssh did not report a close by the remote host: $(tr '\r\n' '  ' < "$K_DIR/a.err" 2>/dev/null | head -c 300)"
    fi

    LOGGED=""
    for i in $(seq 1 40); do
        LOGGED=$(api_get "/api/v1/stream-logs?stream_id=${SSH_SID}&end_reason=drained_by_upgrade" \
            | jq -r '[.data.entries[] | select(.listen_port == '"$SSH_PORT"')] | length' 2>/dev/null)
        [ "${LOGGED:-0}" -ge 1 ] 2>/dev/null && break
        sleep 0.5
    done
    if [ "$LOGGED" = 1 ]; then
        k_ok "$K_IV1" "the stream log lists the connection with end_reason=drained_by_upgrade"
    else
        k_fail "$K_IV1" "stream log rows ended drained_by_upgrade on the ssh stream: '${LOGGED}' (1 expected)"
    fi
    MOVED=$(api_get "/api/v1/stream-logs?stream_id=${SSH_SID}&limit=1000" \
        | jq -r '[.data.entries[] | select(.entry == "transferred")] | length' 2>/dev/null)
    if [ "$MOVED" = 0 ]; then
        k_ok "$K_IV1" "no transferred row on the opted-out ssh stream"
    else
        k_fail "$K_IV1" "transferred rows on the opted-out ssh stream: '${MOVED}' (0 expected)"
    fi

    DRAINED=""
    for i in $(seq 1 120); do
        DRAINED=$(k_series lorica_hot_upgrade_stream_connections_total "stream_id=\"${SSH_SID}\"" 'outcome="drained"')
        [ "$DRAINED" = 1 ] && break
        sleep 1
    done
    REPORT_AT=$(( $(k_now) - T0 ))
    DRAIN_COUNT=$(k_metrics | grep '^lorica_hot_upgrade_drain_seconds_count' | awk '{print $NF}' | head -1)
    COMPLETED=$(hu_counter completed)
    if [ "$DRAINED" = 1 ] && [ "${DRAIN_COUNT:-0}" -ge 1 ] 2>/dev/null && [ "$COMPLETED" = 1 ]; then
        k_ok "$K_IV1" "new /metrics at T0+${REPORT_AT} s: stream_connections_total{outcome=drained} 1, drain_seconds_count ${DRAIN_COUNT}, hot_upgrade_total{completed} 1"
        k_note "$K_IV1" "drain ${DRAIN_S} s; session alive at T0+115 s, closed by remote host at T0+$(( A_END - T0 )) s; one stream-log row drained_by_upgrade; report on the new /metrics (drained 1, drain_seconds_count ${DRAIN_COUNT}, completed 1)"
    else
        k_fail "$K_IV1" "new /metrics: drained='${DRAINED}' drain_seconds_count='${DRAIN_COUNT}' completed='${COMPLETED}'"
    fi

    # ---- Session B outlives the old generation ---------------------------
    k_sleep_until $(( T0 + 150 ))
    B_TICK=$(k_last_tick b)
    AFTER_PREVIOUS=$(k_preview | jq -r '.data.previous_generation')
    if kill -0 "$SSH_B" 2>/dev/null && [ ! -f "$K_DIR/b.code" ] && [ "${B_TICK:-0}" -ge $(( T0 + 148 )) ] \
        && [ "$AFTER_PREVIOUS" = null ]; then
        k_ok "$K_NEW" "session B, opened at T0+10 s, still prints at T0+150 s, after the old generation left"
        k_note "$K_NEW" "session B opened at T0+10 s alive at T0+150 s with the old generation gone"
    else
        k_fail "$K_NEW" "session B at T0+150 s: last tick ${B_TICK:-none} (T0 ${T0}), exit $(cat "$K_DIR/b.code" 2>/dev/null || echo running), previous_generation ${AFTER_PREVIOUS}: $(tr '\r\n' '  ' < "$K_DIR/b.err" 2>/dev/null | head -c 200)"
    fi
    kill "$SSH_B" 2>/dev/null
    pkill -f "tester@${STREAM_HOST}" 2>/dev/null
fi

# ---- Cleanup: streams, backends, the drain setting ---------------------
for sid in "${SSH_SID:-}" "${UDP_SID:-}" "${RANGE_SID:-}"; do
    case "$sid" in ""|refused*) ;; *) api_del "/api/v1/streams/$sid" >/dev/null ;; esac
done
for bid in "${SSH_BID:-}" "${UDP_BID:-}" "${RANGE_BID:-}"; do
    [ -n "$bid" ] && api_del "/api/v1/backends/$bid" >/dev/null
done
case "$DRAIN_BEFORE" in
    ''|null) ;;
    *) api_put /api/v1/settings "{\"worker_drain_timeout_s\":${DRAIN_BEFORE}}" >/dev/null ;;
esac

for name in $K_ALL; do
    k_line "$name"
done

# =========================================================================
# Live transfer across hot upgrades (Story 12.16, Lot 6). Upgrades of the
# same binary, each started once the previous one's old generation is
# gone, with the node's transfer switch on unless a scenario says
# otherwise:
#
#   12.16-iv1-ssh-interactive-across-upgrade
#       IV1 and AC #6: an interactive SSH session through a TCP stream
#       answers before and after the upgrade, the same session, and the
#       stream log has one `transferred` row, then at its end one `ended`
#       row with cumulative counters;
#   12.16-iv2-dns-session-one-backend-port
#       IV2, in the same upgrade: a DNS client through a UDP stream gets
#       every answer across it, and the DNS backend logs one requester
#       port for the whole run (the session moved, it was not re-created);
#   12.16-iv5-stream-opt-out-beside-transfer
#       a stream with `transfer_on_upgrade` false drains while another one
#       transfers in the same upgrade; the preview names the stream
#       setting, the report has the per-stream counts;
#   12.16-iv3-tcp-transfer-failure-drains
#       IV3 (TCP): the new workers fail the transfer mid-way, so the old
#       generation resumes and drains every connection, which completes
#       normally, checked byte for byte;
#   12.16-iv3-udp-adoption-failure-forwarded
#       IV3 (UDP): the new worker refuses the session, the old generation
#       keeps it and keeps answering through the forwarding of AC #10,
#       from one backend source port;
#   12.16-iv5-switch-off-drains
#       IV5: with `stream_transfer_on_upgrade` off every connection drains
#       `drained_by_upgrade`, as in 1.11.0, and the preview and the report
#       say the node switch decided;
#   12.16-iv4-netem-50-upgrades
#       IV4: 50 consecutive upgrades under netem loss and reordering on
#       the TCP stream's port, checksummed TCP both ways with half-closed
#       connections, UDP with one source port per client and no
#       duplicate, every lost datagram counted as slot overflow.
#
# How a scenario picks the fault of its upgrade: an upgrade execs the
# staged file from the old supervisor, so the new generation inherits the
# old one's environment, and no API sets a variable per upgrade. Each
# upgrade of this section therefore stages a two-line script, signed like
# a binary, that sets or clears LORICA_TRANSFER_FAULT and execs the
# published binary (/shared/lorica-bin, the same path in both
# containers). The image is built with `transfer-fault-injection`
# (docker-compose.yml); a release build compiles the read out.
#
# Everything this section creates is named `x-`, and it is removed at the
# end, the drain and transfer settings restored.
# =========================================================================
log "=== hot-upgrade smoke: live transfer across upgrades (Story 12.16) ==="
# shellcheck source=l4/transfer_lib.sh
source "$SCRIPT_DIR/l4/transfer_lib.sh"
X_DIR=/tmp/x1216
XFER_DIR="$X_DIR/runs"
rm -rf "$X_DIR"
mkdir -p "$XFER_DIR"
X_IV1=12.16-iv1-ssh-interactive-across-upgrade
X_IV2=12.16-iv2-dns-session-one-backend-port
X_IV5OPT=12.16-iv5-stream-opt-out-beside-transfer
X_IV3T=12.16-iv3-tcp-transfer-failure-drains
X_IV3U=12.16-iv3-udp-adoption-failure-forwarded
X_IV5OFF=12.16-iv5-switch-off-drains
X_IV4=12.16-iv4-netem-50-upgrades
# k_fail_all and k_line read K_ALL: from here on, this section's names.
K_ALL="$X_IV1 $X_IV2 $X_IV5OPT $X_IV3T $X_IV3U $X_IV5OFF $X_IV4"
X_SSH_PORT=2223
X_DNS_PORT=5453
X_IV5_OFF_PORT=7651
X_IV5_ON_PORT=7652
X_IV5_OPT_PORT=7653
X_IV3_TCP_PORT=7621
X_IV3_UDP_PORT=5421
X_IV4_TCP_PORT=7660
X_IV4_UDP_PORT=5460
X_UPGRADES=50
# The spike's "lossy" path (docs/stories/story-12.16-live-transfer.md).
X_NETEM="delay 2ms 1ms loss 1% reorder 5%"
X_DNS_NAME=iv2.hot-upgrade.e2e.test
X_DNS_ADDR=192.0.2.53
X_STREAMS=""
# A line written to the SSH session after ssh exited must fail the
# write, not end the smoke on SIGPIPE.
trap '' PIPE

# The staged script of one fault (`none` clears the variable), signed
# with the smoke's key, in X_WRAPPER and X_SIG.
declare -A X_WRAPPER=() X_SIG=()
x_wrapper() {
    local fault="$1" path="$X_DIR/lorica-upgrade-$1.sh"
    {
        printf '#!/bin/sh\n'
        printf '# Staged by the hot-upgrade smoke (Story 12.16): the published\n'
        printf '# binary, with the live-transfer fault its new workers inject.\n'
        if [ "$fault" = none ]; then
            printf 'unset LORICA_TRANSFER_FAULT\n'
        else
            printf 'export LORICA_TRANSFER_FAULT=%s\n' "$fault"
        fi
        printf 'exec %s "$@"\n' "$LORICA_BIN"
    } > "$path"
    X_WRAPPER[$fault]="$path"
    X_SIG[$fault]=$(openssl pkeyutl -sign -inkey "$PRIV_GOOD" -rawin -in "$path" 2>/dev/null \
        | od -An -v -tx1 | tr -d ' \n')
    [ "${#X_SIG[$fault]}" = 128 ]
}
# Upgrades to the published binary through the script of fault $1. Sets
# X_UPGRADE_CODE to the upload's status and X_PID to the new supervisor's
# pid; returns 0 once that pid answers the API.
x_upgrade() {
    local before="" p i
    X_PID=""
    for i in $(seq 1 20); do
        before=$(system_pid)
        [ -n "$before" ] && break
        sleep 0.25
    done
    [ -n "$before" ] || { X_UPGRADE_CODE="no pid before"; return 1; }
    X_UPGRADE_CODE=$(curl -s -o "$X_DIR/upload.json" -w '%{http_code}' -b "$SESSION" \
        -F "binary=@${X_WRAPPER[$1]};type=application/octet-stream" -F "signature=${X_SIG[$1]}" \
        "$API/api/v1/system/upgrade" 2>/dev/null || echo 000)
    [ "$X_UPGRADE_CODE" = 200 ] || return 1
    for i in $(seq 1 160); do
        p=$(system_pid)
        if [ -n "$p" ] && [ "$p" != "$before" ]; then
            X_PID="$p"
            return 0
        fi
        sleep 0.25
    done
    return 1
}
# Waits until the generation pid $1 replaced has drained and exited: its
# drain report reached $1 (kept in $X_DIR/report.json), the preview names
# no previous generation and $1 alone answers. From then on /metrics is
# this generation's alone.
x_settle() {
    local pid="$1" timeout="${2:-90}" i
    for ((i = 0; i < timeout * 2; i++)); do
        api_get /api/v1/system/upgrade/report > "$X_DIR/report.json"
        if [ "$(jq -r '.data.last.report.new_pid // empty' "$X_DIR/report.json" 2>/dev/null)" = "$pid" ] \
            && [ "$(k_preview | jq -r '.data.previous_generation')" = null ] \
            && [ "$(system_pid)" = "$pid" ]; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}
# Field $2 of stream $1 in the last report x_settle read (0 when absent).
x_rep() {
    jq -r --arg id "$1" --arg f "$2" '.data.last.report.streams[$id][$f] // 0' "$X_DIR/report.json" 2>/dev/null
}
x_rep_transfer() { jq -c '.data.last.report.transfer' "$X_DIR/report.json" 2>/dev/null; }
x_setting() {
    api_put /api/v1/settings "{\"$1\":$2}" >/dev/null
    [ "$(api_get /api/v1/settings | jq -c ".data.$1")" = "$2" ]
}
x_tcp_stream() {
    k_stream "{\"name\":\"$1\",\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"port_first\":$2,\"backend_ids\":[\"$3\"]${4:+,$4}}"
}
# With the default bounds a UDP session ends on the answer to each request
# (one response owed per request, 64 requests per session; Story 12.5
# D-b), so a request/response client opens a new backend session per
# query and nothing lives across an upgrade. Two responses owed per
# request are never all received from a backend that answers once, and
# no request bound means no retirement: the session lives until its idle
# timeout. Bounded responses keep the stream relay_in_flight rather than
# close, so a session the old generation keeps after a refused adoption
# (IV3) is not closed at its quiesce.
x_udp_stream() {
    k_stream "{\"name\":\"$1\",\"protocol\":\"udp\",\"listen_address\":\"0.0.0.0\",\"port_first\":$2,\"backend_ids\":[\"$3\"],\"udp\":{\"source_session_cap\":64,\"responses_per_request\":2,\"requests_per_session\":null}${4:+,$4}}"
}
# The preview of stream $1 as one compact object.
x_preview_of() {
    k_preview | jq -c --arg id "$1" \
        '[.data.streams[] | select(.stream_id == $id) | {established, on_upgrade, transfer, transfer_eligible, draining}][0]'
}
# Polls the preview of stream $1 until it equals $2 (10 s); prints the
# last answer and returns 0 on a match.
x_wait_preview() {
    local i p
    for i in $(seq 1 20); do
        p=$(x_preview_of "$1")
        [ "$p" = "$2" ] && break
        sleep 0.5
    done
    printf '%s' "$p"
    [ "$p" = "$2" ]
}
# Stream log rows of stream $1 into $X_DIR/logs-$1.json; x_count counts
# the rows a jq condition selects.
x_logs() { api_get "/api/v1/stream-logs?stream_id=$1&limit=10000" > "$X_DIR/logs-$1.json"; }
x_count() { jq -r "[.data.entries[] | select($2)] | length" "$X_DIR/logs-$1.json" 2>/dev/null; }
# Re-reads stream $1's rows until condition $2 selects at least $3 (or
# $4 seconds pass), leaving them in its file.
x_wait_rows() {
    local i
    for ((i = 0; i < ${4:-30} * 2; i++)); do
        x_logs "$1"
        [ "$(x_count "$1" "$2")" -ge "$3" ] 2>/dev/null && return 0
        sleep 0.5
    done
    return 1
}
x_metric() {
    k_series "$1" "stream_id=\"$2\"" "$3"
}
# The connections of TCP checker run $1 that the proxy closed under it.
x_closes() {
    local closes resets
    closes=$(xfer_field "$1" unexpected_closes)
    resets=$(xfer_field "$1" resets)
    echo $(( ${closes:-0} + ${resets:-0} ))
}

# The interactive SSH session of IV1: the remote shell answers every line
# it reads with `ack <line>` and exits on `bye`. Its stdin is a fifo this
# shell keeps open on fd 7, so one session is spoken to before and after
# the upgrade.
x_ssh_open() {
    mkfifo "$X_DIR/ssh.in"
    (
        ssh -T -i "$X_DIR/client_key" -p "$1" -o BatchMode=yes \
            -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o ConnectTimeout=10 "tester@${STREAM_HOST}" \
            'while IFS= read -r line; do [ "$line" = bye ] && exit 0; echo "ack $line"; done' \
            < "$X_DIR/ssh.in" > "$X_DIR/ssh.out" 2> "$X_DIR/ssh.err"
        echo $? > "$X_DIR/ssh.code"
    ) &
    X_SSH_BG=$!
    exec 7> "$X_DIR/ssh.in"
}
# Sends line $1 and returns 0 once its ack came back within $2 s (10).
x_ssh_say() {
    local i
    printf '%s\n' "$1" >&7 2>/dev/null || return 1
    for ((i = 0; i < ${2:-10} * 10; i++)); do
        grep -qx "ack $1" "$X_DIR/ssh.out" 2>/dev/null && return 0
        sleep 0.1
    done
    return 1
}
x_ssh_err() { tr '\r\n' '  ' < "$X_DIR/ssh.err" 2>/dev/null | head -c 300; }

# ---- IV1 and IV2, one upgrade -------------------------------------------
x_iv1_iv2() {
    local ssh_sid dns_sid start t0 p i n pings=0 code mark sources src_count
    local queries answered missing tr en tr_row en_row end
    if ! ssh_sid=$(x_tcp_stream x-iv1-ssh "$X_SSH_PORT" "$X_SSH_BID"); then
        k_fail "$X_IV1" "ssh stream: $ssh_sid"
        k_fail "$X_IV2" "not run: the ssh stream of its upgrade was refused"
        return
    fi
    X_STREAMS="$X_STREAMS $ssh_sid"
    # A UDP session idles out 5 s after the client stops, for its `ended`
    # row.
    if ! dns_sid=$(x_udp_stream x-iv2-dns "$X_DNS_PORT" "$X_DNS_BID" '"idle_timeout_s":5'); then
        k_fail "$X_IV2" "dns stream: $dns_sid"
        k_fail "$X_IV1" "not run: the dns stream of its upgrade was refused"
        return
    fi
    X_STREAMS="$X_STREAMS $dns_sid"
    if ! k_wait_bound "$ssh_sid" || ! k_wait_bound "$dns_sid"; then
        k_fail "$X_IV1" "streams not bound (ssh $(k_bind_state "$ssh_sid"), dns $(k_bind_state "$dns_sid"))"
        k_fail "$X_IV2" "streams not bound (ssh $(k_bind_state "$ssh_sid"), dns $(k_bind_state "$dns_sid"))"
        return
    fi

    start=$(k_now)
    x_ssh_open "$X_SSH_PORT"
    if x_ssh_say before-1 20; then
        k_ok "$X_IV1" "the SSH session answers through the stream"
    else
        k_fail "$X_IV1" "the SSH session never answered: $(x_ssh_err)"
    fi
    mark=$(xfer_dns_mark)
    xfer_start iv2 dns-client --target "${STREAM_HOST}:${X_DNS_PORT}" --name "$X_DNS_NAME" \
        --expect "$X_DNS_ADDR" --rate 20 --linger 2 --max-missing 0
    xfer_wait_ready iv2 || k_fail "$X_IV2" "the DNS client did not start: $(tail -n 3 "$XFER_DIR/iv2.log" 2>/dev/null | tr '\n' ' ')"
    sleep 3
    x_ssh_say before-2 || k_fail "$X_IV1" "line before-2 unanswered before the upgrade"

    if p=$(x_wait_preview "$ssh_sid" '{"established":1,"on_upgrade":"transfer","transfer":"transfer","transfer_eligible":1,"draining":0}'); then
        k_ok "$X_IV1" "preview: the ssh stream ${p}"
    else
        k_fail "$X_IV1" "preview of the ssh stream: ${p}"
    fi
    p=$(x_preview_of "$dns_sid" | jq -c '{established, on_upgrade, transfer, transfer_eligible}')
    if [ "$p" = '{"established":1,"on_upgrade":"transfer","transfer":"transfer","transfer_eligible":1}' ]; then
        k_ok "$X_IV2" "preview: the dns stream ${p}"
    else
        k_fail "$X_IV2" "preview of the dns stream: ${p}"
    fi

    t0=$(k_now)
    if ! x_upgrade none; then
        k_fail "$X_IV1" "upgrade: HTTP ${X_UPGRADE_CODE}, new pid '${X_PID}'"
        k_fail "$X_IV2" "upgrade: HTTP ${X_UPGRADE_CODE}, new pid '${X_PID}'"
    fi
    for n in 1 2 3; do
        if x_ssh_say "after-$n" 10; then
            pings=$((pings + 1))
        else
            k_fail "$X_IV1" "line after-$n unanswered at T0+$(( $(k_now) - t0 )) s: $(x_ssh_err)"
        fi
        sleep 4
    done
    [ "$pings" = 3 ] && k_ok "$X_IV1" "the same session answered 3 lines after the upgrade to ${X_PID}, the last at T0+$(( $(k_now) - t0 )) s"

    xfer_stop iv2 60
    code=$?
    queries=$(xfer_field iv2 queries)
    answered=$(xfer_field iv2 answered)
    missing=$(xfer_field iv2 missing)
    if [ "$code" = 0 ]; then
        k_ok "$X_IV2" "the DNS client: $(xfer_summary iv2)"
    else
        k_fail "$X_IV2" "the DNS client: $(xfer_summary iv2) $(xfer_failures iv2 | head -n 3 | tr '\n' ' ')"
    fi
    sources=$(xfer_dns_sources "$mark" "$X_LORICA_IP")
    src_count=$(printf '%s\n' "$sources" | grep -c .)
    if [ "$src_count" = 1 ]; then
        k_ok "$X_IV2" "dnsmasq logged $(xfer_dns_queries "$mark") queries from one requester, ${sources}"
    else
        k_fail "$X_IV2" "dnsmasq logged ${src_count} requesters from Lorica: $(printf '%s' "$sources" | tr '\n' ' ')"
    fi

    printf 'bye\n' >&7 2>/dev/null
    exec 7>&-
    for i in $(seq 1 30); do
        [ -f "$X_DIR/ssh.code" ] && break
        sleep 0.5
    done
    end=$(k_now)
    if [ "$(cat "$X_DIR/ssh.code" 2>/dev/null)" = 0 ]; then
        k_ok "$X_IV1" "the session ended on its own at T0+$(( end - t0 )) s, ssh exit 0"
    else
        k_fail "$X_IV1" "the session did not end cleanly: exit $(cat "$X_DIR/ssh.code" 2>/dev/null || echo running), $(x_ssh_err)"
        kill "$X_SSH_BG" 2>/dev/null
    fi

    if x_settle "$X_PID" 90; then
        if [ "$(x_rep "$ssh_sid" transferred)" = 1 ] && [ "$(x_rep "$ssh_sid" closed)" = 0 ] \
            && [ "$(x_rep_transfer | jq -r '.applied')" = true ]; then
            k_ok "$X_IV1" "report: the ssh stream transferred 1, closed 0, transfer $(x_rep_transfer)"
        else
            k_fail "$X_IV1" "report: ssh transferred $(x_rep "$ssh_sid" transferred) closed $(x_rep "$ssh_sid" closed), transfer $(x_rep_transfer)"
        fi
        if [ "$(x_rep "$dns_sid" transferred)" = 1 ] && [ "$(x_rep "$dns_sid" closed)" = 0 ]; then
            k_ok "$X_IV2" "report: the dns stream transferred 1, closed 0"
        else
            k_fail "$X_IV2" "report: dns transferred $(x_rep "$dns_sid" transferred) closed $(x_rep "$dns_sid" closed)"
        fi
        p=$(x_metric lorica_hot_upgrade_stream_connections_total "$ssh_sid" 'outcome="transferred"')
        [ "$p" = 1 ] \
            && k_ok "$X_IV1" "new /metrics: hot_upgrade_stream_connections_total{outcome=transferred} 1" \
            || k_fail "$X_IV1" "new /metrics: hot_upgrade_stream_connections_total{outcome=transferred} '${p}'"
    else
        k_fail "$X_IV1" "no drain report from the old generation within 90 s: $(head -c 300 "$X_DIR/report.json")"
        k_fail "$X_IV2" "no drain report from the old generation within 90 s"
    fi

    # One `transferred` row, then one `ended` row whose counters are the
    # whole connection's: more bytes both ways than at the handover, and a
    # duration from accept, not from the adoption.
    x_wait_rows "$ssh_sid" '.entry == "ended"' 1 30
    tr=$(x_count "$ssh_sid" '.entry == "transferred"')
    en=$(x_count "$ssh_sid" '.entry == "ended"')
    tr_row=$(jq -c '[.data.entries[] | select(.entry == "transferred")][0] | {bytes_upload, bytes_download, client_port}' "$X_DIR/logs-$ssh_sid.json")
    en_row=$(jq -c '[.data.entries[] | select(.entry == "ended")][0] | {bytes_upload, bytes_download, client_port, duration_ms, end_reason}' "$X_DIR/logs-$ssh_sid.json")
    if [ "$tr" = 1 ] && [ "$en" = 1 ]; then
        k_ok "$X_IV1" "stream log: one transferred row ${tr_row}, one ended row ${en_row}"
    else
        k_fail "$X_IV1" "stream log: ${tr} transferred and ${en} ended rows (1 and 1 expected)"
    fi
    if jq -en --argjson t "$tr_row" --argjson e "$en_row" --argjson min "$(( (end - start - 3) * 1000 ))" \
        '$e.bytes_upload > $t.bytes_upload and $e.bytes_download > $t.bytes_download
         and $e.client_port == $t.client_port and $e.duration_ms >= $min
         and $e.end_reason != "drained_by_upgrade"' >/dev/null 2>&1; then
        k_ok "$X_IV1" "the ended row is cumulative: bytes past the transferred row's both ways, duration_ms from accept"
        k_note "$X_IV1" "one SSH session answered 2 lines before and 3 after the upgrade to ${X_PID}; 1 transferred row ${tr_row}, 1 ended row ${en_row}; report transferred 1"
    else
        k_fail "$X_IV1" "the ended row is not cumulative: transferred ${tr_row}, ended ${en_row}, session ${start} to ${end}"
    fi

    x_wait_rows "$dns_sid" '.entry == "ended"' 1 30
    tr=$(x_count "$dns_sid" '.entry == "transferred"')
    en=$(x_count "$dns_sid" '.entry == "ended"')
    en_row=$(jq -c '[.data.entries[] | select(.entry == "ended")][0] | {datagrams_upload, datagrams_download, end_reason}' "$X_DIR/logs-$dns_sid.json")
    if [ "$tr" = 1 ] && [ "$en" = 1 ] \
        && [ "$(printf '%s' "$en_row" | jq -r '.datagrams_upload')" = "$queries" ]; then
        k_ok "$X_IV2" "stream log: one transferred row, one ended row ${en_row} counting all ${queries} queries"
        k_note "$X_IV2" "${queries} queries at 20/s across the upgrade to ${X_PID}, ${answered} answered, ${missing} missing, one backend requester ${sources}; 1 transferred and 1 ended row (${en_row})"
    else
        k_fail "$X_IV2" "stream log: ${tr} transferred and ${en} ended rows (1 and 1 expected), ended ${en_row}, ${queries} queries sent"
    fi
}

# ---- IV5: one stream opted out beside a transferring one ----------------
x_iv5_opt_out() {
    local on_sid opt_sid p t0 code_on code_opt closes
    x_setting worker_drain_timeout_s 8 || { k_fail "$X_IV5OPT" "worker_drain_timeout_s could not be set to 8"; return; }
    if ! on_sid=$(x_tcp_stream x-iv5-on "$X_IV5_ON_PORT" "$X_TCP_BID"); then
        k_fail "$X_IV5OPT" "transferring stream: $on_sid"
        return
    fi
    X_STREAMS="$X_STREAMS $on_sid"
    if ! opt_sid=$(x_tcp_stream x-iv5-opt "$X_IV5_OPT_PORT" "$X_TCP_BID" '"transfer_on_upgrade":false'); then
        k_fail "$X_IV5OPT" "opted-out stream: $opt_sid"
        return
    fi
    X_STREAMS="$X_STREAMS $opt_sid"
    if ! k_wait_bound "$on_sid" || ! k_wait_bound "$opt_sid"; then
        k_fail "$X_IV5OPT" "streams not bound (on $(k_bind_state "$on_sid"), opted out $(k_bind_state "$opt_sid"))"
        return
    fi
    xfer_start iv5on tcp-client --target "${STREAM_HOST}:${X_IV5_ON_PORT}" --connections 3 \
        --rate 16384 --tail 16384 --no-reconnect --read-timeout 30 --drain-timeout 60
    xfer_start iv5opt tcp-client --target "${STREAM_HOST}:${X_IV5_OPT_PORT}" --connections 3 \
        --rate 16384 --tail 16384 --no-reconnect --read-timeout 30 --drain-timeout 30
    xfer_wait_ready iv5on && xfer_wait_ready iv5opt \
        || k_fail "$X_IV5OPT" "the TCP clients did not start"
    sleep 2
    if p=$(x_wait_preview "$on_sid" '{"established":3,"on_upgrade":"transfer","transfer":"transfer","transfer_eligible":3,"draining":0}'); then
        k_ok "$X_IV5OPT" "preview: the transferring stream ${p}"
    else
        k_fail "$X_IV5OPT" "preview of the transferring stream: ${p}"
    fi
    if p=$(x_wait_preview "$opt_sid" '{"established":3,"on_upgrade":"drain","transfer":"stream_setting","transfer_eligible":0,"draining":3}'); then
        k_ok "$X_IV5OPT" "preview: the opted-out stream ${p}"
    else
        k_fail "$X_IV5OPT" "preview of the opted-out stream: ${p}"
    fi

    t0=$(k_now)
    if ! x_upgrade none; then
        k_fail "$X_IV5OPT" "upgrade: HTTP ${X_UPGRADE_CODE}, new pid '${X_PID}'"
        return
    fi
    # Past the drain (8 s from the old supervisor's decision): the
    # opted-out connections are cut by now, the others still run.
    k_sleep_until $(( t0 + 18 ))
    xfer_stop iv5on 60
    code_on=$?
    xfer_stop iv5opt 30
    code_opt=$?
    if [ "$code_on" = 0 ] && [ "$(xfer_field iv5on verified)" = 3 ]; then
        k_ok "$X_IV5OPT" "the transferring stream's connections verified: $(xfer_summary iv5on)"
    else
        k_fail "$X_IV5OPT" "the transferring stream's client: $(xfer_summary iv5on) $(xfer_failures iv5on | head -n 3 | tr '\n' ' ')"
    fi
    closes=$(x_closes iv5opt)
    if [ "$code_opt" != 0 ] && [ "$(xfer_field iv5opt verified)" = 0 ] && [ "$closes" = 3 ] \
        && [ "$(xfer_field iv5opt mismatches)" = 0 ]; then
        k_ok "$X_IV5OPT" "the opted-out stream's 3 connections were closed by the drain, no byte wrong"
    else
        k_fail "$X_IV5OPT" "the opted-out stream's client (3 drained closes expected): $(xfer_summary iv5opt)"
    fi

    if x_settle "$X_PID" 60; then
        if [ "$(x_rep "$on_sid" transferred)" = 3 ] && [ "$(x_rep "$on_sid" closed)" = 0 ] \
            && [ "$(x_rep "$opt_sid" transferred)" = 0 ] && [ "$(x_rep "$opt_sid" closed)" = 3 ] \
            && [ "$(x_rep_transfer | jq -r '.applied')" = true ]; then
            k_ok "$X_IV5OPT" "report: transferring stream transferred 3 closed 0, opted-out stream transferred 0 closed 3, transfer $(x_rep_transfer)"
        else
            k_fail "$X_IV5OPT" "report: on transferred $(x_rep "$on_sid" transferred) closed $(x_rep "$on_sid" closed), opted out transferred $(x_rep "$opt_sid" transferred) closed $(x_rep "$opt_sid" closed), transfer $(x_rep_transfer)"
        fi
    else
        k_fail "$X_IV5OPT" "no drain report from the old generation within 60 s"
    fi
    x_wait_rows "$on_sid" '.entry == "ended"' 3 30
    x_wait_rows "$opt_sid" '.end_reason == "drained_by_upgrade"' 3 30
    if [ "$(x_count "$on_sid" '.entry == "transferred"')" = 3 ] && [ "$(x_count "$on_sid" '.entry == "ended"')" = 3 ] \
        && [ "$(x_count "$on_sid" '.end_reason == "drained_by_upgrade"')" = 0 ] \
        && [ "$(x_count "$opt_sid" '.entry == "transferred"')" = 0 ] \
        && [ "$(x_count "$opt_sid" '.end_reason == "drained_by_upgrade"')" = 3 ]; then
        k_ok "$X_IV5OPT" "stream log: 3 transferred and 3 ended rows on one stream, 3 drained_by_upgrade and no transferred row on the other"
        k_note "$X_IV5OPT" "one upgrade, drain 8 s: the transferring stream's 3 connections crossed and verified, the opted-out stream's 3 drained_by_upgrade; preview and report per stream as expected"
    else
        k_fail "$X_IV5OPT" "stream log: on stream transferred $(x_count "$on_sid" '.entry == "transferred"') ended $(x_count "$on_sid" '.entry == "ended"'), opted-out stream transferred $(x_count "$opt_sid" '.entry == "transferred"') drained $(x_count "$opt_sid" '.end_reason == "drained_by_upgrade"')"
    fi
}

# ---- IV3, TCP: the transfer fails mid-way --------------------------------
x_iv3_tcp() {
    local sid p code
    x_setting worker_drain_timeout_s 60 || { k_fail "$X_IV3T" "worker_drain_timeout_s could not be set to 60"; return; }
    if ! sid=$(x_tcp_stream x-iv3-tcp "$X_IV3_TCP_PORT" "$X_TCP_BID"); then
        k_fail "$X_IV3T" "stream: $sid"
        return
    fi
    X_STREAMS="$X_STREAMS $sid"
    k_wait_bound "$sid" || { k_fail "$X_IV3T" "stream not bound: $(k_bind_state "$sid")"; return; }
    # Six connections, so both worker slots most likely hold one: each new
    # worker injects the fault on its own pair.
    xfer_start iv3t tcp-client --target "${STREAM_HOST}:${X_IV3_TCP_PORT}" --connections 6 \
        --rate 32768 --tail 65536 --no-reconnect --read-timeout 30 --drain-timeout 90
    xfer_wait_ready iv3t || k_fail "$X_IV3T" "the TCP client did not start"
    sleep 3
    if p=$(x_wait_preview "$sid" '{"established":6,"on_upgrade":"transfer","transfer":"transfer","transfer_eligible":6,"draining":0}'); then
        k_ok "$X_IV3T" "preview: ${p}"
    else
        k_fail "$X_IV3T" "preview: ${p}"
    fi
    if ! x_upgrade fail-mid-way; then
        k_fail "$X_IV3T" "upgrade: HTTP ${X_UPGRADE_CODE}, new pid '${X_PID}'"
        return
    fi
    # The old generation resumed them; they keep flowing there, well
    # inside the 60 s drain, then end on the client's FIN.
    sleep 10
    xfer_stop iv3t 90
    code=$?
    if [ "$code" = 0 ] && [ "$(xfer_field iv3t verified)" = 6 ]; then
        k_ok "$X_IV3T" "every connection completed, checked both ways: $(xfer_summary iv3t)"
    else
        k_fail "$X_IV3T" "the TCP client: $(xfer_summary iv3t) $(xfer_failures iv3t | head -n 3 | tr '\n' ' ')"
    fi
    if x_settle "$X_PID" 120; then
        # Every pair that had a connection aborted; one that had none is
        # idle; none committed.
        if [ "$(x_rep "$sid" transferred)" = 0 ] && [ "$(x_rep "$sid" closed)" = 0 ] \
            && [ "$(x_rep "$sid" finished)" = 6 ] \
            && x_rep_transfer | jq -e '.pairs_aborted >= 1 and .pairs_committed == 0' >/dev/null 2>&1; then
            k_ok "$X_IV3T" "report: transferred 0, closed 0, finished 6 (drained on the old generation, ended on their own), transfer $(x_rep_transfer)"
        else
            k_fail "$X_IV3T" "report: transferred $(x_rep "$sid" transferred) closed $(x_rep "$sid" closed) finished $(x_rep "$sid" finished), transfer $(x_rep_transfer)"
        fi
    else
        k_fail "$X_IV3T" "no drain report from the old generation within 120 s"
    fi
    x_wait_rows "$sid" '.entry == "ended"' 6 30
    if [ "$(x_count "$sid" '.entry == "transferred"')" = 0 ] && [ "$(x_count "$sid" '.entry == "ended"')" = 6 ] \
        && [ "$(x_count "$sid" '.end_reason == "drained_by_upgrade"')" = 0 ]; then
        k_ok "$X_IV3T" "stream log: no transferred row, 6 ended rows, none drained_by_upgrade"
        k_note "$X_IV3T" "LORICA_TRANSFER_FAULT=fail-mid-way: 6 connections resumed on the old generation, verified both ways ($(xfer_field iv3t bytes_c2b) B up, $(xfer_field iv3t bytes_b2c) B down), report finished 6, no transferred row"
    else
        k_fail "$X_IV3T" "stream log: transferred $(x_count "$sid" '.entry == "transferred"'), ended $(x_count "$sid" '.entry == "ended"'), drained_by_upgrade $(x_count "$sid" '.end_reason == "drained_by_upgrade"')"
    fi
}

# ---- IV3, UDP: the new worker refuses the session ------------------------
x_iv3_udp() {
    local sid p code missing dropped overflow queued
    x_setting worker_drain_timeout_s 60 || { k_fail "$X_IV3U" "worker_drain_timeout_s could not be set to 60"; return; }
    if ! sid=$(x_udp_stream x-iv3-udp "$X_IV3_UDP_PORT" "$X_UDP_BID" '"idle_timeout_s":5'); then
        k_fail "$X_IV3U" "stream: $sid"
        return
    fi
    X_STREAMS="$X_STREAMS $sid"
    k_wait_bound "$sid" || { k_fail "$X_IV3U" "stream not bound: $(k_bind_state "$sid")"; return; }
    # One client, so its session is the first and only one its new worker
    # is offered, the one `refuse-first-udp` refuses.
    xfer_start iv3u udp-client --target "${STREAM_HOST}:${X_IV3_UDP_PORT}" --clients 1 --rate 50 \
        --max-missing -1 --linger 2 --backend-query "${X_XFER_IP}:${XFER_UDP_BACKEND_PORT}"
    xfer_wait_ready iv3u || k_fail "$X_IV3U" "the UDP client did not start"
    sleep 3
    p=$(x_preview_of "$sid" | jq -c '{established, on_upgrade, transfer, transfer_eligible}')
    if [ "$p" = '{"established":1,"on_upgrade":"transfer","transfer":"transfer","transfer_eligible":1}' ]; then
        k_ok "$X_IV3U" "preview: ${p}"
    else
        k_fail "$X_IV3U" "preview: ${p}"
    fi
    if ! x_upgrade refuse-first-udp; then
        k_fail "$X_IV3U" "upgrade: HTTP ${X_UPGRADE_CODE}, new pid '${X_PID}'"
        return
    fi
    # The client stops well inside the 60 s drain, before the kept session
    # could end and a new one open on the new generation.
    sleep 10
    xfer_stop iv3u 60
    code=$?
    if [ "$code" = 0 ] && [ "$(xfer_field iv3u sources_max)" = 1 ] && [ "$(xfer_field iv3u backend_clients)" = 1 ]; then
        k_ok "$X_IV3U" "one backend source port for the whole run, no duplicate: $(xfer_summary iv3u)"
    else
        k_fail "$X_IV3U" "the UDP client: $(xfer_summary iv3u) $(xfer_failures iv3u | head -n 3 | tr '\n' ' ')"
    fi
    if x_settle "$X_PID" 90; then
        [ "$(x_rep "$sid" transferred)" = 0 ] \
            && k_ok "$X_IV3U" "report: the session was not transferred (kept by the old generation)" \
            || k_fail "$X_IV3U" "report: transferred $(x_rep "$sid" transferred), transfer $(x_rep_transfer)"
    else
        k_fail "$X_IV3U" "no drain report from the old generation within 90 s"
    fi
    # What the new generation dropped on the way to the kept session, or
    # on its full slot queue, is counted; anything else unanswered is a
    # loss nobody counted.
    missing=$(xfer_field iv3u missing)
    queued=$(x_metric lorica_stream_datagrams_dropped_total "$sid" 'reason="forward_queue_full"')
    overflow=$(x_metric lorica_stream_datagrams_dropped_total "$sid" 'reason="slot_overflow"')
    dropped=$(( ${queued:-0} + ${overflow:-0} ))
    if [ "${missing:-x}" -le "$dropped" ] 2>/dev/null; then
        k_ok "$X_IV3U" "the session kept answering through the old generation: ${missing} unanswered, ${dropped} counted drops"
    else
        k_fail "$X_IV3U" "${missing} requests unanswered, only ${dropped} counted (forward_queue_full ${queued:-0}, slot_overflow ${overflow:-0})"
    fi
    x_wait_rows "$sid" '.entry == "ended"' 1 30
    if [ "$(x_count "$sid" '.entry == "transferred"')" = 0 ] && [ "$(x_count "$sid" '.entry == "ended"')" = 1 ]; then
        k_ok "$X_IV3U" "stream log: no transferred row, one ended row (one backend session)"
        k_note "$X_IV3U" "LORICA_TRANSFER_FAULT=refuse-first-udp: the session stayed with the old generation, $(xfer_field iv3u answered) of $(xfer_field iv3u sent) answered from one backend source port, ${dropped} counted drops, no transferred row, one ended row"
    else
        k_fail "$X_IV3U" "stream log: transferred $(x_count "$sid" '.entry == "transferred"'), ended $(x_count "$sid" '.entry == "ended"') (0 and 1 expected)"
    fi
}

# ---- IV5: the node switch off --------------------------------------------
x_iv5_switch_off() {
    local sid p t0 code closes drained
    x_setting worker_drain_timeout_s 8 || { k_fail "$X_IV5OFF" "worker_drain_timeout_s could not be set to 8"; return; }
    x_setting stream_transfer_on_upgrade false || { k_fail "$X_IV5OFF" "stream_transfer_on_upgrade could not be set to false"; return; }
    if ! sid=$(x_tcp_stream x-iv5-off "$X_IV5_OFF_PORT" "$X_TCP_BID"); then
        k_fail "$X_IV5OFF" "stream: $sid"
        return
    fi
    X_STREAMS="$X_STREAMS $sid"
    k_wait_bound "$sid" || { k_fail "$X_IV5OFF" "stream not bound: $(k_bind_state "$sid")"; return; }
    xfer_start iv5off tcp-client --target "${STREAM_HOST}:${X_IV5_OFF_PORT}" --connections 4 \
        --rate 16384 --tail 16384 --no-reconnect --read-timeout 30 --drain-timeout 30
    xfer_wait_ready iv5off || k_fail "$X_IV5OFF" "the TCP client did not start"
    sleep 2
    if p=$(x_wait_preview "$sid" '{"established":4,"on_upgrade":"drain","transfer":"node_switch","transfer_eligible":0,"draining":4}'); then
        k_ok "$X_IV5OFF" "preview: ${p}"
    else
        k_fail "$X_IV5OFF" "preview: ${p}"
    fi
    t0=$(k_now)
    if ! x_upgrade none; then
        k_fail "$X_IV5OFF" "upgrade: HTTP ${X_UPGRADE_CODE}, new pid '${X_PID}'"
        return
    fi
    k_sleep_until $(( t0 + 18 ))
    xfer_stop iv5off 30
    code=$?
    closes=$(x_closes iv5off)
    if [ "$code" != 0 ] && [ "$(xfer_field iv5off verified)" = 0 ] && [ "$closes" = 4 ] \
        && [ "$(xfer_field iv5off mismatches)" = 0 ]; then
        k_ok "$X_IV5OFF" "all 4 connections were closed by the drain, no byte wrong before"
    else
        k_fail "$X_IV5OFF" "the TCP client (4 drained closes expected): $(xfer_summary iv5off)"
    fi
    if x_settle "$X_PID" 60; then
        if [ "$(x_rep_transfer | jq -c '{applied, skipped}')" = '{"applied":false,"skipped":"node_switch"}' ] \
            && [ "$(x_rep "$sid" closed)" = 4 ] && [ "$(x_rep "$sid" transferred)" = 0 ]; then
            k_ok "$X_IV5OFF" "report: transfer $(x_rep_transfer), closed 4, transferred 0"
        else
            k_fail "$X_IV5OFF" "report: transfer $(x_rep_transfer), closed $(x_rep "$sid" closed), transferred $(x_rep "$sid" transferred)"
        fi
        drained=$(x_metric lorica_hot_upgrade_stream_connections_total "$sid" 'outcome="drained"')
        [ "$drained" = 4 ] \
            && k_ok "$X_IV5OFF" "new /metrics: hot_upgrade_stream_connections_total{outcome=drained} 4" \
            || k_fail "$X_IV5OFF" "new /metrics: hot_upgrade_stream_connections_total{outcome=drained} '${drained}'"
    else
        k_fail "$X_IV5OFF" "no drain report from the old generation within 60 s"
    fi
    x_wait_rows "$sid" '.end_reason == "drained_by_upgrade"' 4 30
    if [ "$(x_count "$sid" '.end_reason == "drained_by_upgrade"')" = 4 ] && [ "$(x_count "$sid" '.entry == "transferred"')" = 0 ]; then
        k_ok "$X_IV5OFF" "stream log: 4 rows drained_by_upgrade, no transferred row"
        k_note "$X_IV5OFF" "stream_transfer_on_upgrade false, drain 8 s: preview decided by node_switch, 4 of 4 connections drained_by_upgrade, report applied false skipped node_switch, no transferred row"
    else
        k_fail "$X_IV5OFF" "stream log: drained_by_upgrade $(x_count "$sid" '.end_reason == "drained_by_upgrade"'), transferred $(x_count "$sid" '.entry == "transferred"') (4 and 0 expected)"
    fi
}

# ---- IV4: 50 upgrades under netem ----------------------------------------
x_iv4() {
    local tcp_sid udp_sid dev p i t pid o m ovf=0 done_n=0 bad="" tt tu ct cu sum_t=0 sum_u=0
    local code_t code_u missing secs=() stats rows_t rows_u rcvbuf
    x_setting worker_drain_timeout_s 30 || { k_fail "$X_IV4" "worker_drain_timeout_s could not be set to 30"; return; }
    if ! tcp_sid=$(x_tcp_stream x-iv4-tcp "$X_IV4_TCP_PORT" "$X_TCP_BID"); then
        k_fail "$X_IV4" "tcp stream: $tcp_sid"
        return
    fi
    X_STREAMS="$X_STREAMS $tcp_sid"
    if ! udp_sid=$(x_udp_stream x-iv4-udp "$X_IV4_UDP_PORT" "$X_UDP_BID"); then
        k_fail "$X_IV4" "udp stream: $udp_sid"
        return
    fi
    X_STREAMS="$X_STREAMS $udp_sid"
    if ! k_wait_bound "$tcp_sid" || ! k_wait_bound "$udp_sid"; then
        k_fail "$X_IV4" "streams not bound (tcp $(k_bind_state "$tcp_sid"), udp $(k_bind_state "$udp_sid"))"
        return
    fi
    dev=$(xfer_dev_to "$STREAM_HOST")
    if ! xfer_netem_apply "$dev" tcp "$X_NETEM" "$X_IV4_TCP_PORT"; then
        k_fail "$X_IV4" "netem could not shape ${dev:-no device} towards port ${X_IV4_TCP_PORT}"
        xfer_netem_clear "$dev"
        return
    fi
    # Eight connections at 32 KiB/s each way; two half-close after 5 s and
    # then receive a paced tail of two minutes, so half-closed connections
    # cross the first twenty-odd upgrades. Eight UDP clients at 50
    # requests/s, one socket each.
    xfer_start iv4t tcp-client --target "${STREAM_HOST}:${X_IV4_TCP_PORT}" --connections 8 \
        --rate 32768 --tail 65536 --early-fin 2 --early-fin-after 5 --early-tail $((32768 * 120)) \
        --read-timeout 60 --drain-timeout 240
    xfer_start iv4u udp-client --target "${STREAM_HOST}:${X_IV4_UDP_PORT}" --clients 8 --rate 50 \
        --max-missing -1 --linger 3 --backend-query "${X_XFER_IP}:${XFER_UDP_BACKEND_PORT}"
    if ! xfer_wait_ready iv4t || ! xfer_wait_ready iv4u; then
        k_fail "$X_IV4" "the clients did not start: $(tail -n 2 "$XFER_DIR/iv4t.log" "$XFER_DIR/iv4u.log" 2>/dev/null | tr '\n' ' ')"
    fi
    sleep 3
    p=$(x_preview_of "$tcp_sid")
    [ "$(printf '%s' "$p" | jq -c '{on_upgrade, transfer}')" = '{"on_upgrade":"transfer","transfer":"transfer"}' ] \
        && k_ok "$X_IV4" "preview: the tcp stream ${p}" \
        || k_fail "$X_IV4" "preview of the tcp stream: ${p}"
    p=$(x_preview_of "$udp_sid")
    [ "$(printf '%s' "$p" | jq -c '{established, on_upgrade, transfer, transfer_eligible}')" \
        = '{"established":8,"on_upgrade":"transfer","transfer":"transfer","transfer_eligible":8}' ] \
        && k_ok "$X_IV4" "preview: the udp stream ${p}" \
        || k_fail "$X_IV4" "preview of the udp stream: ${p}"

    # Each generation's slot overflow count over its life arrives in the
    # drain report its successor receives (StreamDrainCounts.slot_overflow),
    # drops counted after its last scrape included; the last generation's
    # is its served counter. Every drop is counted by one generation (the
    # old one until its park, the new one from its transfer's end), so the
    # sum is every drop of the run.
    for ((i = 1; i <= X_UPGRADES; i++)); do
        pid=$(system_pid)
        t=$(k_now)
        if ! x_upgrade none; then
            bad="upgrade ${i}: HTTP ${X_UPGRADE_CODE}, new pid '${X_PID}'"
            break
        fi
        if ! x_settle "$X_PID" 90; then
            bad="upgrade ${i}: the generation ${pid} sent no drain report within 90 s"
            break
        fi
        secs+=($(( $(k_now) - t )))
        tt=$(x_rep "$tcp_sid" transferred)
        tu=$(x_rep "$udp_sid" transferred)
        ct=$(x_rep "$tcp_sid" closed)
        cu=$(x_rep "$udp_sid" closed)
        sum_t=$((sum_t + tt))
        sum_u=$((sum_u + tu))
        o=$(x_rep "$udp_sid" slot_overflow)
        ovf=$((ovf + ${o:-0}))
        # The new process serves the report's count, as a series only
        # once its predecessor counted a drop.
        m=$(x_metric lorica_hot_upgrade_stream_slot_overflow_total "$udp_sid" "")
        if [ "${m:-0}" != "${o:-0}" ]; then
            bad="upgrade ${i} (${pid} -> ${X_PID}): report slot_overflow ${o:-0} but lorica_hot_upgrade_stream_slot_overflow_total ${m:-absent}"
            break
        fi
        if [ "$ct" != 0 ] || [ "$cu" != 0 ] || [ "$tt" = 0 ] || [ "$tu" = 0 ] \
            || ! x_rep_transfer | jq -e '.applied and .pairs_aborted == 0' >/dev/null 2>&1; then
            bad="upgrade ${i} (${pid} -> ${X_PID}): tcp transferred ${tt} closed ${ct}, udp transferred ${tu} closed ${cu}, transfer $(x_rep_transfer)"
            break
        fi
        done_n=$i
    done
    xfer_stop iv4t 300
    code_t=$?
    xfer_stop iv4u 60
    code_u=$?
    o=$(x_metric lorica_stream_datagrams_dropped_total "$udp_sid" 'reason="slot_overflow"')
    ovf=$((ovf + ${o:-0}))
    stats=$(xfer_netem_stats "$dev" | tr -s ' \n' '  ')
    # The slot receive buffer in force (the kernel caps the request at
    # net.core.rmem_max), which bounds what a handover pause can queue.
    rcvbuf=$(x_metric lorica_stream_udp_slot_rcvbuf_bytes "$udp_sid" "")
    xfer_netem_clear "$dev"

    if [ "$done_n" = "$X_UPGRADES" ]; then
        k_ok "$X_IV4" "${X_UPGRADES} upgrades, each transferring both streams and draining nothing (${sum_t} TCP and ${sum_u} UDP transfers); seconds per upgrade min/avg/max $(printf '%s\n' "${secs[@]}" | awk '{s+=$1; if(NR==1||$1<m)m=$1; if($1>M)M=$1} END {printf "%d/%.1f/%d", m, s/NR, M}')"
    else
        k_fail "$X_IV4" "stopped after ${done_n} of ${X_UPGRADES} upgrades: ${bad}"
    fi
    if [ "$code_t" = 0 ] && [ "$(xfer_field iv4t verified)" = "$(xfer_field iv4t connections)" ] \
        && [ "$(xfer_field iv4t half_closed)" -ge 2 ] 2>/dev/null; then
        k_ok "$X_IV4" "TCP checked both ways, no byte lost, duplicated or reordered: $(xfer_summary iv4t)"
    else
        k_fail "$X_IV4" "the TCP client: $(xfer_summary iv4t) $(xfer_failures iv4t | head -n 5 | tr '\n' ' ')"
    fi
    if [ "$code_u" = 0 ] && [ "$(xfer_field iv4u sources_max)" = 1 ] && [ "$(xfer_field iv4u backend_clients)" = 8 ]; then
        k_ok "$X_IV4" "UDP: one backend source port per client, no duplicate: $(xfer_summary iv4u)"
    else
        k_fail "$X_IV4" "the UDP client: $(xfer_summary iv4u) $(xfer_failures iv4u | head -n 5 | tr '\n' ' ')"
    fi
    # Every unanswered request must be one Lorica counted on a full slot
    # queue: the slot_overflow of each replaced generation's drain report
    # plus the last generation's
    # lorica_stream_datagrams_dropped_total{reason="slot_overflow"}
    # (DatagramDropReason::SlotOverflow, published through
    # lorica-api/src/stream_metrics.rs).
    missing=$(xfer_field iv4u missing)
    if [ "${missing:-x}" = "$ovf" ]; then
        k_ok "$X_IV4" "UDP: ${missing} requests unanswered, ${ovf} counted as slot_overflow"
    else
        k_fail "$X_IV4" "UDP: ${missing} requests unanswered but ${ovf} counted as slot_overflow"
    fi
    x_wait_rows "$udp_sid" '.entry == "ended"' 8 40
    x_wait_rows "$tcp_sid" '.entry == "ended"' "$(xfer_field iv4t connections)" 30
    rows_t=$(x_count "$tcp_sid" '.entry == "transferred"')
    rows_u=$(x_count "$udp_sid" '.entry == "transferred"')
    if [ "$rows_t" = "$sum_t" ] && [ "$rows_u" = "$sum_u" ] \
        && [ "$(x_count "$tcp_sid" '.entry == "ended"')" = "$(xfer_field iv4t connections)" ] \
        && [ "$(x_count "$udp_sid" '.entry == "ended"')" = 8 ] \
        && [ "$(x_count "$tcp_sid" '.end_reason == "drained_by_upgrade"')" = 0 ] \
        && [ "$(x_count "$udp_sid" '.end_reason == "drained_by_upgrade"')" = 0 ]; then
        k_ok "$X_IV4" "stream log: ${rows_t} and ${rows_u} transferred rows as reported, one ended row per connection and per session, none drained_by_upgrade"
        k_note "$X_IV4" "${X_UPGRADES} upgrades under netem '${X_NETEM}' on TCP :${X_IV4_TCP_PORT} (${stats}); TCP $(xfer_field iv4t verified) connections verified, $(xfer_field iv4t half_closed) half-closed, $(xfer_field iv4t bytes_c2b) B up, $(xfer_field iv4t bytes_b2c) B down; UDP $(xfer_field iv4u sent) sent, ${missing} unanswered = ${ovf} slot_overflow (slot rcvbuf ${rcvbuf:-unreported} B), one source port per client; ${sum_t} TCP and ${sum_u} UDP transfers"
    else
        k_fail "$X_IV4" "stream log: transferred tcp ${rows_t} (report ${sum_t}) udp ${rows_u} (report ${sum_u}), ended tcp $(x_count "$tcp_sid" '.entry == "ended"') of $(xfer_field iv4t connections), udp $(x_count "$udp_sid" '.entry == "ended"') of 8, drained tcp $(x_count "$tcp_sid" '.end_reason == "drained_by_upgrade"') udp $(x_count "$udp_sid" '.end_reason == "drained_by_upgrade"')"
    fi
}

# ---- Setup ------------------------------------------------------------
X_SETUP=ok
for i in $(seq 1 180); do
    [ "$(k_preview | jq -r '.data.previous_generation')" = null ] && break
    sleep 1
done
[ "$(k_preview | jq -r '.data.previous_generation')" = null ] \
    || { k_fail_all "an earlier generation still drains after 180 s"; X_SETUP=failed; }
X_DRAIN_BEFORE=$(api_get /api/v1/settings | jq -r '.data.worker_drain_timeout_s')
x_setting stream_transfer_on_upgrade true \
    || { k_fail_all "stream_transfer_on_upgrade could not be set to true"; X_SETUP=failed; }
for fault in none fail-mid-way refuse-first-udp; do
    x_wrapper "$fault" || { k_fail_all "could not write and sign the upgrade script of ${fault}"; X_SETUP=failed; }
done
cp /shared/ssh-client-key "$X_DIR/client_key" 2>/dev/null && chmod 0600 "$X_DIR/client_key"
[ -s "$X_DIR/client_key" ] || { k_fail_all "the ssh backend published no client key"; X_SETUP=failed; }
X_LORICA_IP=$(k_ip "$STREAM_HOST")
X_XFER_IP=$(k_ip "$XFER_BACKEND_HOST")
X_DNS_IP=$(k_ip "$DNS_BACKEND_HOST")
X_SSH_IP=$(k_ip "$SSH_HOST")
X_TCP_BID=$(k_backend x-xfer-tcp "${X_XFER_IP}:${XFER_TCP_BACKEND_PORT}")
X_UDP_BID=$(k_backend x-xfer-udp "${X_XFER_IP}:${XFER_UDP_BACKEND_PORT}")
X_DNS_BID=$(k_backend x-dns "${X_DNS_IP}:53")
X_SSH_BID=$(k_backend x-ssh "${X_SSH_IP}:22")
if [ -n "$X_TCP_BID" ] && [ -n "$X_UDP_BID" ] && [ -n "$X_DNS_BID" ] && [ -n "$X_SSH_BID" ]; then
    ok "live-transfer backends: checked TCP and UDP ${X_XFER_IP}, dns ${X_DNS_IP}:53, ssh ${X_SSH_IP}:22"
else
    k_fail_all "backend create failed (tcp='$X_TCP_BID' udp='$X_UDP_BID' dns='$X_DNS_BID' ssh='$X_SSH_BID')"
    X_SETUP=failed
fi

# Each scenario starts from the node it left: the previous generation
# gone, its own streams removed.
x_next() {
    local sid
    for sid in $X_STREAMS; do
        case "$sid" in refused*) ;; *) api_del "/api/v1/streams/$sid" >/dev/null ;; esac
    done
    X_STREAMS=""
    for i in $(seq 1 120); do
        [ "$(k_preview | jq -r '.data.previous_generation')" = null ] && return 0
        sleep 1
    done
    return 1
}
if [ "$X_SETUP" = ok ]; then
    x_setting worker_drain_timeout_s 60 || k_fail_all "worker_drain_timeout_s could not be set to 60"
    x_iv1_iv2
    x_next || k_fail "$X_IV5OPT" "the old generation of the IV1 upgrade still drains after 120 s"
    x_iv5_opt_out
    x_next || k_fail "$X_IV3T" "the old generation of the opt-out upgrade still drains after 120 s"
    x_iv3_tcp
    x_next || k_fail "$X_IV3U" "the old generation of the IV3 TCP upgrade still drains after 120 s"
    x_iv3_udp
    x_next || k_fail "$X_IV5OFF" "the old generation of the IV3 UDP upgrade still drains after 120 s"
    x_iv5_switch_off
    x_setting stream_transfer_on_upgrade true || k_fail "$X_IV4" "stream_transfer_on_upgrade could not be set back to true"
    x_next || k_fail "$X_IV4" "the old generation of the switch-off upgrade still drains after 120 s"
    x_iv4
fi

# ---- Cleanup: checkers, streams, backends, settings ---------------------
for run in iv2 iv5on iv5opt iv3t iv3u iv5off iv4t iv4u; do
    [ -n "${XFER_PID[$run]:-}" ] && kill "${XFER_PID[$run]}" 2>/dev/null
done
kill "${X_SSH_BG:-}" 2>/dev/null
x_next >/dev/null
for bid in "${X_TCP_BID:-}" "${X_UDP_BID:-}" "${X_DNS_BID:-}" "${X_SSH_BID:-}"; do
    [ -n "$bid" ] && api_del "/api/v1/backends/$bid" >/dev/null
done
x_setting stream_transfer_on_upgrade true >/dev/null
case "$X_DRAIN_BEFORE" in
    ''|null) ;;
    *) x_setting worker_drain_timeout_s "$X_DRAIN_BEFORE" >/dev/null ;;
esac
trap - PIPE

# A failed transfer scenario is diagnosed from the generations' own
# account of each transfer, which only the node's log holds.
for name in $K_ALL; do
    if [ -n "${K_FAILED[$name]:-}" ]; then
        log "live transfer lines and warnings of the node log, for the failed 12.16 scenarios:"
        sed 's/\x1b\[[0-9;]*m//g' "$LORICA_LOG" 2>/dev/null \
            | grep -E 'live transfer|hot upgrade|WARN|ERROR' | tail -n 200 | cut -c1-400 | sed 's/^/  [node] /'
        break
    fi
done

for name in $K_ALL; do
    k_line "$name"
done

# =========================================================================
# Story 12.1 AC #3, the hot rollback (Story 12.12 D-h and Resolved 7,
# Lot L), against the released 1.11.2 since Story 12.13, then the forward
# upgrade from it back to this tree (Story 12.16). A TCP stream on `p2c`
# (Story 12.13's rollback case) and two streams that transfer, one TCP
# and one UDP, are bound; the released 1.11.2 binary (published on the
# shared volume by `hot-upgrade-baseline`) is signed with the smoke's key
# and uploaded as an upgrade, the rollback docs/hot-upgrade.md describes,
# under sustained HTTP traffic.
#
# The handoff must complete: a new pid serves a stream API whose streams
# carry no `transparent` field, so 1.11.2; no request failed; the route
# still answers; the `p2c` stream reads `least_conn` there and still
# forwards to its backend. Resolved 7 also accepted a refusal
# (`exec_failed`, the old generation serving on) because its target was
# then 1.10.7, which has no stream plane and must refuse a table holding
# stream sockets (docs/hot-upgrade.md, Rollback). 1.11.2 has the stream
# plane and reads that table, so a refusal is no longer an expected
# outcome: it fails, as do a crash, a failed request, a `p2c` stream
# 1.11.2 did not load, or the stream's listener lost to another use.
# Prints one `L4-SCENARIO` line for 12.1 AC #3 (Story 12.12 D-c).
#
# Story 12.16 AC 5 (`12.16-ac5-rollback-1.11.2-drains`): a checked TCP
# connection and a UDP session, both eligible and previewed `transfer`
# (the preview answers this binary's decision, it cannot know the
# target's), are open across the rollback and must drain:
# `drained_by_upgrade` rows read through 1.11.2's own API, 1.11.2's
# metrics counting them drained, the TCP client cut, and the 1.12
# supervisor's `no live transfer ... not_pulled` line (1.11.2 never asks
# for a channel). That log line is the report's `transfer` as the old
# generation decided it: 1.11.2 serves no report endpoint.
#
# Then the forward upgrade (`12.16-ac5-forward-from-1.11.2-drains`): from
# 1.11.2 back to this tree's binary, with a new connection and session
# open; they drain too, and the 1.12 side serves the 1.11.2 supervisor's
# report with `"transfer": null` (a 1.11.x report has no `transfer`,
# `DrainReport.transfer` is an `Option` serialized as null), the streams'
# `closed` counts and no `transferred`, and logs the previous generation
# drained with `transfer_applied` false. Neither upgrade may leave a
# `transferred` row, which this tree's API reads at the end. The node ends
# on this tree's binary.
# =========================================================================
log "=== 12.1 AC #3: hot rollback to 1.11.2 with a p2c TCP stream bound, and back ==="
HR_NAME=12.1-ac3-rollback-hot-1.11.2
HR_BIN=/shared/lorica-1.11.2
HR_PORT=7801
HRX_ROLL=12.16-ac5-rollback-1.11.2-drains
HRX_FWD=12.16-ac5-forward-from-1.11.2-drains
HRX_TCP_PORT=7811
HRX_UDP_PORT=5811
HRX_DRAIN=10
# Set by hr for the Story 12.16 checks that follow it.
HR_OUTCOME=""
HR_LOG_MARK=0
HRX_TCP_SID=""
HRX_UDP_SID=""
HRX_SETUP=""
hr_line() {
    echo "L4-SCENARIO $HR_NAME $1 $2"
    if [ "$1" = PASS ]; then ok "$HR_NAME: $2"; else fail "$HR_NAME: $2"; fi
}
# GET <path> on the management API into $HR_BODY, printing the status
# and logging in again on a 401: the replacement binary may not honour
# the session the smoke holds. Callers run it in a command substitution,
# so the body and the session live in files, not in variables.
HR_BODY=/tmp/hr_body
HR_SESSION=/tmp/hr_session
printf '%s' "$SESSION" > "$HR_SESSION"
hr_api() {
    local code
    code=$(curl -sk -o "$HR_BODY" -w '%{http_code}' -b "$(cat "$HR_SESSION")" "$API$1" 2>/dev/null || echo 000)
    if [ "$code" = 401 ]; then
        local hdr
        hdr=$(mktemp)
        curl -sk -o /dev/null -D "$hdr" "$API/api/v1/auth/login" -X POST -H "Content-Type: application/json" \
            -d "$(jq -nc --arg pw "${NEW_PW:-$ADMIN_PW}" '{username: "admin", password: $pw}')" 2>/dev/null || true
        # Whichever binary answers: releases before 1.11.1 name their
        # cookie lorica_session.
        grep -ioE '(__Host-)?lorica_session=[^;]+' "$hdr" | head -1 | tr -d '\r\n' > "$HR_SESSION"
        rm -f "$hdr"
        code=$(curl -sk -o "$HR_BODY" -w '%{http_code}' -b "$(cat "$HR_SESSION")" "$API$1" 2>/dev/null || echo 000)
    fi
    echo "$code"
}
# `<pid> <status of GET /api/v1/streams> <transparent>`, the last `yes`
# when the stream carries Story 12.13's `transparent` field, `no` when it
# does not, which is 1.11.2 (the version in /api/v1/system is MAJOR.MINOR
# and both binaries read 1.11 until the bump), `-` without a stream.
hr_generation() {
    local pid streams field=-
    [ "$(hr_api /api/v1/system)" = 200 ] && pid=$(jq -r '.data.proxy.pid // "-"' "$HR_BODY")
    rm -f "$HR_BODY"
    streams=$(hr_api /api/v1/streams)
    [ "$streams" = 200 ] && field=$(jq -r '(.data.streams // [])[0] | if . == null then "-" elif has("transparent") then "yes" else "no" end' "$HR_BODY")
    rm -f "$HR_BODY"
    echo "${pid:--} ${streams} ${field}"
}
# The balancing the node reads for stream $1 (`-` when it cannot).
hr_stream_lb() {
    local lb=-
    [ "$(hr_api /api/v1/streams)" = 200 ] \
        && lb=$(jq -r --arg id "$1" '[(.data.streams // [])[] | select(.id == $id)][0].load_balancing // "-"' "$HR_BODY")
    rm -f "$HR_BODY"
    echo "$lb"
}
hr_exec_failed() {
    local v
    if [ "$(hr_api /metrics)" = 200 ]; then
        v=$(grep '^lorica_hot_upgrade_total{' "$HR_BODY" | grep 'outcome="exec_failed"' | awk '{print $NF}' | head -1)
    fi
    rm -f "$HR_BODY"
    echo "${v:-0}"
}
# One HTTP request on the stream port with Host <host>: the status
# line's code, `refused`, or what else happened. Through the stream it
# reaches backend1, which answers any host; an HTTP proxy on the port
# would route by host instead.
hr_on_stream_port() {
    python3 - "$PROXY" "$HR_PORT" "$1" <<'PY'
import socket, sys
host = sys.argv[1].split("//", 1)[1].split(":", 1)[0]
try:
    s = socket.create_connection((host, int(sys.argv[2])), timeout=3)
except ConnectionRefusedError:
    print("refused")
    sys.exit(0)
except OSError as e:
    print(f"unreachable ({e.__class__.__name__})")
    sys.exit(0)
s.settimeout(3)
s.sendall(f"GET /healthz HTTP/1.0\r\nHost: {sys.argv[3]}\r\n\r\n".encode())
try:
    head = s.recv(256).decode("latin-1").split("\r\n")[0]
except OSError as e:
    head = f"no answer ({e.__class__.__name__})"
print(head.split(" ")[1] if head.startswith("HTTP/") else head or "closed")
PY
}
# How many `transferred` rows the stream log has for stream $1 (`-` when
# the API does not answer).
hr_transferred_rows() {
    local n=-
    [ "$(hr_api "/api/v1/stream-logs?stream_id=$1&limit=1000")" = 200 ] \
        && n=$(jq -r '[(.data.entries // [])[] | select(.entry == "transferred")] | length' "$HR_BODY")
    rm -f "$HR_BODY"
    echo "$n"
}
# How many lines of the node's log after line $1 say a supervisor skipped
# the live transfer because the new binary took no channel. The log may
# carry ANSI colour codes between a field's name and its value.
hr_transfer_not_pulled() {
    tail -n +"$(( $1 + 1 ))" "$LORICA_LOG" 2>/dev/null | grep 'no live transfer' | grep -c 'not_pulled'
}
# How many stream log rows of stream $1 end with reason $2, through
# whichever binary serves the API (`-` when it does not answer). The rows
# are filtered here too, whatever filters that binary honours.
hrx_rows() {
    local n=-
    [ "$(hr_api "/api/v1/stream-logs?stream_id=$1&limit=1000")" = 200 ] \
        && n=$(jq -r --arg id "$1" --arg r "$2" \
            '[(.data.entries // [])[] | select(.stream_id == $id and .end_reason == $r)] | length' "$HR_BODY")
    rm -f "$HR_BODY"
    echo "$n"
}
# The value of lorica_hot_upgrade_stream_connections_total for stream $1
# and outcome $2 on the serving binary's /metrics (0 when absent).
hrx_outcome_metric() {
    local v
    if [ "$(hr_api /metrics)" = 200 ]; then
        v=$(grep '^lorica_hot_upgrade_stream_connections_total{' "$HR_BODY" \
            | grep "stream_id=\"$1\"" | grep "outcome=\"$2\"" | awk '{print $NF}' | head -1)
    fi
    rm -f "$HR_BODY"
    echo "${v:-0}"
}
# How many lines of the node's log after line $1 say the new supervisor
# received a drain report with `transfer_applied` false, ANSI codes
# stripped, in the JSON or the text format.
hrx_report_not_applied() {
    tail -n +"$(( $1 + 1 ))" "$LORICA_LOG" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' \
        | grep 'the previous generation drained' | grep -cE 'transfer_applied("?:|=)false'
}
# Signs file $1 with the smoke's key and uploads it as an upgrade through
# whichever binary serves the API; prints the status.
hrx_upload() {
    local sig
    sig=$(openssl pkeyutl -sign -inkey "$PRIV_GOOD" -rawin -in "$1" 2>/dev/null | od -An -v -tx1 | tr -d ' \n')
    [ "${#sig}" = 128 ] || { echo sign_failed; return; }
    hr_api /api/v1/system >/dev/null
    rm -f "$HR_BODY"
    curl -sk -o /tmp/hrx_resp.json -w '%{http_code}' -b "$(cat "$HR_SESSION")" \
        -F "binary=@${1};type=application/octet-stream" -F "signature=${sig}" \
        "$API/api/v1/system/upgrade" 2>/dev/null || echo 000
}
hr() {
    local i ids backend_ip backend stream through preview expected sig code exec_before before after v consec=0 \
        outcome="" total failed after_route after_api after_unrouted after_routed exec_after after_lb \
        log_mark moved not_pulled xt_backend xu_backend p
    for i in $(seq 1 60); do
        [ -s "$HR_BIN" ] && break
        sleep 1
    done
    [ -s "$HR_BIN" ] || { hr_line FAIL "the 1.11.2 binary was not published at ${HR_BIN}"; HRX_SETUP="the 1.11.2 binary was not published"; return; }

    # Only this section's streams on the node: an earlier section's would
    # change what the handoff table carries.
    [ "$(hr_api /api/v1/streams)" = 200 ] && ids=$(jq -r '(.data.streams // [])[].id' "$HR_BODY")
    rm -f "$HR_BODY"
    for i in $ids; do api_del "/api/v1/streams/$i" >/dev/null; done
    backend_ip=$(python3 -c 'import socket, sys; print(socket.gethostbyname(sys.argv[1]))' "${BACKEND1%%:*}")
    backend=$(api_post /api/v1/backends "{\"address\":\"${backend_ip}:${BACKEND1##*:}\",\"health_check_enabled\":false}" | jq -r '.data.id // empty')
    [ -n "$backend" ] || { hr_line FAIL "backend create refused"; HRX_SETUP="the p2c stream's backend was refused"; return; }
    stream=$(api_post /api/v1/streams "{\"name\":\"hr-stream\",\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"port_first\":${HR_PORT},\"backend_ids\":[\"${backend}\"],\"load_balancing\":\"p2c\"}" | jq -r '.data.id // empty')
    [ -n "$stream" ] || { hr_line FAIL "p2c stream create refused"; HRX_SETUP="the p2c stream was refused"; return; }

    # Story 12.16 AC 5: two streams that transfer, to the checked backends.
    # The UDP one keeps a session across requests (x_udp_stream says why)
    # with an idle timeout past the drain, so the drain, not the idle
    # timer, ends the session the old generation holds.
    HRX_SETUP=ok
    xt_backend=$(api_post /api/v1/backends "{\"address\":\"${X_XFER_IP}:${XFER_TCP_BACKEND_PORT}\",\"health_check_enabled\":false}" | jq -r '.data.id // empty')
    xu_backend=$(api_post /api/v1/backends "{\"address\":\"${X_XFER_IP}:${XFER_UDP_BACKEND_PORT}\",\"health_check_enabled\":false}" | jq -r '.data.id // empty')
    if [ -z "$xt_backend" ] || [ -z "$xu_backend" ]; then
        HRX_SETUP="the checked backends were refused (tcp '${xt_backend}', udp '${xu_backend}')"
    else
        HRX_TCP_SID=$(api_post /api/v1/streams "{\"name\":\"hr-xfer-tcp\",\"protocol\":\"tcp\",\"listen_address\":\"0.0.0.0\",\"port_first\":${HRX_TCP_PORT},\"backend_ids\":[\"${xt_backend}\"]}" | jq -r '.data.id // empty')
        HRX_UDP_SID=$(api_post /api/v1/streams "{\"name\":\"hr-xfer-udp\",\"protocol\":\"udp\",\"listen_address\":\"0.0.0.0\",\"port_first\":${HRX_UDP_PORT},\"backend_ids\":[\"${xu_backend}\"],\"idle_timeout_s\":30,\"udp\":{\"source_session_cap\":64,\"responses_per_request\":2,\"requests_per_session\":null}}" | jq -r '.data.id // empty')
        if [ -z "$HRX_TCP_SID" ] || [ -z "$HRX_UDP_SID" ]; then
            HRX_SETUP="the transferring streams were refused (tcp '${HRX_TCP_SID}', udp '${HRX_UDP_SID}')"
        elif ! k_wait_bound "$HRX_TCP_SID" || ! k_wait_bound "$HRX_UDP_SID"; then
            HRX_SETUP="the transferring streams did not bind (tcp $(k_bind_state "$HRX_TCP_SID"), udp $(k_bind_state "$HRX_UDP_SID"))"
        elif ! x_setting worker_drain_timeout_s "$HRX_DRAIN"; then
            HRX_SETUP="worker_drain_timeout_s could not be set to ${HRX_DRAIN}"
        fi
    fi

    for i in $(seq 1 30); do
        through=$(hr_on_stream_port backend1)
        [ "$through" = 200 ] && break
        sleep 1
    done
    [ "$through" = 200 ] || { hr_line FAIL "the stream did not reach backend1 under this tree: ${through}"; return; }
    # A deleted UDP stream keeps its sockets while its sessions drain:
    # wait until the preview lists this section's streams alone.
    expected=$(printf '%s\n' "$stream" $HRX_TCP_SID $HRX_UDP_SID | sort | paste -sd, -)
    for i in $(seq 1 45); do
        preview=""
        [ "$(hr_api /api/v1/system/upgrade/preview)" = 200 ] \
            && preview=$(jq -r '[(.data.streams // [])[].stream_id] | sort | join(",")' "$HR_BODY")
        rm -f "$HR_BODY"
        [ "$preview" = "$expected" ] && break
        sleep 1
    done
    [ "$preview" = "$expected" ] || { hr_line FAIL "the node binds other streams than ${expected}: ${preview}"; return; }

    if [ "$HRX_SETUP" = ok ]; then
        # One checked connection that never reconnects, and one client
        # whose session lives across its requests.
        xfer_start hrxt tcp-client --target "${STREAM_HOST}:${HRX_TCP_PORT}" --connections 1 \
            --rate 4096 --tail 4096 --no-reconnect --read-timeout 60 --drain-timeout 30
        xfer_start hrxu udp-client --target "${STREAM_HOST}:${HRX_UDP_PORT}" --clients 1 --rate 20 \
            --max-missing -1 --linger 2
        if ! xfer_wait_ready hrxt || ! xfer_wait_ready hrxu; then
            HRX_SETUP="the clients did not start: $(tail -n 2 "$XFER_DIR/hrxt.log" "$XFER_DIR/hrxu.log" 2>/dev/null | tr '\n' ' ')"
        else
            sleep 3
            # The preview answers this binary's decision: it cannot know
            # that the target is 1.11.2.
            p=$(x_preview_of "$HRX_TCP_SID")
            [ "$p" = '{"established":1,"on_upgrade":"transfer","transfer":"transfer","transfer_eligible":1,"draining":0}' ] \
                && k_ok "$HRX_ROLL" "preview before the rollback, the TCP stream: ${p}" \
                || k_fail "$HRX_ROLL" "preview before the rollback, the TCP stream: ${p}"
            p=$(x_preview_of "$HRX_UDP_SID" | jq -c '{established, on_upgrade, transfer, transfer_eligible}')
            [ "$p" = '{"established":1,"on_upgrade":"transfer","transfer":"transfer","transfer_eligible":1}' ] \
                && k_ok "$HRX_ROLL" "preview before the rollback, the UDP stream: ${p}" \
                || k_fail "$HRX_ROLL" "preview before the rollback, the UDP stream: ${p}"
        fi
    fi

    sig=$(openssl pkeyutl -sign -inkey "$PRIV_GOOD" -rawin -in "$HR_BIN" 2>/dev/null | od -An -v -tx1 | tr -d ' \n')
    [ "${#sig}" = 128 ] || { hr_line FAIL "could not sign the 1.11.2 binary"; return; }
    exec_before=$(hr_exec_failed)
    log_mark=$(wc -l < "$LORICA_LOG" 2>/dev/null || echo 0)
    HR_LOG_MARK=$log_mark
    before=$(hr_generation)
    [ "${before#* }" = "200 yes" ] || { hr_line FAIL "the node does not serve this tree's stream API before the rollback: ${before}"; return; }

    local traffic=/tmp/hr_traffic.log flag=/tmp/hr_run_traffic bg
    : > "$traffic"
    : > "$flag"
    (
        while [ -f "$flag" ]; do
            proxy_code >> "$traffic"
            echo >> "$traffic"
        done
    ) &
    bg=$!
    sleep 2
    code=$(curl -s -o /tmp/hr_resp.json -w '%{http_code}' -b "$SESSION" \
        -F "binary=@${HR_BIN};type=application/octet-stream" -F "signature=${sig}" \
        "$API/api/v1/system/upgrade" 2>/dev/null || echo 000)
    if [ "$code" != 200 ]; then
        rm -f "$flag"; wait "$bg" 2>/dev/null || true
        hr_line FAIL "the signed 1.11.2 upload answered ${code}: $(tr '\n' ' ' < /tmp/hr_resp.json | head -c 200)"
        return
    fi
    # Settle on one outcome: the old supervisor counting exec_failed, or
    # five reads in a row from one new pid whose stream carries no
    # `transparent` field (both generations answer the API during the
    # overlap, as IV3 above says).
    for i in $(seq 1 90); do
        exec_after=$(hr_exec_failed)
        if [ "$exec_after" -gt "$exec_before" ] 2>/dev/null; then
            outcome=refused
            break
        fi
        v=$(hr_generation)
        if [ "${v#* }" = "200 no" ] && [ "${v%% *}" != "${before%% *}" ] && [ "${v%% *}" != - ]; then
            if [ "$v" = "${after:-}" ]; then consec=$((consec + 1)); else after="$v"; consec=1; fi
            if [ "$consec" -ge 5 ]; then outcome=completed; break; fi
        else
            consec=0
        fi
        sleep 1
    done
    HR_OUTCOME=$outcome
    # Past the old generation's drain (worker_drain_timeout_s, HRX_DRAIN
    # seconds), so what serves now is what stays.
    [ "$outcome" = completed ] && sleep 35
    rm -f "$flag"
    wait "$bg" 2>/dev/null || true
    total=$(wc -l < "$traffic" | tr -d ' ')
    failed=$(grep -cvE '^2[0-9][0-9]$' "$traffic" || true)
    after_route=$(proxy_code)
    after_api=$(hr_generation)
    after_unrouted=$(hr_on_stream_port backend1)
    after_routed=$(hr_on_stream_port "$PROXY_HOST")
    after_lb=$(hr_stream_lb "$stream")
    moved=$(hr_transferred_rows "$stream")
    not_pulled=$(hr_transfer_not_pulled "$log_mark")
    HR_STREAM=$stream

    # Through the stream, backend1 answers 200 for any host; an HTTP
    # listener holding the port would route by host, and no route names
    # backend1.
    case "$outcome" in
        completed)
            if [ "$failed" != 0 ] || [ "${after_route:0:1}" != 2 ] || [ "${after_api#* }" != "200 no" ]; then
                hr_line FAIL "handoff to 1.11.2 completed (pid, stream API and transparent field ${before} -> ${after}) but ${failed} of ${total} requests failed, route now ${after_route}, API now ${after_api}"
            elif [ "$after_lb" != least_conn ]; then
                hr_line FAIL "handoff to 1.11.2 completed (${before} -> ${after}), ${total} requests 0 failed, but 1.11.2 reads the p2c stream as '${after_lb}', not least_conn"
            elif [ "$after_unrouted" != 200 ]; then
                hr_line FAIL "handoff to 1.11.2 completed (${before} -> ${after}), ${total} requests 0 failed, but the stream's port ${HR_PORT} no longer reaches backend1 (Host backend1: ${after_unrouted}, Host ${PROXY_HOST}: ${after_routed})"
            elif [ "$moved" != 0 ] || [ "${not_pulled:-0}" -lt 1 ] 2>/dev/null; then
                hr_line FAIL "handoff to 1.11.2 completed (${before} -> ${after}), ${total} requests 0 failed, but the live transfer was not skipped: ${moved} transferred rows on the stream, ${not_pulled:-0} 'no live transfer ... not_pulled' lines in ${LORICA_LOG}"
            else
                hr_line PASS "handoff to 1.11.2 completed (pid, stream API and transparent field ${before} -> ${after}), ${total} requests across it, 0 failed; route ${after_route}; the p2c stream read as ${after_lb} and still forwarding on ${HR_PORT} (${after_unrouted}); live transfer skipped (not_pulled), no transferred row"
            fi
            ;;
        refused)
            hr_line FAIL "1.11.2 refused the handoff (exec_failed ${exec_before} -> ${exec_after}); it has the stream plane and must take it. The old generation (${before}) kept serving: ${failed} of ${total} requests failed, route ${after_route}, pid, stream API and transparent field ${after_api}, stream ${after_unrouted}"
            ;;
        *)
            hr_line FAIL "no outcome within 90 s: pid, stream API and transparent field ${after_api} (were ${before}), exec_failed ${exec_before} -> ${exec_after}, ${failed} of ${total} requests failed, route ${after_route}, stream port ${after_unrouted}"
            ;;
    esac
}

# Story 12.16 AC 5, the rollback half: what the transferring streams'
# connection and session became, read from 1.11.2.
HRX_TCP_D1=0
HRX_UDP_D1=0
# Stops checker run $1 (timeout $2) if it was started; returns its status,
# 125 when it never ran.
hrx_stop() {
    [ -n "${XFER_PID[$1]:-}" ] || return 125
    xfer_stop "$1" "$2"
}
hrx_rollback() {
    local code closes tcp_d udp_d m_t m_u not_pulled
    if [ "$HRX_SETUP" != ok ]; then
        k_fail "$HRX_ROLL" "not run: ${HRX_SETUP:-the rollback section stopped before its streams}"
        return
    fi
    hrx_stop hrxt 40
    code=$?
    closes=$(x_closes hrxt)
    hrx_stop hrxu 30
    if [ "$HR_OUTCOME" != completed ]; then
        k_fail "$HRX_ROLL" "the handoff to 1.11.2 did not complete (${HR_OUTCOME:-no outcome}), see ${HR_NAME}"
        return
    fi
    if [ "$code" != 0 ] && [ "$closes" = 1 ] && [ "$(xfer_field hrxt mismatches)" = 0 ]; then
        k_ok "$HRX_ROLL" "the TCP connection was cut by the drain, no byte wrong before: $(xfer_summary hrxt)"
    else
        k_fail "$HRX_ROLL" "the TCP client (one drained close expected): $(xfer_summary hrxt)"
    fi
    tcp_d=$(hrx_rows "$HRX_TCP_SID" drained_by_upgrade)
    udp_d=$(hrx_rows "$HRX_UDP_SID" drained_by_upgrade)
    if [ "$tcp_d" = 1 ] && [ "$udp_d" -ge 1 ] 2>/dev/null; then
        k_ok "$HRX_ROLL" "1.11.2's stream log: ${tcp_d} TCP and ${udp_d} UDP rows drained_by_upgrade"
        HRX_TCP_D1=$tcp_d
        HRX_UDP_D1=$udp_d
    else
        k_fail "$HRX_ROLL" "1.11.2's stream log: ${tcp_d} TCP and ${udp_d} UDP rows drained_by_upgrade (1 and at least 1 expected)"
    fi
    m_t=$(hrx_outcome_metric "$HRX_TCP_SID" drained)
    m_u=$(hrx_outcome_metric "$HRX_UDP_SID" drained)
    if [ "$m_t" = 1 ] && [ "$m_u" -ge 1 ] 2>/dev/null; then
        k_ok "$HRX_ROLL" "1.11.2's /metrics: hot_upgrade_stream_connections_total{outcome=drained} TCP ${m_t}, UDP ${m_u}"
    else
        k_fail "$HRX_ROLL" "1.11.2's /metrics: hot_upgrade_stream_connections_total{outcome=drained} TCP '${m_t}', UDP '${m_u}' (1 and at least 1 expected)"
    fi
    not_pulled=$(hr_transfer_not_pulled "$HR_LOG_MARK")
    if [ "${not_pulled:-0}" -ge 1 ] 2>/dev/null; then
        k_ok "$HRX_ROLL" "the 1.12 supervisor skipped the live transfer: ${not_pulled} 'no live transfer ... not_pulled' line(s)"
        k_note "$HRX_ROLL" "handoff to 1.11.2 completed; previewed transfer (eligible 1 TCP, 1 UDP), then 1.11.2 read ${tcp_d} TCP and ${udp_d} UDP rows drained_by_upgrade, drained metric TCP ${m_t} UDP ${m_u}; the 1.12 supervisor logged not_pulled; the TCP client saw ${closes} drained close"
    else
        k_fail "$HRX_ROLL" "no 'no live transfer ... not_pulled' line from the 1.12 supervisor in ${LORICA_LOG}"
    fi
}

# Story 12.16 AC 5, the forward half: from 1.11.2 back to this tree's
# binary, with a new connection and session open.
hrx_forward() {
    local old new v consec=0 code i report r closes tcp_d udp_d moved m_t m_x mark p
    if [ "$HRX_SETUP" != ok ] || [ "$HR_OUTCOME" != completed ]; then
        k_fail "$HRX_FWD" "not run: the node is not on 1.11.2 with the transferring streams (setup: ${HRX_SETUP:-none}, rollback: ${HR_OUTCOME:-no outcome})"
        return
    fi
    old=$(hr_generation)
    [ "${old#* }" = "200 no" ] || { k_fail "$HRX_FWD" "the node does not serve 1.11.2's stream API: ${old}"; return; }
    xfer_start hrft tcp-client --target "${STREAM_HOST}:${HRX_TCP_PORT}" --connections 1 \
        --rate 4096 --tail 4096 --no-reconnect --read-timeout 60 --drain-timeout 30
    xfer_start hrfu udp-client --target "${STREAM_HOST}:${HRX_UDP_PORT}" --clients 1 --rate 20 \
        --max-missing -1 --linger 2
    if ! xfer_wait_ready hrft || ! xfer_wait_ready hrfu; then
        k_fail "$HRX_FWD" "the clients did not start under 1.11.2: $(tail -n 2 "$XFER_DIR/hrft.log" "$XFER_DIR/hrfu.log" 2>/dev/null | tr '\n' ' ')"
        return
    fi
    sleep 3
    p=""
    [ "$(hr_api /api/v1/system/upgrade/preview)" = 200 ] \
        && p=$(jq -c --arg t "$HRX_TCP_SID" '[(.data.streams // [])[] | select(.stream_id == $t) | .established][0]' "$HR_BODY")
    rm -f "$HR_BODY"
    [ "$p" = 1 ] \
        && k_ok "$HRX_FWD" "1.11.2's preview counts the TCP connection established" \
        || k_fail "$HRX_FWD" "1.11.2's preview of the TCP stream: established '${p}'"

    mark=$(wc -l < "$LORICA_LOG" 2>/dev/null || echo 0)
    code=$(hrx_upload "$LORICA_BIN")
    if [ "$code" != 200 ]; then
        k_fail "$HRX_FWD" "the signed upload of this tree's binary to 1.11.2 answered ${code}: $(tr '\n' ' ' < /tmp/hrx_resp.json 2>/dev/null | head -c 200)"
        return
    fi
    for i in $(seq 1 90); do
        v=$(hr_generation)
        if [ "${v#* }" = "200 yes" ] && [ "${v%% *}" != "${old%% *}" ] && [ "${v%% *}" != - ]; then
            if [ "$v" = "${new:-}" ]; then consec=$((consec + 1)); else new="$v"; consec=1; fi
            [ "$consec" -ge 5 ] && break
        else
            consec=0
        fi
        sleep 1
    done
    if [ "$consec" -ge 5 ]; then
        k_ok "$HRX_FWD" "handoff from 1.11.2 completed (pid, stream API and transparent field ${old} -> ${new})"
    else
        k_fail "$HRX_FWD" "no handoff to this tree's binary within 90 s: ${old} -> ${v}"
        return
    fi
    # The report the 1.11.2 supervisor wrote, once its drain is over.
    report=/tmp/hrx_report.json
    : > "$report"
    for i in $(seq 1 $(( HRX_DRAIN + 70 ))); do
        if [ "$(hr_api /api/v1/system/upgrade/report)" = 200 ] \
            && [ "$(jq -r '.data.last.report.old_pid // empty' "$HR_BODY")" = "${old%% *}" ]; then
            cp "$HR_BODY" "$report"
            break
        fi
        sleep 1
    done
    rm -f "$HR_BODY"
    hrx_stop hrft 40
    code=$?
    closes=$(x_closes hrft)
    hrx_stop hrfu 30
    if [ ! -s "$report" ]; then
        k_fail "$HRX_FWD" "no drain report from the 1.11.2 generation (${old%% *}) within $(( HRX_DRAIN + 70 )) s"
        return
    fi
    r=$(jq -c '.data.last.report | {transfer_key: has("transfer"), transfer}' "$report")
    if [ "$r" = '{"transfer_key":true,"transfer":null}' ]; then
        k_ok "$HRX_FWD" "the report 1.11.2 wrote is served with transfer null: no transfer section, read as no transfer"
    else
        k_fail "$HRX_FWD" "the report 1.11.2 wrote, as served: ${r} (transfer null expected)"
    fi
    if jq -e --arg t "$HRX_TCP_SID" --arg u "$HRX_UDP_SID" \
        '.data.last.report.streams as $s
         | ($s[$t].closed == 1) and (($s[$t].transferred // 0) == 0)
           and ($s[$u].closed >= 1) and (($s[$u].transferred // 0) == 0)' "$report" >/dev/null 2>&1; then
        k_ok "$HRX_FWD" "report: TCP closed 1, UDP closed $(jq -r --arg u "$HRX_UDP_SID" '.data.last.report.streams[$u].closed' "$report"), nothing transferred"
    else
        k_fail "$HRX_FWD" "report streams: $(jq -c --arg t "$HRX_TCP_SID" --arg u "$HRX_UDP_SID" '.data.last.report.streams | {tcp: .[$t], udp: .[$u]}' "$report")"
    fi
    if [ "$code" != 0 ] && [ "$closes" = 1 ] && [ "$(xfer_field hrft mismatches)" = 0 ]; then
        k_ok "$HRX_FWD" "the TCP connection was cut by the drain, no byte wrong before"
    else
        k_fail "$HRX_FWD" "the TCP client (one drained close expected): $(xfer_summary hrft)"
    fi
    tcp_d=$(hrx_rows "$HRX_TCP_SID" drained_by_upgrade)
    udp_d=$(hrx_rows "$HRX_UDP_SID" drained_by_upgrade)
    if [ "$tcp_d" = $(( HRX_TCP_D1 + 1 )) ] && [ "$udp_d" -ge $(( HRX_UDP_D1 + 1 )) ] 2>/dev/null; then
        k_ok "$HRX_FWD" "stream log: one more TCP row drained_by_upgrade (${tcp_d}), UDP ${HRX_UDP_D1} -> ${udp_d}"
    else
        k_fail "$HRX_FWD" "stream log: TCP drained_by_upgrade ${tcp_d} (${HRX_TCP_D1} + 1 expected), UDP ${udp_d} (more than ${HRX_UDP_D1} expected)"
    fi
    # Neither upgrade transferred, read through this tree's API, which
    # knows the `transferred` row.
    moved=0
    for i in "$HR_STREAM" "$HRX_TCP_SID" "$HRX_UDP_SID"; do
        if [ "$(hr_api "/api/v1/stream-logs?stream_id=${i}&limit=1000")" = 200 ]; then
            moved=$(( moved + $(jq -r '[(.data.entries // [])[] | select(.entry == "transferred")] | length' "$HR_BODY") ))
        else
            moved="unread"
            break
        fi
    done
    rm -f "$HR_BODY"
    m_t=$(hrx_outcome_metric "$HRX_TCP_SID" drained)
    m_x=$(hrx_outcome_metric "$HRX_TCP_SID" transferred)
    if [ "$moved" = 0 ] && [ "$m_t" = 1 ] && [ "$m_x" = 0 ]; then
        k_ok "$HRX_FWD" "no transferred row on the three streams across both upgrades; /metrics drained 1, transferred 0 for the TCP stream"
    else
        k_fail "$HRX_FWD" "transferred rows ${moved} (0 expected), /metrics for the TCP stream drained '${m_t}' transferred '${m_x}' (1 and 0 expected)"
    fi
    if [ "$(hrx_report_not_applied "$mark")" -ge 1 ] 2>/dev/null; then
        k_ok "$HRX_FWD" "the new supervisor logged the previous generation drained with transfer_applied false"
        k_note "$HRX_FWD" "handoff from 1.11.2 to this tree completed (${old} -> ${new}); the 1.11.2 report served with transfer null, TCP closed 1; stream log TCP drained_by_upgrade ${HRX_TCP_D1} -> ${tcp_d}, UDP ${HRX_UDP_D1} -> ${udp_d}; no transferred row across both upgrades; transfer_applied false logged"
    else
        k_fail "$HRX_FWD" "no 'the previous generation drained ... transfer_applied false' line after the forward upgrade in ${LORICA_LOG}"
    fi
}

# Without errexit: every path of hr ends on its one line, and each 12.16
# function on its checks.
set +e
hr
hrx_rollback
hrx_forward
for run in hrxt hrxu hrft hrfu; do
    [ -n "${XFER_PID[$run]:-}" ] && kill "${XFER_PID[$run]}" 2>/dev/null
done
k_line "$HRX_ROLL"
k_line "$HRX_FWD"
set -e

print_results
