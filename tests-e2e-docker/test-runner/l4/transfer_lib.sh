# shellcheck shell=bash
# Helpers for the Story 12.16 live-transfer scenarios of the hot-upgrade
# smoke: start and stop the checked traffic of transfer_check.py, read
# its summary, read the DNS backend's requester ports, shape the path to
# Lorica with tc netem.
#
# Author: Romain G.
#
# Sourced, never run: `source /tests/l4/transfer_lib.sh`. The checkers
# run as background jobs of the sourcing shell, so call xfer_start and
# xfer_stop from that shell, never inside `$( ... )` or a pipeline (a
# subshell's job cannot be waited for by its parent).
#
# Per run NAME, in $XFER_DIR: NAME.log (the checker's stdout and stderr),
# NAME.summary (its summary line), NAME.ready (created once every first
# connection or socket is up), NAME.stop (created by xfer_stop).

XFER_TOOL="${XFER_TOOL:-/tests/l4/transfer_check.py}"
XFER_DIR="${XFER_DIR:-/tmp/xfer}"
declare -A XFER_PID=()

# xfer_start NAME MODE [ARGS...]
# Starts `transfer_check.py MODE ARGS...` in the background, wired to the
# stop, ready and summary files of NAME. MODE is tcp-client, udp-client
# or dns-client. Without --duration in ARGS the run lasts until
# xfer_stop NAME.
xfer_start() {
    local name="$1" mode="$2"
    shift 2
    mkdir -p "$XFER_DIR"
    rm -f "$XFER_DIR/$name".{stop,ready,summary,summary.tmp,log}
    python3 "$XFER_TOOL" "$mode" \
        --stop-file "$XFER_DIR/$name.stop" \
        --ready-file "$XFER_DIR/$name.ready" \
        --summary "$XFER_DIR/$name.summary" \
        "$@" >"$XFER_DIR/$name.log" 2>&1 &
    XFER_PID[$name]=$!
}

# xfer_wait_ready NAME [TIMEOUT_S=20]
# Returns 0 once every first connection or socket of NAME is up, 1 if the
# checker exited first or the timeout passed.
xfer_wait_ready() {
    local name="$1" timeout="${2:-20}" i
    for ((i = 0; i < timeout * 10; i++)); do
        [ -e "$XFER_DIR/$name.ready" ] && return 0
        kill -0 "${XFER_PID[$name]}" 2>/dev/null || return 1
        sleep 0.1
    done
    return 1
}

# xfer_wait NAME [TIMEOUT_S=180]
# Waits for the checker of NAME to exit and returns its exit status: 0
# when every check passed, 1 on any failure. Past the timeout it is sent
# SIGTERM (it then stops and reports as if stopped) and, if still alive
# 10 s later, SIGKILL; the status is then 124.
xfer_wait() {
    local name="$1" timeout="${2:-180}" pid="${XFER_PID[$1]}" i
    for ((i = 0; i < timeout * 10; i++)); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
    done
    if kill -0 "$pid" 2>/dev/null; then
        kill -TERM "$pid" 2>/dev/null
        for ((i = 0; i < 100; i++)); do
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.1
        done
        kill -KILL "$pid" 2>/dev/null
        wait "$pid" 2>/dev/null
        return 124
    fi
    wait "$pid"
}

# xfer_stop NAME [TIMEOUT_S=180]
# Tells the checker of NAME to stop (the TCP client then half-closes
# every connection and reads each backend tail and trailer), waits for
# it and returns its exit status, as xfer_wait.
xfer_stop() {
    : >"$XFER_DIR/$1.stop"
    xfer_wait "$@"
}

# xfer_summary NAME
# Prints the summary line of NAME:
#   TRANSFER_CHECK mode=<mode> result=PASS|FAIL key=value ...
xfer_summary() {
    cat "$XFER_DIR/$1.summary" 2>/dev/null
}

# xfer_field NAME KEY
# Prints the value of KEY in the summary line of NAME (empty if absent).
xfer_field() {
    xfer_summary "$1" | tr ' ' '\n' | sed -n "s/^$2=//p"
}

# xfer_failures NAME
# Prints the failure lines of NAME (`TRANSFER_CHECK_FAIL ...`), at most
# 20 of them and a count of the rest.
xfer_failures() {
    grep '^TRANSFER_CHECK_FAIL ' "$XFER_DIR/$1.log" 2>/dev/null
}

# xfer_udp_record BACKEND_HOST:PORT NONCE
# Prints, as JSON, what the UDP backend recorded for the run of NONCE:
#   {"clients": {"<id>": {"sources": ["ip:port", ...], "requests": n,
#    "duplicates": n}, ...}, "nonce": n}
# (udp-client --backend-query already folds it into its summary; this is
# for a check made while the run goes on.)
xfer_udp_record() {
    python3 "$XFER_TOOL" udp-query --backend "$1" --nonce "$2"
}

# xfer_dns_mark
# Prints the current line count of the DNS backend's log ($DNS_BACKEND_LOG);
# pass it to xfer_dns_sources to read only the queries made since.
xfer_dns_mark() {
    if [ -e "$DNS_BACKEND_LOG" ]; then wc -l <"$DNS_BACKEND_LOG"; else echo 0; fi
}

# xfer_dns_sources MARK [REQUESTER_IP]
# Prints, one per line and sorted, every distinct `ip/port` the DNS
# backend logged a query from after line MARK, optionally only from
# REQUESTER_IP. Through a UDP stream each is one backend session of
# Lorica's: one line for one DNS client across an upgrade means its
# session moved instead of being re-created.
xfer_dns_sources() {
    local mark="$1" ip="${2:-}"
    tail -n +"$((mark + 1))" "$DNS_BACKEND_LOG" 2>/dev/null |
        sed -n 's/.*dnsmasq\[[0-9]*\]: [0-9]* \([^ ]*\/[0-9]*\) query\[.*/\1/p' |
        { if [ -n "$ip" ]; then grep "^$ip/"; else cat; fi; } |
        sort -u
}

# xfer_dns_queries MARK
# Prints how many queries the DNS backend logged after line MARK.
xfer_dns_queries() {
    tail -n +"$(($1 + 1))" "$DNS_BACKEND_LOG" 2>/dev/null | grep -c ' query\['
}

# xfer_dev_to HOST
# Prints the interface this container reaches HOST through (the device
# to shape for traffic to Lorica).
xfer_dev_to() {
    local ip
    ip=$(python3 -c 'import socket, sys; print(socket.gethostbyname(sys.argv[1]))' "$1") || return 1
    ip route get "$ip" | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1
}

# xfer_netem_apply DEV PROTO "NETEM SPEC" PORT...
# Shapes this container's egress on DEV, for PROTO (tcp or udp) packets
# to any of the destination PORTs only, with netem SPEC, e.g.
#   xfer_netem_apply eth0 tcp "delay 2ms 1ms loss 1% reorder 5%" 7600
# A prio qdisc with a fourth band that only the port filters feed: the
# default priomap sends everything else to bands 1 to 3, unshaped. Egress
# of this container shapes the client's data and its ACKs of what Lorica
# sends; the spike's "lossy" and "harsh" specs are
#   "delay 2ms 1ms loss 1% reorder 5%"
#   "delay 5ms 3ms loss 5% duplicate 1% reorder 25%"
# Netem on UDP makes losses the path's, not the handover's: Story 12.16
# IV4 shapes TCP only and compares UDP losses with the counted overflow.
# Needs NET_ADMIN (the hot-upgrade-smoke service has it).
xfer_netem_apply() {
    local dev="$1" proto="$2" spec="$3" protonum port
    shift 3
    case "$proto" in
        tcp) protonum=6 ;;
        udp) protonum=17 ;;
        *) echo "xfer_netem_apply: protocol must be tcp or udp, not '$proto'" >&2; return 2 ;;
    esac
    tc qdisc del dev "$dev" root 2>/dev/null
    tc qdisc add dev "$dev" root handle 1: prio bands 4 || return 1
    # shellcheck disable=SC2086 # the spec is several netem words
    tc qdisc add dev "$dev" parent 1:4 handle 40: netem $spec || return 1
    for port in "$@"; do
        tc filter add dev "$dev" parent 1: protocol ip prio 1 u32 \
            match ip protocol "$protonum" 0xff \
            match ip dport "$port" 0xffff \
            flowid 1:4 || return 1
    done
}

# xfer_netem_clear DEV
# Removes the shaping (back to the device's default qdisc).
xfer_netem_clear() {
    tc qdisc del dev "$1" root 2>/dev/null
    return 0
}

# xfer_netem_stats DEV
# Prints the netem qdisc's line and its counters (sent, dropped), the
# proof the shaping was on the path during the run.
xfer_netem_stats() {
    tc -s qdisc show dev "$1" | sed -n '/netem/,/^qdisc/p' | grep -v '^qdisc prio'
}
