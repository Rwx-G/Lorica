# shellcheck shell=bash
# The capability drop-in of docs/security/hardening-guide.md, "Transparent
# streams: the capability drop-in", applied under the real unit, shared by
# deb-upgrade.sh and rpm-upgrade.sh and sourced by both. It needs `fail`
# and `wait_active` from the sourcing script, and pgrep.
#
# A transparent stream needs CAP_NET_RAW in every worker, granted by the
# drop-in alone; nothing else in CI applies it. So after the boot checks
# the drop-in is installed as the guide writes it, the service restarted
# (a full restart, as the guide says: a hot upgrade inherits the old
# capabilities), and the supervisor and a worker must hold CAP_NET_RAW in
# their effective set, under a seccomp filter. The drop-in is removed
# again, leaving the host as the install left it.

# The value of field `$2` in /proc/`$1`/status.
proc_status() {
    awk -v key="$2:" '$1 == key {print $2}' "/proc/$1/status"
}

# Whether `pid`'s effective capability set holds CAP_NET_RAW (bit 13).
holds_net_raw() {
    local capeff
    capeff=$(proc_status "$1" CapEff)
    [ -n "$capeff" ] || fail "no CapEff for pid $1"
    (( 0x$capeff & (1 << 13) ))
}

# The pid of one worker of the running supervisor `$1`.
worker_pid() {
    local pid
    for _ in $(seq 1 30); do
        pid=$(pgrep -P "$1" -f '^/usr/bin/lorica worker ' | head -1)
        [ -n "$pid" ] && { echo "$pid"; return 0; }
        sleep 1
    done
    return 1
}

# The capability drop-in of the hardening guide, "Transparent streams:
# the capability drop-in", applied under the real unit.
transparent_drop_in() {
    local dropin=/etc/systemd/system/lorica.service.d/transparent.conf
    local supervisor worker
    supervisor=$(systemctl show -p MainPID --value lorica.service)
    if holds_net_raw "$supervisor"; then fail "CAP_NET_RAW held before the drop-in"; fi

    echo "=== the transparent-stream capability drop-in"
    mkdir -p "$(dirname "$dropin")"
    printf '%s\n' '[Service]' 'CapabilityBoundingSet=CAP_NET_RAW' 'AmbientCapabilities=CAP_NET_RAW' \
        > "$dropin"
    systemctl daemon-reload
    systemctl restart lorica.service
    wait_active || fail "not active under the drop-in"
    supervisor=$(systemctl show -p MainPID --value lorica.service)
    worker=$(worker_pid "$supervisor") || fail "no worker under supervisor $supervisor"
    for pid in "$supervisor" "$worker"; do
        holds_net_raw "$pid" || fail "pid $pid: CapEff $(proc_status "$pid" CapEff) lacks CAP_NET_RAW"
        [ "$(proc_status "$pid" Seccomp)" = 2 ] \
            || fail "pid $pid: Seccomp $(proc_status "$pid" Seccomp), not 2 (filter)"
    done
    echo "supervisor $supervisor and worker $worker: CAP_NET_RAW effective, Seccomp 2"

    rm -f "$dropin"
    systemctl daemon-reload
    systemctl restart lorica.service
    wait_active || fail "not active once the drop-in is removed"
}
