#!/bin/sh
# Entrypoint of the Lorica proxies of the performance phase (Story 12.12
# D-i, Story 12.18): the same script for this tree's Lorica (`perf-lorica`)
# and the released NFR1 baseline (`perf-lorica-baseline`), so it passes
# only flags both versions know. Anything this tree added (a drain
# setting, a stream flag) would stop the baseline container at start.
#
# Runs as the image's `lorica` user: every port of the phase is above
# 1024, so no capability is needed, and the processes stay readable to an
# exec as the same user, which reads their PSS (`/proc/<pid>/smaps_rollup`)
# for the UDP hold's memory figure.
#
# The management API listens on loopback; socat exposes it on 9443 for
# the driver's client. Lorica's own output goes to a file in the
# container, not to Docker's log driver, whose cost would land outside
# the container's cgroup; run-perf.sh prints its tail when the phase
# fails. Every later generation inherits that output.
#
# Lorica is not PID 1. A hot upgrade (run-perf.sh's tcp-upgrade) ends
# with the old supervisor exiting and the new one, its child, reparented
# here: as PID 1 the old one would take the container down with it. This
# shell stays, asleep, and leaves on `docker stop`, which ends the
# processes it leaves at once: the phase removes its containers and needs
# no gentler stop.
#
# With PERF_UPGRADE_DIR (perf-lorica only), the running binary is
# published there, under a temporary name then renamed so a reader never
# sees half a copy, for the client to sign and post back as an upgrade.

socat TCP-LISTEN:9443,fork,reuseaddr TCP:127.0.0.1:19443 &

if [ -n "${PERF_UPGRADE_DIR:-}" ]; then
    cp /usr/local/bin/lorica "$PERF_UPGRADE_DIR/.lorica-bin.tmp"
    mv "$PERF_UPGRADE_DIR/.lorica-bin.tmp" "$PERF_UPGRADE_DIR/lorica-bin"
fi

lorica --data-dir /var/lib/lorica --management-port 19443 --workers "${PERF_WORKERS:?}" \
    > /tmp/lorica.log 2>&1 &

trap 'exit 0' TERM INT
while :; do
    sleep infinity &
    wait $!
done
