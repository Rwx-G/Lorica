# shellcheck shell=sh
# =============================================================================
# Rotating the first-run admin password, shared by the entrypoints whose
# runners and helpers log in with the bootstrap password and go straight
# to work (seed-automation-allowlist.sh, entrypoint-cluster-cp.sh,
# entrypoint-cluster-follower.sh). Sourced, never executed.
#
# A first-run account carries `must_change_password`, and the server
# refuses every call of such a session except the password change, `me`
# and logout. So the rotation an operator makes on first sign-in is made
# here, once per data volume, and the new password replaces the bootstrap
# one in `$DATA_DIR/initial-admin-password`. Every copy to /shared that
# follows reads the current password from that one file, on a first boot
# and on a restart alike.
#
# The new password is the bootstrap one with a fixed suffix carrying the
# four character classes, so it meets the default policy whatever the
# generator drew. The bootstrap alphabet holds no quote and no
# backslash, so both passwords go into the JSON bodies verbatim. The
# bodies and the cookie go through 0600 files, never argv, for the
# reason entrypoint-cluster-follower.sh gives.
#
# The caller provides:
#   DATA_DIR  the node's data directory
#   say       a function that prints a line and logs it
#
# Usage: rotate_bootstrap_password <management API base URL>
# Returns non-zero when the rotation was needed and failed; the caller
# exits. A no-op when the account no longer has to change its password.
# =============================================================================

rotate_bootstrap_password() {
    rotate_api="$1"
    rotate_file="$DATA_DIR/initial-admin-password"
    [ -f "$rotate_file" ] || { say "no bootstrap password to rotate"; return 1; }
    (
        umask 077
        current=$(cat "$rotate_file")
        login_body=/tmp/rotate_login.json
        login_out=/tmp/rotate_login.out
        cookie=/tmp/rotate_cookie
        printf '{"username":"admin","password":"%s"}' "$current" > "$login_body"
        curl -sk -c "$cookie" -o "$login_out" -X POST "$rotate_api/api/v1/auth/login" \
            -H 'Content-Type: application/json' --data "@$login_body"
        rm -f "$login_body"
        if ! grep -q '"username"' "$login_out"; then
            rm -f "$login_out" "$cookie"
            exit 1
        fi
        if ! grep -q '"must_change_password":true' "$login_out"; then
            rm -f "$login_out" "$cookie"
            exit 0
        fi
        rm -f "$login_out"
        rotated="${current}Rr7!"
        change_body=/tmp/rotate_change.json
        printf '{"current_password":"%s","new_password":"%s"}' "$current" "$rotated" > "$change_body"
        code=$(curl -sk -b "$cookie" -o /dev/null -w '%{http_code}' -X PUT \
            "$rotate_api/api/v1/auth/password" \
            -H 'Content-Type: application/json' --data "@$change_body")
        rm -f "$change_body" "$cookie"
        [ "$code" = "200" ] || exit 1
        printf '%s' "$rotated" > "$rotate_file"
    ) || { say "rotating the bootstrap admin password failed"; return 1; }
    say "bootstrap admin password rotated (or already rotated)"
}
