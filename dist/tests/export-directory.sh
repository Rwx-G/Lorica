# The default certificate export directory, as the packages leave it.
# Sourced by deb-upgrade.sh and rpm-upgrade.sh, which define `fail`.
#
# Its parent belongs to the node's account, so that account can replace
# it with a symbolic link. The maintainer scripts run as root on the next
# upgrade and must not carry an owner or a mode through that link.

EXPORT_DIR=/var/lib/lorica/exported-certs
LINK_TARGET=/root/lorica-link-target

assert_export_directory() {
    local found
    [ -d "$EXPORT_DIR" ] && [ ! -L "$EXPORT_DIR" ] || fail "$EXPORT_DIR is not a directory"
    found=$(stat -c '%U:%G %a' "$EXPORT_DIR")
    [ "$found" = "lorica:lorica 750" ] || fail "$EXPORT_DIR is $found, expected lorica:lorica 750"
    echo "$EXPORT_DIR: $found"
}

plant_export_link() {
    mkdir "$LINK_TARGET"
    chmod 700 "$LINK_TARGET"
    runuser -u lorica -- mv "$EXPORT_DIR" "$EXPORT_DIR.moved"
    runuser -u lorica -- ln -s "$LINK_TARGET" "$EXPORT_DIR"
}

# The link, or the directory rpm put back in its place, is removed for
# the scenarios that follow.
assert_export_link_not_followed() {
    local found
    found=$(stat -c '%u:%g %a' "$LINK_TARGET")
    [ "$found" = "0:0 700" ] || fail "the target of the planted link is now $found"
    if [ -L "$EXPORT_DIR" ]; then rm -f "$EXPORT_DIR"; else rmdir "$EXPORT_DIR"; fi
    runuser -u lorica -- mv "$EXPORT_DIR.moved" "$EXPORT_DIR"
    rmdir "$LINK_TARGET"
    echo "the link's target is still $found"
}
