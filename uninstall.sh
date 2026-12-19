#!/bin/sh
set -eu
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
rc-service scoped stop 2>/dev/null || true
rc-update del scoped default 2>/dev/null || true
[ "$(readlink /usr/local/bin/systemd-run 2>/dev/null)" = scope-run ] && rm -f /usr/local/bin/systemd-run
rm -f /usr/local/sbin/scoped /usr/local/bin/scope-run /etc/init.d/scoped /run/scoped.sock
echo "removed (kept /etc/conf.d/scoped and /var/log/scoped.log)"
