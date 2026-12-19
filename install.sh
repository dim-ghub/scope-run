#!/bin/sh
# Install scope-run + the scoped OpenRC service.  Run as root from the project folder:
#   cargo build --release && sudo ./install.sh            # also installs /usr/local/bin/systemd-run
#   sudo ./install.sh --no-shim                           # skip the systemd-run name
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "run as root (sudo ./install.sh)" >&2; exit 1; }
[ -x target/release/scoped ] || { echo "build first: cargo build --release" >&2; exit 1; }
shim=1; [ "${1:-}" = "--no-shim" ] && shim=0

install -Dm755 target/release/scoped    /usr/local/sbin/scoped
install -Dm755 target/release/scope-run /usr/local/bin/scope-run
install -Dm755 openrc/scoped            /etc/init.d/scoped
[ -e /etc/conf.d/scoped ] || install -Dm644 openrc/scoped.confd /etc/conf.d/scoped

if [ "$shim" = 1 ]; then
	if [ -e /usr/bin/systemd-run ]; then
		echo "note: /usr/bin/systemd-run exists; not installing the shim" >&2
	else
		ln -sf scope-run /usr/local/bin/systemd-run
	fi
fi

rc-update add scoped default
rc-service scoped restart
echo "installed. try: systemd-run --user --scope -p MemoryMax=64M cat /proc/self/cgroup"
