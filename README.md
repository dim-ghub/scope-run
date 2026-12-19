# scope-run

`systemd-run --scope` for OpenRC (and any other non-systemd init with cgroup v2).

Programs such as PengVIn call

```sh
systemd-run --user --scope --collect --quiet --unit NAME \
    -p MemoryMax=12288M -p MemorySwapMax=512M -- program args...
```

to run themselves inside a memory-limited cgroup. On OpenRC + elogind, there is no
systemd user manager to ask. Your session's cgroup (`/sys/fs/cgroup/<session id>`)
is also owned by root, so no unprivileged tool can do this on its own. The kernel
only lets a process change cgroups if it can write to the common ancestor.

## How it works

| piece | runs as | does |
|---|---|---|
| `scoped` | root, an OpenRC service | listens on `/run/scoped.sock`; for each request creates `/sys/fs/cgroup/scoped.slice/user-<uid>/<unit>`, writes the limits, moves the **calling process** into it (identified by `SO_PEERCRED`, never by the request), and removes the cgroup as soon as it empties |
| `scope-run` (installed as `systemd-run`) | you | parses the systemd-run command line, asks `scoped` to move it, then `exec`s the command |

Because the command is exec'd in place, it keeps everything a real
`systemd-run --scope` keeps: the pid, the process group, the inherited file
descriptors, the environment, the terminal, and the exit status.

Security: a caller can only put *itself* into a *new* cgroup with *tighter*
limits. The cgroup tree stays root-owned, so it cannot loosen limits afterwards
or move other processes. Unit names are restricted to one safe path component,
requests are size-limited and time out, and there is a cap of 256 live scopes per
user. Pass `--group NAME` in `/etc/conf.d/scoped` to restrict who may use it.

## Supported

* `--scope` (the main mode), plus service mode (no `--scope`): a detached child in a
  `.service` cgroup. With `--wait`, it waits and returns the child's exit status.
* `-u/--unit`, `-p/--property`, `-E/--setenv`, `--working-directory`, `--nice`,
  `-q/--quiet`, `--wait`, `--help`, `--version`.
* Accepted and ignored: `--user --system --collect -G --same-dir -d --no-ask-password
  --no-block --slice --description -r --pty -t --pipe -P --expand-environment`.
  Collection always happens, so `--collect` is effectively always on.
* Properties: `MemoryMax MemoryHigh MemoryLow MemoryMin MemorySwapMax MemoryZSwapMax
  TasksMax CPUWeight CPUQuota IOWeight AllowedCPUs AllowedMemoryNodes`. They use
  systemd's value syntax: `512M`, `1.5G`, `50%`, `infinity`.
  `TimeoutStopSec`, `KillMode` and other properties with no cgroup meaning are
  accepted and ignored. Anything else is an error, as in systemd.
* Not supported: `--uid/--gid`, `--host`, `--machine`, timers and path units, and
  `systemctl` management of the units.

## Install

```sh
cargo build --release
sudo ./install.sh          # add --no-shim to skip the /usr/local/bin/systemd-run name
```

This installs `/usr/local/sbin/scoped`, `/usr/local/bin/scope-run`, the
`systemd-run` symlink, `/etc/init.d/scoped` and `/etc/conf.d/scoped`. It then adds
the service to the default runlevel and starts it. The log is `/var/log/scoped.log`.
Requires `rc_cgroup_mode="unified"`. `sudo ./uninstall.sh` reverses the install.

Check it:

```sh
systemd-run --user --scope -p MemoryMax=64M cat /proc/self/cgroup
# 0::/scoped.slice/user-1000/run-r….scope
```

## Notes

* A scoped process leaves elogind's session cgroup, just as it would leave the
  session scope under systemd. Device access is per-user, so nothing changes there.
  However, `loginctl` will no longer list that process under your session.
* For testing without root: `scoped --fake-cgroupfs --root DIR --socket PATH` and
  `SCOPED_SOCKET=PATH scope-run ...`.
