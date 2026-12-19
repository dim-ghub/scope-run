//! `scoped`: the privileged half of scope-run.
//!
//! Runs as root under OpenRC. Listens on a Unix socket; for each request it
//! creates `<root>/user-<uid>/<unit>`, writes the requested limits, moves the
//! *connecting process* (identified by SO_PEERCRED, never by anything the
//! client says) into it, and answers. Empty scopes are removed as soon as the
//! kernel reports them unpopulated, like systemd's `--collect`.
//!
//! What a client can do: put itself into a new cgroup with tighter limits than
//! it had. What it cannot do: move any other process, raise limits on cgroups
//! it does not own, or touch cgroup files (the tree stays root-owned).

use scope_run::{parse_property, valid_unit, Host, Setting, DEFAULT_ROOT, DEFAULT_SOCKET, HELLO};
use std::collections::HashMap;
use std::ffi::CString;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const CONTROLLERS: &[&str] = &["cpu", "cpuset", "io", "memory", "pids"];
/// Interface files that only exist with optional kernel features; a missing one is skipped, not an error.
const OPTIONAL: &[&str] = &["memory.swap.max", "memory.zswap.max"];

struct Config {
    socket: PathBuf,
    root: PathBuf,
    group: Option<u32>,
    max_scopes: usize,
    /// Testing on an ordinary directory instead of cgroupfs.
    fake: bool,
}

macro_rules! log {
    ($($arg:tt)*) => { eprintln!("scoped: {}", format_args!($($arg)*)) };
}

fn main() {
    let config = match parse_args() {
        Ok(config) => config,
        Err(message) => {
            eprintln!("scoped: {message}");
            eprintln!("usage: scoped [--socket PATH] [--root DIR] [--group NAME] [--max-scopes N]");
            std::process::exit(2);
        }
    };
    if let Err(message) = run(config) {
        log!("fatal: {message}");
        std::process::exit(1);
    }
}

fn parse_args() -> Result<Config, String> {
    let mut config = Config {
        socket: DEFAULT_SOCKET.into(),
        root: DEFAULT_ROOT.into(),
        group: None,
        max_scopes: 256,
        fake: false,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{arg} needs a value"));
        match arg.as_str() {
            "--socket" => config.socket = value()?.into(),
            "--root" => config.root = value()?.into(),
            "--group" => {
                let name = value()?;
                config.group = Some(group_id(&name).ok_or_else(|| format!("no such group: {name}"))?);
            }
            "--max-scopes" => config.max_scopes = value()?.parse().map_err(|_| "bad --max-scopes")?,
            "--fake-cgroupfs" => config.fake = true,
            "-h" | "--help" => return Err("help".into()),
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(config)
}

fn group_id(name: &str) -> Option<u32> {
    if let Ok(gid) = name.parse() {
        return Some(gid);
    }
    fs::read_to_string("/etc/group").ok()?.lines().find_map(|line| {
        let mut fields = line.split(':');
        (fields.next()? == name).then_some(())?;
        fields.nth(1)?.parse().ok()
    })
}

fn run(config: Config) -> Result<(), String> {
    if !config.fake && unsafe { libc::geteuid() } != 0 {
        return Err("must run as root".into());
    }
    fs::create_dir_all(&config.root).map_err(|e| format!("creating {}: {e}", config.root.display()))?;
    if let Some(parent) = config.root.parent() {
        enable_controllers(parent);
    }
    enable_controllers(&config.root);

    let _ = fs::remove_file(&config.socket);
    let listener =
        UnixListener::bind(&config.socket).map_err(|e| format!("binding {}: {e}", config.socket.display()))?;
    fs::set_permissions(&config.socket, fs::Permissions::from_mode(0o666))
        .map_err(|e| format!("chmod {}: {e}", config.socket.display()))?;

    let config = Arc::new(config);
    let watcher = Arc::new(Watcher::new(config.fake)?);
    sweep(&config.root, &watcher);
    {
        let watcher = Arc::clone(&watcher);
        std::thread::spawn(move || watcher.run());
    }
    log!("listening on {}, scopes under {}", config.socket.display(), config.root.display());

    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let (config, watcher) = (Arc::clone(&config), Arc::clone(&watcher));
        std::thread::spawn(move || serve(stream, &config, &watcher));
    }
    Ok(())
}

fn enable_controllers(dir: &Path) {
    let available = fs::read_to_string(dir.join("cgroup.controllers")).unwrap_or_default();
    for controller in CONTROLLERS {
        if available.split_whitespace().any(|c| c == *controller) {
            let _ = write_file(&dir.join("cgroup.subtree_control"), &format!("+{controller}"));
        }
    }
}

fn write_file(path: &Path, value: &str) -> std::io::Result<()> {
    // Never O_CREAT: on cgroupfs a missing file means the controller is off.
    let mut file = fs::OpenOptions::new().write(true).open(path)?;
    file.write_all(value.as_bytes())
}

fn populated(scope: &Path) -> bool {
    fs::read_to_string(scope.join("cgroup.events"))
        .map(|events| !events.lines().any(|line| line.trim() == "populated 0"))
        .unwrap_or(false)
}

fn remove_scope(scope: &Path, fake: bool) -> std::io::Result<()> {
    if fake {
        fs::remove_dir_all(scope)
    } else {
        fs::remove_dir(scope)
    }
}

/// Collect scopes left over from before a restart.
fn sweep(root: &Path, watcher: &Watcher) {
    let Ok(users) = fs::read_dir(root) else { return };
    for user in users.flatten().filter(|e| e.file_name().to_string_lossy().starts_with("user-")) {
        let Ok(scopes) = fs::read_dir(user.path()) else { continue };
        for scope in scopes.flatten().map(|e| e.path()).filter(|p| p.is_dir()) {
            if populated(&scope) {
                watcher.watch(&scope);
            } else if remove_scope(&scope, watcher.fake).is_ok() {
                log!("collected stale {}", scope.display());
            }
        }
    }
}

/// Removes scopes when they empty, via inotify on `cgroup.events`.
struct Watcher {
    fd: i32,
    fake: bool,
    watched: Mutex<HashMap<i32, PathBuf>>,
}

impl Watcher {
    fn new(fake: bool) -> Result<Watcher, String> {
        let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC) };
        if fd < 0 {
            return Err(format!("inotify_init1: {}", std::io::Error::last_os_error()));
        }
        Ok(Watcher { fd, fake, watched: Mutex::new(HashMap::new()) })
    }

    fn watch(&self, scope: &Path) {
        let Ok(events) = CString::new(scope.join("cgroup.events").into_os_string().into_encoded_bytes()) else {
            return;
        };
        let wd = unsafe { libc::inotify_add_watch(self.fd, events.as_ptr(), libc::IN_MODIFY) };
        if wd < 0 {
            log!("cannot watch {}: {}", scope.display(), std::io::Error::last_os_error());
            return;
        }
        self.watched.lock().unwrap().insert(wd, scope.to_path_buf());
    }

    fn run(&self) {
        let mut buf = [0u8; 8192];
        loop {
            let n = unsafe { libc::read(self.fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                log!("inotify read failed; scopes will no longer be collected");
                return;
            }
            let mut offset = 0usize;
            while offset + std::mem::size_of::<libc::inotify_event>() <= n as usize {
                let event: libc::inotify_event =
                    unsafe { std::ptr::read_unaligned(buf.as_ptr().add(offset).cast()) };
                offset += std::mem::size_of::<libc::inotify_event>() + event.len as usize;
                if event.mask & libc::IN_IGNORED != 0 {
                    self.watched.lock().unwrap().remove(&event.wd);
                    continue;
                }
                let scope = self.watched.lock().unwrap().get(&event.wd).cloned();
                if let Some(scope) = scope {
                    if !populated(&scope) {
                        match remove_scope(&scope, self.fake) {
                            Ok(()) => {
                                if self.fake {
                                    self.watched.lock().unwrap().remove(&event.wd);
                                }
                                log!("collected {}", scope.display());
                            }
                            Err(e) => log!("cannot remove {}: {e}", scope.display()),
                        }
                    }
                }
            }
        }
    }
}

struct Peer {
    pid: i32,
    uid: u32,
    gid: u32,
}

fn peer(stream: &UnixStream) -> std::io::Result<Peer> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(Peer { pid: cred.pid, uid: cred.uid, gid: cred.gid })
}

fn in_group(peer: &Peer, gid: u32) -> bool {
    peer.uid == 0
        || peer.gid == gid
        || fs::read_to_string(format!("/proc/{}/status", peer.pid)).is_ok_and(|status| {
            status
                .lines()
                .find_map(|line| line.strip_prefix("Groups:"))
                .is_some_and(|groups| groups.split_whitespace().any(|g| g.parse() == Ok(gid)))
        })
}

fn serve(stream: UnixStream, config: &Config, watcher: &Watcher) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let reply = match peer(&stream) {
        Ok(peer) => match handle(&stream, &peer, config, watcher) {
            Ok(path) => {
                log!("pid {} (uid {}) → {path}", peer.pid, peer.uid);
                format!("ok {path}\n")
            }
            Err(message) => {
                log!("pid {} (uid {}) refused: {message}", peer.pid, peer.uid);
                format!("err {}\n", message.replace('\n', " "))
            }
        },
        Err(e) => format!("err cannot identify caller: {e}\n"),
    };
    let _ = (&stream).write_all(reply.as_bytes());
}

fn handle(stream: &UnixStream, peer: &Peer, config: &Config, watcher: &Watcher) -> Result<String, String> {
    if let Some(gid) = config.group {
        if !in_group(peer, gid) {
            return Err("Permission denied: not in the group allowed to create scopes".into());
        }
    }

    // Parse the request: bounded in size and line count.
    let mut lines = BufReader::new(stream.take(64 * 1024)).lines();
    let mut next = || -> Result<String, String> {
        lines
            .next()
            .ok_or("request ended early")?
            .map_err(|e| format!("reading request: {e}"))
    };
    if next()? != HELLO {
        return Err(format!("expected {HELLO}"));
    }
    let unit = next()?;
    let unit = unit.strip_prefix("unit ").ok_or("expected unit line")?.to_owned();
    if !valid_unit(&unit) {
        return Err(format!("Invalid unit name: {unit}"));
    }
    let host = Host::read();
    let mut writes = Vec::new();
    for _ in 0..64 {
        let line = next()?;
        if line == "end" {
            break;
        }
        let assignment = line.strip_prefix("prop ").ok_or("expected prop or end")?;
        match parse_property(assignment, &host)? {
            Setting::Write { file, value } => writes.push((file, value)),
            Setting::Ignored(_) => {}
        }
    }

    // Create the scope.
    let user = config.root.join(format!("user-{}", peer.uid));
    if !user.exists() {
        fs::create_dir(&user)
            .or_else(|e| if e.kind() == std::io::ErrorKind::AlreadyExists { Ok(()) } else { Err(e) })
            .map_err(|e| format!("creating {}: {e}", user.display()))?;
        if config.fake {
            fake_files(&user);
        }
    }
    enable_controllers(&user);
    let count = fs::read_dir(&user).map(|d| d.flatten().filter(|e| e.path().is_dir()).count()).unwrap_or(0);
    if count >= config.max_scopes {
        return Err(format!("Too many scopes ({count}) for uid {}", peer.uid));
    }
    let scope = user.join(&unit);
    if scope.exists() {
        if populated(&scope) {
            return Err(format!("Unit {unit} already exists."));
        }
        remove_scope(&scope, config.fake).map_err(|e| format!("Unit {unit} already exists: {e}"))?;
    }
    fs::create_dir(&scope).map_err(|e| format!("creating {}: {e}", scope.display()))?;
    if config.fake {
        fake_files(&scope);
    }

    let result = (|| {
        for (file, value) in &writes {
            let path = scope.join(file);
            if !path.exists() && OPTIONAL.contains(file) {
                log!("{file} unavailable on this kernel; skipped for {unit}");
                continue;
            }
            write_file(&path, value).map_err(|e| format!("setting {file}={value}: {e}"))?;
        }
        watcher.watch(&scope);
        write_file(&scope.join("cgroup.procs"), &peer.pid.to_string())
            .map_err(|e| format!("moving pid {} into {unit}: {e}", peer.pid))
    })();
    if let Err(message) = result {
        let _ = remove_scope(&scope, config.fake);
        return Err(message);
    }
    Ok(scope
        .strip_prefix("/sys/fs/cgroup")
        .map_or_else(|_| scope.display().to_string(), |rel| format!("/{}", rel.display())))
}

/// Stand-in interface files so the daemon can be exercised without root.
fn fake_files(dir: &Path) {
    for file in [
        "cgroup.procs",
        "cgroup.events",
        "cgroup.subtree_control",
        "memory.max",
        "memory.high",
        "memory.low",
        "memory.min",
        "memory.swap.max",
        "pids.max",
        "cpu.max",
        "cpu.weight",
        "cpu.idle",
        "io.weight",
        "cpuset.cpus",
        "cpuset.mems",
    ] {
        let _ = fs::write(dir.join(file), "");
    }
    let _ = fs::write(dir.join("cgroup.events"), "populated 1\nfrozen 0\n");
}
