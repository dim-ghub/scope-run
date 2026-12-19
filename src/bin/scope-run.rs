//! `scope-run`: the unprivileged half, a drop-in for the `systemd-run` command line.
//!
//! Installed (or symlinked) as `systemd-run`, it accepts the common options, asks
//! `scoped` to place this very process into a new limited cgroup, then execs the
//! command, so the command keeps this process's pid, process group, file
//! descriptors, environment and exit status, as with `systemd-run --scope`.
//!
//! Without `--scope`, systemd-run starts a background service; that is
//! emulated by a detached child placed in a `.service` cgroup (with `--wait`, it
//! waits and passes on the exit status).

use scope_run::{parse_property, valid_unit, Host, DEFAULT_SOCKET, HELLO};
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::Command;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Default)]
struct Options {
    scope: bool,
    quiet: bool,
    wait: bool,
    unit: Option<String>,
    properties: Vec<String>,
    setenv: Vec<(OsString, Option<OsString>)>,
    workdir: Option<OsString>,
    nice: Option<i32>,
    command: Vec<OsString>,
}

fn main() {
    let options = match parse(std::env::args_os().skip(1)) {
        Ok(options) => options,
        Err(message) => fail(&message),
    };
    // Validate locally first so mistakes are reported without the daemon.
    let host = Host::read();
    for property in &options.properties {
        if let Err(message) = parse_property(property, &host) {
            fail(&message);
        }
    }
    let unit = unit_name(&options);
    if !valid_unit(&unit) {
        fail(&format!("Invalid unit name: {unit}"));
    }
    if options.scope {
        enter(&unit, &options).unwrap_or_else(|message| fail(&message));
        if !options.quiet {
            eprintln!("Running scope as unit: {unit}");
        }
        let error = command(&options).exec();
        fail(&format!("Failed to execute {}: {error}", options.command[0].to_string_lossy()));
    } else {
        service(&unit, &options);
    }
}

fn fail(message: &str) -> ! {
    eprintln!("{message}");
    std::process::exit(1);
}

const HELP: &str = "\
scope-run: systemd-run for OpenRC, via the scoped daemon.

usage: systemd-run [OPTIONS...] COMMAND [ARGS...]

  --scope                 Run in a transient scope (the usual mode)
  -u, --unit=NAME         Unit name (default: run-r<random>)
  -p, --property=K=V      MemoryMax MemoryHigh MemoryLow MemoryMin MemorySwapMax
                          MemoryZSwapMax TasksMax CPUWeight CPUQuota IOWeight
                          AllowedCPUs AllowedMemoryNodes (others are accepted
                          and ignored when they have no cgroup meaning, e.g.
                          TimeoutStopSec)
  -E, --setenv=K[=V]      Set an environment variable for the command
  --working-directory=DIR Run the command in DIR
  --nice=N                Run the command at this nice level
  -q, --quiet             Do not print the unit name
  --wait                  (service mode) wait and return the command's status
  --user, --system, --collect, -G, --same-dir, -d, --no-ask-password,
  --no-block, --slice, --description, -r, --remain-after-exit, --pty, -t,
  --pipe, -P, --expand-environment are accepted for compatibility.
  -h, --help / --version
";

fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Options, String> {
    let mut options = Options::default();
    while let Some(arg) = args.next() {
        let text = arg.to_string_lossy().into_owned();
        if text == "--" {
            options.command.extend(args);
            break;
        }
        if !text.starts_with('-') || text == "-" {
            options.command.push(arg);
            options.command.extend(args);
            break;
        }
        // Split --long=value and -xVALUE forms.
        let (flag, inline) = if let Some(long) = text.strip_prefix("--") {
            match long.split_once('=') {
                Some((name, value)) => (format!("--{name}"), Some(value.to_owned())),
                None => (text.clone(), None),
            }
        } else if text.len() > 2 && matches!(&text[..2], "-p" | "-u" | "-E") {
            (text[..2].to_owned(), Some(text[2..].to_owned()))
        } else {
            (text.clone(), None)
        };
        let mut value = |name: &str| -> Result<String, String> {
            match &inline {
                Some(value) => Ok(value.clone()),
                None => args
                    .next()
                    .map(|v| v.to_string_lossy().into_owned())
                    .ok_or_else(|| format!("option '{name}' requires an argument")),
            }
        };
        match flag.as_str() {
            "--scope" => options.scope = true,
            "-q" | "--quiet" => options.quiet = true,
            "--wait" => options.wait = true,
            "-u" | "--unit" => options.unit = Some(value(&flag)?),
            "-p" | "--property" => options.properties.push(value(&flag)?),
            "-E" | "--setenv" => {
                let assignment = value(&flag)?;
                options.setenv.push(match assignment.split_once('=') {
                    Some((k, v)) => (k.into(), Some(v.into())),
                    None => (assignment.into(), None),
                });
            }
            "--working-directory" => options.workdir = Some(value(&flag)?.into()),
            "--nice" => options.nice = Some(value(&flag)?.parse().map_err(|_| "Invalid nice level")?),
            "--slice" | "--description" | "--service-type" | "--on-active" | "--path-property" => {
                value(&flag)?;
            }
            "--user" | "--system" | "--collect" | "-G" | "--same-dir" | "-d" | "--no-ask-password" | "--no-block"
            | "-r" | "--remain-after-exit" | "--pty" | "-t" | "--pipe" | "-P" | "--expand-environment" => {}
            "--uid" | "--gid" | "-H" | "--host" | "-M" | "--machine" => {
                return Err(format!("{flag} is not supported by scope-run"));
            }
            "-h" | "--help" => {
                print!("{HELP}");
                std::process::exit(0);
            }
            "--version" => {
                println!("scope-run {VERSION} (systemd-run compatible, OpenRC)");
                std::process::exit(0);
            }
            _ => return Err(format!("Unknown option: {text}")),
        }
    }
    if options.command.is_empty() {
        return Err("Command line to execute required.".into());
    }
    Ok(options)
}

fn unit_name(options: &Options) -> String {
    let suffix = if options.scope { ".scope" } else { ".service" };
    match &options.unit {
        Some(name) if name.ends_with(suffix) => name.clone(),
        Some(name) => format!("{name}{suffix}"),
        None => {
            let mut bytes = [0u8; 8];
            let _ = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut bytes));
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            format!("run-r{hex}{suffix}")
        }
    }
}

/// Ask scoped to move this process into the new cgroup.
fn enter(unit: &str, options: &Options) -> Result<String, String> {
    let socket = std::env::var_os("SCOPED_SOCKET").unwrap_or_else(|| DEFAULT_SOCKET.into());
    let stream = UnixStream::connect(&socket).map_err(|e| {
        format!(
            "Failed to connect to scoped at {}: {e}\n\
             Is the service running? (rc-service scoped start)",
            socket.to_string_lossy()
        )
    })?;
    let mut request = format!("{HELLO}\nunit {unit}\n");
    for property in &options.properties {
        if property.contains('\n') {
            return Err("property values cannot contain newlines".into());
        }
        request.push_str(&format!("prop {property}\n"));
    }
    request.push_str("end\n");
    (&stream).write_all(request.as_bytes()).map_err(|e| format!("Failed to talk to scoped: {e}"))?;
    let mut reply = String::new();
    BufReader::new(&stream)
        .read_line(&mut reply)
        .map_err(|e| format!("Failed to read reply from scoped: {e}"))?;
    let reply = reply.trim_end();
    if let Some(path) = reply.strip_prefix("ok ") {
        Ok(path.to_owned())
    } else if let Some(message) = reply.strip_prefix("err ") {
        Err(format!("Failed to start transient scope unit: {message}"))
    } else {
        Err("Failed to start transient scope unit: no reply from scoped".into())
    }
    // `stream` is close-on-exec (Rust's default), so it never leaks into the command.
}

fn command(options: &Options) -> Command {
    let mut command = Command::new(&options.command[0]);
    command.args(&options.command[1..]);
    for (key, value) in &options.setenv {
        match value {
            Some(value) => command.env(key, value),
            None => match std::env::var_os(key) {
                Some(value) => command.env(key, value),
                None => command.env_remove(key),
            },
        };
    }
    if let Some(dir) = &options.workdir {
        command.current_dir(dir);
    }
    if let Some(nice) = options.nice {
        unsafe {
            command.pre_exec(move || {
                if libc::setpriority(libc::PRIO_PROCESS, 0, nice) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    command
}

/// Service mode: a detached child enters a `.service` cgroup and execs; it reports
/// failure before exec through a close-on-exec pipe (EOF on the pipe means success).
fn service(unit: &str, options: &Options) -> ! {
    let mut fds = [0; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        fail(&format!("pipe: {}", std::io::Error::last_os_error()));
    }
    let (reader, writer) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    match unsafe { libc::fork() } {
        -1 => fail(&format!("fork: {}", std::io::Error::last_os_error())),
        0 => {
            drop(reader);
            let mut report = std::fs::File::from(writer);
            if !options.wait {
                unsafe { libc::setsid() };
                if let Ok(null) = std::fs::OpenOptions::new().read(true).write(true).open("/dev/null") {
                    for fd in 0..3 {
                        unsafe { libc::dup2(null.as_raw_fd(), fd) };
                    }
                }
            }
            let error = match enter(unit, options) {
                Ok(_) => {
                    let error = command(options).exec();
                    format!("Failed to execute {}: {error}", options.command[0].to_string_lossy())
                }
                Err(message) => message,
            };
            let _ = report.write_all(error.as_bytes());
            unsafe { libc::_exit(1) };
        }
        child => {
            drop(writer);
            let mut error = String::new();
            let _ = std::fs::File::from(reader).read_to_string(&mut error);
            if !error.is_empty() {
                fail(&error);
            }
            if !options.quiet {
                eprintln!("Running as unit: {unit}");
            }
            if !options.wait {
                std::process::exit(0);
            }
            let mut status = 0;
            while unsafe { libc::waitpid(child, &mut status, 0) } < 0 {
                if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                    fail("waitpid failed");
                }
            }
            if libc::WIFEXITED(status) {
                std::process::exit(libc::WEXITSTATUS(status));
            }
            std::process::exit(128 + libc::WTERMSIG(status));
        }
    }
}
