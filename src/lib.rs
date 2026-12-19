//! Shared pieces of `scoped` (the root daemon) and `scope-run` (the client):
//! the wire protocol, unit-name rules and systemd property → cgroup v2 mapping.
//!
//! Protocol (one request per connection, text lines over a Unix stream socket):
//!
//! ```text
//! client → daemon:  scope-run/1
//!                   unit <name>.scope|<name>.service
//!                   prop <Key>=<Value>        (zero or more)
//!                   end
//! daemon → client:  ok <cgroup path relative to /sys/fs/cgroup>
//!                   | err <message>
//! ```
//!
//! The daemon moves the *connecting process* (its SO_PEERCRED pid) into the new
//! cgroup before it answers `ok`; the client then execs the command.

pub const DEFAULT_SOCKET: &str = "/run/scoped.sock";
pub const DEFAULT_ROOT: &str = "/sys/fs/cgroup/scoped.slice";
pub const HELLO: &str = "scope-run/1";

/// A unit name as systemd accepts it (the subset that is safe as one path component).
pub fn valid_unit(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".scope").or_else(|| name.strip_suffix(".service")) else {
        return false;
    };
    !stem.is_empty()
        && name.len() <= 255
        && !stem.starts_with('.')
        && stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'.' | b'-' | b'@' | b'\\'))
}

/// What one `-p Key=Value` turns into.
#[derive(Debug, PartialEq, Eq)]
pub enum Setting {
    /// Write `value` to the cgroup interface file `file`.
    Write { file: &'static str, value: String },
    /// A property that is meaningful to systemd but has no cgroup effect here.
    Ignored(&'static str),
}

/// Machine facts needed to resolve percentages.
pub struct Host {
    pub memory_bytes: u64,
    pub pid_max: u64,
}

impl Host {
    pub fn read() -> Host {
        let memory_bytes = std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|text| {
                text.lines().find_map(|line| {
                    line.strip_prefix("MemTotal:")?.split_whitespace().next()?.parse::<u64>().ok()
                })
            })
            .map_or(u64::MAX, |kib| kib * 1024);
        let pid_max = std::fs::read_to_string("/proc/sys/kernel/threads-max")
            .ok()
            .and_then(|text| text.trim().parse().ok())
            .unwrap_or(4_194_304);
        Host { memory_bytes, pid_max }
    }
}

const IGNORED: &[&str] = &[
    "TimeoutStopSec",
    "TimeoutStopUSec",
    "CollectMode",
    "Description",
    "Documentation",
    "KillMode",
    "KillSignal",
    "SendSIGKILL",
    "SendSIGHUP",
    "FinalKillSignal",
    "Delegate",
    "MemoryAccounting",
    "TasksAccounting",
    "CPUAccounting",
    "IOAccounting",
    "IPAccounting",
    "CPUQuotaPeriodSec",
    "OOMPolicy",
    "Slice",
];

/// Translate one systemd resource-control assignment into a cgroup v2 write.
pub fn parse_property(assignment: &str, host: &Host) -> Result<Setting, String> {
    let (key, value) = assignment
        .split_once('=')
        .ok_or_else(|| format!("Not an assignment: {assignment}"))?;
    let (key, value) = (key.trim(), value.trim());
    let write = |file: &'static str, value: String| Ok(Setting::Write { file, value });
    match key {
        "MemoryMax" | "MemoryLimit" => write("memory.max", bytes_or_percent(value, host.memory_bytes, key)?),
        "MemoryHigh" => write("memory.high", bytes_or_percent(value, host.memory_bytes, key)?),
        "MemoryLow" => write("memory.low", bytes_or_percent(value, host.memory_bytes, key)?),
        "MemoryMin" => write("memory.min", bytes_or_percent(value, host.memory_bytes, key)?),
        "MemorySwapMax" => write("memory.swap.max", bytes_or_percent(value, host.memory_bytes, key)?),
        "MemoryZSwapMax" => write("memory.zswap.max", bytes_or_percent(value, host.memory_bytes, key)?),
        "TasksMax" => {
            let value = if let Some(percent) = value.strip_suffix('%') {
                let percent = number(percent, key)?;
                ((host.pid_max as f64 * percent / 100.0) as u64).max(1).to_string()
            } else if value == "infinity" {
                "max".to_owned()
            } else {
                value.parse::<u64>().map_err(|_| invalid(key, value))?.to_string()
            };
            write("pids.max", value)
        }
        "CPUWeight" => {
            if value == "idle" {
                return write("cpu.idle", "1".to_owned());
            }
            write("cpu.weight", weight(value, key)?.to_string())
        }
        "CPUQuota" => {
            if value.is_empty() || value == "infinity" {
                return write("cpu.max", "max 100000".to_owned());
            }
            let percent = number(value.strip_suffix('%').ok_or_else(|| invalid(key, value))?, key)?;
            if percent <= 0.0 {
                return Err(invalid(key, value));
            }
            write("cpu.max", format!("{} 100000", (percent * 1000.0).round() as u64))
        }
        "IOWeight" => write("io.weight", format!("default {}", weight(value, key)?)),
        "AllowedCPUs" => write("cpuset.cpus", cpu_list(value, key)?),
        "AllowedMemoryNodes" => write("cpuset.mems", cpu_list(value, key)?),
        _ => IGNORED
            .iter()
            .find(|ignored| **ignored == key)
            .map(|ignored| Setting::Ignored(ignored))
            .ok_or_else(|| format!("Unknown or unsupported property: {key}")),
    }
}

fn invalid(key: &str, value: &str) -> String {
    format!("Invalid value for {key}: {value}")
}

fn number(text: &str, key: &str) -> Result<f64, String> {
    text.parse::<f64>()
        .ok()
        .filter(|n| n.is_finite() && *n >= 0.0)
        .ok_or_else(|| invalid(key, text))
}

fn weight(value: &str, key: &str) -> Result<u32, String> {
    value
        .parse::<u32>()
        .ok()
        .filter(|w| (1..=10000).contains(w))
        .ok_or_else(|| invalid(key, value))
}

fn cpu_list(value: &str, key: &str) -> Result<String, String> {
    let ok = !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit() || matches!(b, b',' | b'-' | b' '));
    if ok {
        Ok(value.split_whitespace().collect::<Vec<_>>().join(","))
    } else {
        Err(invalid(key, value))
    }
}

/// systemd byte syntax: `infinity`, `N%`, or a number with an optional
/// base-1024 suffix (B K M G T P E), fractions allowed (`1.5G`).
pub fn bytes_or_percent(value: &str, total: u64, key: &str) -> Result<String, String> {
    if value == "infinity" {
        return Ok("max".to_owned());
    }
    if let Some(percent) = value.strip_suffix('%') {
        let percent = number(percent, key)?;
        if percent > 100.0 {
            return Err(invalid(key, value));
        }
        return Ok(((total as f64 * percent / 100.0) as u64).to_string());
    }
    let split = value.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(value.len());
    let (digits, suffix) = value.split_at(split);
    let scale: u64 = match suffix {
        "" | "B" => 1,
        "K" => 1 << 10,
        "M" => 1 << 20,
        "G" => 1 << 30,
        "T" => 1 << 40,
        "P" => 1 << 50,
        "E" => 1 << 60,
        _ => return Err(invalid(key, value)),
    };
    if digits.is_empty() {
        return Err(invalid(key, value));
    }
    let bytes = if digits.contains('.') {
        let n = number(digits, key)? * scale as f64;
        if n >= u64::MAX as f64 {
            return Err(invalid(key, value));
        }
        n as u64
    } else {
        digits
            .parse::<u64>()
            .ok()
            .and_then(|n| n.checked_mul(scale))
            .ok_or_else(|| invalid(key, value))?
    };
    Ok(bytes.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: Host = Host { memory_bytes: 16 << 30, pid_max: 100_000 };

    fn w(file: &'static str, value: &str) -> Result<Setting, String> {
        Ok(Setting::Write { file, value: value.to_owned() })
    }

    #[test]
    fn pengvin_properties() {
        assert_eq!(parse_property("MemoryMax=12288M", &HOST), w("memory.max", "12884901888"));
        assert_eq!(parse_property("MemorySwapMax=0M", &HOST), w("memory.swap.max", "0"));
        assert_eq!(parse_property("TimeoutStopSec=10", &HOST), Ok(Setting::Ignored("TimeoutStopSec")));
        assert_eq!(parse_property("TasksMax=1024", &HOST), w("pids.max", "1024"));
    }

    #[test]
    fn byte_forms() {
        assert_eq!(parse_property("MemoryHigh=1.5G", &HOST), w("memory.high", "1610612736"));
        assert_eq!(parse_property("MemoryMax=infinity", &HOST), w("memory.max", "max"));
        assert_eq!(parse_property("MemoryMax=50%", &HOST), w("memory.max", &(8u64 << 30).to_string()));
        assert_eq!(parse_property("MemoryMax=4096", &HOST), w("memory.max", "4096"));
        assert!(parse_property("MemoryMax=12X", &HOST).is_err());
        assert!(parse_property("MemoryMax=", &HOST).is_err());
        assert!(parse_property("MemoryMax=-1", &HOST).is_err());
        assert!(parse_property("MemoryMax=99999999E", &HOST).is_err());
    }

    #[test]
    fn cpu_and_io() {
        assert_eq!(parse_property("CPUQuota=150%", &HOST), w("cpu.max", "150000 100000"));
        assert_eq!(parse_property("CPUWeight=idle", &HOST), w("cpu.idle", "1"));
        assert_eq!(parse_property("CPUWeight=200", &HOST), w("cpu.weight", "200"));
        assert_eq!(parse_property("IOWeight=50", &HOST), w("io.weight", "default 50"));
        assert_eq!(parse_property("AllowedCPUs=0-3 8", &HOST), w("cpuset.cpus", "0-3,8"));
        assert!(parse_property("CPUWeight=0", &HOST).is_err());
        assert!(parse_property("TasksMax=10%", &HOST).is_ok());
    }

    #[test]
    fn unknown_rejected() {
        assert!(parse_property("ExecStart=/bin/sh", &HOST).is_err());
        assert!(parse_property("garbage", &HOST).is_err());
    }

    #[test]
    fn unit_names() {
        assert!(valid_unit("pengvin-title-1234.scope"));
        assert!(valid_unit("run-r0123abcd.service"));
        assert!(!valid_unit("x"));
        assert!(!valid_unit(".scope"));
        assert!(!valid_unit("../etc.scope"));
        assert!(!valid_unit("a/b.scope"));
        assert!(!valid_unit(".hidden.scope"));
    }
}
