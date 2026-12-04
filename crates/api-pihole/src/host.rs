//! Reads of the machine Ferrous runs on, for the `/info/*` routes and
//! `/padd`. They read the same `/proc` and `/sys` files FTL does; where a
//! file is missing (or off Linux) a value is 0 or null. All of them block,
//! so call them from `spawn_blocking`.

use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use crate::dto::info::{
    DatabaseOwner, DatabaseOwnerGroup, DatabaseOwnerUser, DmiBoard, DmiProduct, DmiVendor, HostDmi,
    HostInfo, HostUname, ProcessUsage, RamInfo, SensorChip, SensorTemp, SwapInfo, SystemCpu,
    SystemInfo, SystemLoad, SystemMemory,
};

/// FTL caps the process memory share just below 100%.
const MAX_PROCESS_MEM_PERCENT: f64 = 99.9;

/// How often FTL recomputes CPU use (gc.c CPU_AVERAGE_INTERVAL).
const CPU_INTERVAL_SECS: f64 = 10.0;

/// The last CPU sample and the use computed from it; see [`cpu_usage`].
static CPU_SAMPLE: Mutex<Option<(CpuTimes, CpuUsage)>> = Mutex::new(None);

/// Busy CPU time of the host and of this process, in seconds, read at
/// `uptime` seconds since boot.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct CpuTimes {
    uptime: f64,
    /// user + nice + system of `/proc/stat` (procps.c parse_proc_stat).
    total: f64,
    /// utime + stime of `/proc/self/stat` (procps.c parse_proc_self_stat).
    process: f64,
    /// When this process started, in seconds since boot.
    process_start: f64,
}

/// CPU use in percent of all configured processors.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct CpuUsage {
    pub total: f64,
    pub process: f64,
}

/// `/proc/meminfo` values, in kB.
#[derive(Default)]
struct MemInfo {
    total: u64,
    free: u64,
    available: u64,
    page_cached: u64,
    buffers: u64,
    slab_reclaimable: u64,
    swap_total: u64,
    swap_free: u64,
}

impl MemInfo {
    fn read() -> Self {
        let Ok(content) = std::fs::read_to_string("/proc/meminfo") else {
            return Self::default();
        };
        let mut mem = Self::default();
        for line in content.lines() {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let field = match key {
                "MemTotal" => &mut mem.total,
                "MemFree" => &mut mem.free,
                "MemAvailable" => &mut mem.available,
                "Cached" => &mut mem.page_cached,
                "Buffers" => &mut mem.buffers,
                "SReclaimable" => &mut mem.slab_reclaimable,
                "SwapTotal" => &mut mem.swap_total,
                "SwapFree" => &mut mem.swap_free,
                _ => continue,
            };
            *field = parse_kb_value(value);
        }
        mem
    }

    /// As `free` (procps) computes them; inside an LXC container the host's
    /// numbers can exceed the container's total, so fall back to plain free.
    fn ram(&self) -> RamInfo {
        let reclaimable = self.page_cached + self.slab_reclaimable + self.buffers;
        let used = if self.total >= self.free + reclaimable {
            self.total - self.free - reclaimable
        } else {
            self.total.saturating_sub(self.free)
        };
        let available = if self.available > self.total {
            self.free
        } else {
            self.available
        };
        RamInfo {
            total: self.total,
            free: self.free,
            used,
            available,
            used_percent: percent(used as f64, self.total as f64),
        }
    }

    fn swap(&self) -> SwapInfo {
        let used = self.swap_total.saturating_sub(self.swap_free);
        SwapInfo {
            total: self.swap_total,
            free: self.swap_free,
            used,
            used_percent: percent(used as f64, self.swap_total as f64),
        }
    }
}

pub(crate) fn read_system() -> SystemInfo {
    let mem = MemInfo::read();
    let (raw, procs) = read_loadavg();
    let nprocs = configured_processors();
    let load_percent = raw.map(|load| percent(load, nprocs as f64));
    let cpu = cpu_usage();
    SystemInfo {
        uptime: read_host_uptime(),
        memory: SystemMemory {
            ram: mem.ram(),
            swap: mem.swap(),
        },
        procs,
        cpu: SystemCpu {
            nprocs,
            cpu_percent: cpu.total,
            load: SystemLoad {
                raw,
                percent: load_percent,
            },
        },
        ftl: ProcessUsage {
            mem_percent: process_mem_percent(mem.total),
            cpu_percent: cpu.process,
        },
    }
}

/// CPU use as FTL reports it (daemon.c calc_cpu_usage): busy time over an
/// interval, per configured processor. FTL samples every 10 seconds from
/// startup. Here the sample is taken on request and kept for 10 seconds;
/// the first request reports the averages since boot and since this
/// process started.
pub(crate) fn cpu_usage() -> CpuUsage {
    let Some(now) = read_cpu_times() else {
        return CpuUsage::default();
    };
    let mut sample = CPU_SAMPLE.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((last, usage)) = *sample {
        if now.uptime - last.uptime < CPU_INTERVAL_SECS {
            return usage;
        }
    }
    let since = sample.map_or(
        CpuTimes {
            process_start: now.process_start,
            ..CpuTimes::default()
        },
        |(last, _)| last,
    );
    let usage = cpu_usage_between(&since, &now, configured_processors());
    *sample = Some((now, usage));
    usage
}

/// The process never reads above the host: their counters tick apart, so
/// FTL caps it (daemon.c get_ftl_cpu_percentage).
fn cpu_usage_between(since: &CpuTimes, now: &CpuTimes, nprocs: u64) -> CpuUsage {
    let percent = |busy: f64, seconds: f64| {
        if seconds > 0.0 && nprocs > 0 {
            100.0 * busy / seconds / nprocs as f64
        } else {
            0.0
        }
    };
    let total = percent(now.total - since.total, now.uptime - since.uptime);
    let process = percent(
        now.process - since.process,
        now.uptime - since.uptime.max(now.process_start),
    );
    CpuUsage {
        total,
        process: process.min(total),
    }
}

#[cfg(target_os = "linux")]
fn read_cpu_times() -> Option<CpuTimes> {
    // SAFETY: sysconf takes no pointers and only reads a system setting.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if ticks <= 0 {
        return None;
    }
    let ticks = ticks as f64;
    let uptime: f64 = std::fs::read_to_string("/proc/uptime")
        .ok()?
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    let stat = std::fs::read_to_string("/proc/stat").ok()?;
    let total: u64 = stat
        .lines()
        .find_map(|line| line.strip_prefix("cpu "))?
        .split_whitespace()
        .take(3)
        .map(|field| field.parse::<u64>().ok())
        .sum::<Option<u64>>()?;
    let (process, start) = parse_self_stat(&std::fs::read_to_string("/proc/self/stat").ok()?)?;
    Some(CpuTimes {
        uptime,
        total: total as f64 / ticks,
        process: process as f64 / ticks,
        process_start: start as f64 / ticks,
    })
}

#[cfg(not(target_os = "linux"))]
fn read_cpu_times() -> Option<CpuTimes> {
    None
}

/// utime + stime (fields 14 and 15) and starttime (field 22) of
/// `/proc/self/stat`, in clock ticks. The command name in field 2 may hold
/// spaces, so the fields are counted after its closing parenthesis.
fn parse_self_stat(stat: &str) -> Option<(u64, u64)> {
    let fields: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    let field = |n: usize| fields.get(n - 3)?.parse::<u64>().ok();
    Some((field(14)? + field(15)?, field(22)?))
}

/// This process's resident memory as a share of the host's.
pub(crate) fn read_process_mem_percent() -> f64 {
    process_mem_percent(MemInfo::read().total)
}

fn process_mem_percent(total_kb: u64) -> f64 {
    let rss_kb = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find_map(|line| line.strip_prefix("VmRSS:"))
                .map(parse_kb_value)
        })
        .unwrap_or(0);
    percent(rss_kb as f64, total_kb as f64).min(MAX_PROCESS_MEM_PERCENT)
}

pub(crate) fn read_host() -> HostInfo {
    let dmi = |name: &str| read_sys_property(&format!("/sys/devices/virtual/dmi/id/{name}"));
    HostInfo {
        uname: read_uname(),
        model: read_sys_property("/sys/firmware/devicetree/base/model"),
        dmi: HostDmi {
            bios: DmiVendor {
                vendor: dmi("bios_vendor"),
            },
            board: DmiBoard {
                name: dmi("board_name"),
                vendor: dmi("board_vendor"),
                version: dmi("board_version"),
            },
            product: DmiProduct {
                name: dmi("product_name"),
                family: dmi("product_family"),
                version: dmi("product_version"),
            },
            sys: DmiVendor {
                vendor: dmi("sys_vendor"),
            },
        },
    }
}

/// hwmon chips FTL takes for the CPU's temperature (info.c get_sensors_obj).
const CPU_SENSOR_NAMES: [&str; 4] = ["k10temp", "coretemp", "cpu_thermal", "soc_thermal"];

/// FTL's defaults for `webserver.api.temp.limit` and `webserver.api.temp.unit`;
/// Ferrous has neither setting and reads temperatures in °C.
pub(crate) const HOT_LIMIT: f64 = 60.0;
pub(crate) const TEMPERATURE_UNIT: &str = "C";

/// The CPU temperature in °C, picked as FTL does: the first hwmon chip named
/// like a CPU sensor, then its first non-zero temperature. Null when none.
pub(crate) fn read_cpu_temp() -> Option<f64> {
    cpu_temp(&read_hwmon())
}

pub(crate) fn cpu_temp(chips: &[SensorChip]) -> Option<f64> {
    chips
        .iter()
        .find(|chip| CPU_SENSOR_NAMES.contains(&chip.name.as_str()))?
        .temps
        .first()
        .map(|temp| temp.value)
}

/// Every hwmon chip and its non-zero temperatures, as FTL lists them
/// (info.c get_hwmon_sensors). FTL keeps readdir's order; these come in
/// index order so the reply is stable.
pub(crate) fn read_hwmon() -> Vec<SensorChip> {
    read_hwmon_at(Path::new("/sys/class/hwmon"))
}

fn read_hwmon_at(root: &Path) -> Vec<SensorChip> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut dirs: Vec<(u32, String)> = entries
        .filter_map(|entry| {
            let dir = entry.ok()?.file_name().into_string().ok()?;
            let index = dir.strip_prefix("hwmon")?.parse().unwrap_or(u32::MAX);
            Some((index, dir))
        })
        .collect();
    dirs.sort();
    dirs.into_iter()
        .map(|(_, dir)| read_hwmon_chip(&root.join(&dir), dir))
        .collect()
}

fn read_hwmon_chip(path: &Path, dir: String) -> SensorChip {
    let name = std::fs::read_to_string(path.join("name"))
        .ok()
        .and_then(|name| first_line(&name))
        .unwrap_or_else(|| dir.clone());
    let source = std::fs::read_link(path)
        .ok()
        .map(|target| hwmon_source(&target.to_string_lossy()));

    let mut ids: Vec<u32> = std::fs::read_dir(path)
        .map(|entries| {
            entries
                .filter_map(|entry| {
                    let file_name = entry.ok()?.file_name().into_string().ok()?;
                    file_name
                        .strip_prefix("temp")?
                        .strip_suffix("_input")?
                        .parse()
                        .ok()
                })
                .collect()
        })
        .unwrap_or_default();
    ids.sort_unstable();
    let temps = ids
        .into_iter()
        .filter_map(|id| read_hwmon_temp(path, id))
        .collect();

    SensorChip {
        name,
        path: dir,
        source,
        temps,
    }
}

/// One `temp<id>_*` group, skipped when its input reads 0 (info.c
/// read_hwmon_sensors). The kernel reports millidegrees Celsius.
fn read_hwmon_temp(chip: &Path, id: u32) -> Option<SensorTemp> {
    let file = |suffix: &str| chip.join(format!("temp{id}_{suffix}"));
    let celsius = |suffix: &str| read_millidegrees(&file(suffix)).map(|raw| raw as f64 / 1000.0);
    read_millidegrees(&file("input")).filter(|&raw| raw != 0)?;
    Some(SensorTemp {
        name: std::fs::read_to_string(file("label"))
            .ok()
            .and_then(|label| first_line(&label)),
        value: celsius("input")?,
        max: celsius("max"),
        crit: celsius("crit"),
        sensor: format!("temp{id}"),
    })
}

fn read_millidegrees(path: &Path) -> Option<i64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// What `fgets` keeps of a sysfs value: the text before the first newline,
/// or nothing for an empty file.
fn first_line(text: &str) -> Option<String> {
    (!text.is_empty()).then(|| text.lines().next().unwrap_or_default().to_string())
}

/// The device behind a hwmon link, as files.c get_hwmon_target trims it:
/// `../../devices/platform/coretemp.0/hwmon/hwmon3` → `devices/platform/coretemp.0`.
fn hwmon_source(target: &str) -> String {
    let mut source = target;
    while let Some(rest) = source.strip_prefix("../") {
        source = rest;
    }
    match source.find("/hwmon") {
        Some(end) => source[..end].to_string(),
        None => source.to_string(),
    }
}

/// The database file's `stat`, as FTL reports it for its own database.
pub(crate) struct DatabaseFile {
    pub size: u64,
    pub file_type: &'static str,
    pub mode: String,
    pub atime: i64,
    pub mtime: i64,
    pub ctime: i64,
    pub owner: DatabaseOwner,
}

/// FTL's zeroed `stat` with `size`: an `Unknown` type with no permissions,
/// owned by nobody known.
fn unknown_file(size: u64) -> DatabaseFile {
    DatabaseFile {
        size,
        file_type: "Unknown",
        mode: permission_string(0),
        atime: 0,
        mtime: 0,
        ctime: 0,
        owner: DatabaseOwner {
            user: DatabaseOwnerUser {
                uid: 0,
                name: None,
                info: None,
            },
            group: DatabaseOwnerGroup { gid: 0, name: None },
        },
    }
}

/// A database on a server has no file here: only its size is reported.
pub(crate) fn database_server(size_bytes: u64) -> DatabaseFile {
    unknown_file(size_bytes)
}

/// A file that cannot be read reports as FTL's zeroed `stat` does.
pub(crate) fn read_database_file(path: &Path) -> DatabaseFile {
    let Ok(meta) = std::fs::metadata(path) else {
        return unknown_file(0);
    };
    // `metadata` follows links, so FTL's third type, `Symbolic link`, never shows.
    let file_type = if meta.is_file() {
        "Regular file"
    } else {
        "Unknown"
    };
    let (user_name, user_info) = match lookup_user(meta.uid()) {
        Some((name, info)) => (Some(name), Some(info)),
        None => (None, None),
    };
    DatabaseFile {
        size: meta.size(),
        file_type,
        mode: permission_string(meta.mode()),
        atime: meta.atime(),
        mtime: meta.mtime(),
        ctime: meta.ctime(),
        owner: DatabaseOwner {
            user: DatabaseOwnerUser {
                uid: meta.uid(),
                name: user_name,
                info: user_info,
            },
            group: DatabaseOwnerGroup {
                gid: meta.gid(),
                name: lookup_group(meta.gid()),
            },
        },
    }
}

/// Permissions as `ls` prints them, without the type: `rw-r--r--`.
fn permission_string(mode: u32) -> String {
    const FLAGS: [(u32, char); 9] = [
        (0o400, 'r'),
        (0o200, 'w'),
        (0o100, 'x'),
        (0o040, 'r'),
        (0o020, 'w'),
        (0o010, 'x'),
        (0o004, 'r'),
        (0o002, 'w'),
        (0o001, 'x'),
    ];
    FLAGS
        .iter()
        .map(|&(bit, flag)| if mode & bit != 0 { flag } else { '-' })
        .collect()
}

/// `(name, gecos)` of `uid` in `/etc/passwd`.
fn lookup_user(uid: u32) -> Option<(String, String)> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        let entry_uid: u32 = fields.nth(1)?.parse().ok()?;
        let gecos = fields.nth(1)?;
        (entry_uid == uid).then(|| (name.to_string(), gecos.to_string()))
    })
}

/// Name of `gid` in `/etc/group`.
fn lookup_group(gid: u32) -> Option<String> {
    let groups = std::fs::read_to_string("/etc/group").ok()?;
    groups.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        let entry_gid: u32 = fields.nth(1)?.parse().ok()?;
        (entry_gid == gid).then(|| name.to_string())
    })
}

/// First line of a `/sys` attribute, null when the host does not expose it.
/// Device-tree strings end in a NUL, which C reads as the end of the string.
fn read_sys_property(path: &str) -> Option<String> {
    let content = std::fs::read(path).ok()?;
    let line = content.split(|&b| b == b'\n' || b == 0).next()?;
    Some(String::from_utf8_lossy(line).into_owned())
}

/// Seconds since the host booted.
fn read_host_uptime() -> u64 {
    std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map_or(0, |secs| secs as u64)
}

/// The three load averages and the number of processes (threads included),
/// the fourth field's denominator.
fn read_loadavg() -> ([f64; 3], u64) {
    let Ok(content) = std::fs::read_to_string("/proc/loadavg") else {
        return ([0.0; 3], 0);
    };
    let mut fields = content.split_whitespace();
    let mut load = || fields.next().and_then(|v| v.parse().ok()).unwrap_or(0.0);
    let raw = [load(), load(), load()];
    let procs = content
        .split_whitespace()
        .nth(3)
        .and_then(|running_total| running_total.split_once('/'))
        .and_then(|(_, total)| total.parse().ok())
        .unwrap_or(0);
    (raw, procs)
}

fn parse_kb_value(s: &str) -> u64 {
    s.split_whitespace()
        .next()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

fn percent(part: f64, whole: f64) -> f64 {
    if whole > 0.0 {
        100.0 * part / whole
    } else {
        0.0
    }
}

/// Configured rather than online processors, as FTL counts them, so a
/// virtual machine with CPUs offline still reports its full size.
#[cfg(target_os = "linux")]
fn configured_processors() -> u64 {
    // SAFETY: sysconf takes no pointers and only reads a system setting.
    let count = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_CONF) };
    u64::try_from(count).unwrap_or(0)
}

#[cfg(not(target_os = "linux"))]
fn configured_processors() -> u64 {
    0
}

#[cfg(target_os = "linux")]
fn read_uname() -> HostUname {
    let mut uts = std::mem::MaybeUninit::<libc::utsname>::uninit();
    // SAFETY: `uts` is writable storage for exactly one `utsname`, which is
    // all the call writes.
    if unsafe { libc::uname(uts.as_mut_ptr()) } != 0 {
        return HostUname::default();
    }
    // SAFETY: uname returned 0, so it initialised every field of `uts`.
    let uts = unsafe { uts.assume_init() };
    HostUname {
        domainname: c_chars_to_string(&uts.domainname),
        machine: c_chars_to_string(&uts.machine),
        nodename: c_chars_to_string(&uts.nodename),
        release: c_chars_to_string(&uts.release),
        sysname: c_chars_to_string(&uts.sysname),
        version: c_chars_to_string(&uts.version),
    }
}

#[cfg(not(target_os = "linux"))]
fn read_uname() -> HostUname {
    HostUname::default()
}

/// A NUL-terminated `utsname` field; the kernel always terminates them.
#[cfg(target_os = "linux")]
fn c_chars_to_string(field: &[libc::c_char]) -> String {
    let bytes: Vec<u8> = field
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn permission_string_prints_mode_bits_as_ls_does() {
        assert_eq!(permission_string(0o100644), "rw-r--r--");
        assert_eq!(permission_string(0o750), "rwxr-x---");
        assert_eq!(permission_string(0), "---------");
    }

    #[test]
    fn ram_used_leaves_out_cache_and_buffers() {
        let mem = MemInfo {
            total: 1000,
            free: 200,
            available: 600,
            page_cached: 250,
            buffers: 50,
            slab_reclaimable: 100,
            ..MemInfo::default()
        };
        let ram = mem.ram();
        assert_eq!(ram.used, 400);
        assert_eq!(ram.used_percent, 40.0);
        assert_eq!(ram.available, 600);
    }

    #[test]
    fn cpu_use_is_busy_time_per_processor_over_the_interval() {
        let since = CpuTimes {
            uptime: 100.0,
            total: 50.0,
            process: 2.0,
            process_start: 10.0,
        };
        let now = CpuTimes {
            uptime: 110.0,
            total: 58.0,
            process: 3.0,
            ..since
        };

        // 8 busy seconds of 10 on 4 processors; the process used 1 of them.
        let usage = cpu_usage_between(&since, &now, 4);
        assert_eq!(usage.total, 20.0);
        assert_eq!(usage.process, 2.5);
    }

    #[test]
    fn first_cpu_sample_averages_since_boot_and_since_the_process_started() {
        let now = CpuTimes {
            uptime: 1000.0,
            total: 400.0,
            process: 9.0,
            process_start: 910.0,
        };
        let boot = CpuTimes {
            process_start: now.process_start,
            ..CpuTimes::default()
        };

        let usage = cpu_usage_between(&boot, &now, 2);
        assert_eq!(usage.total, 20.0, "400 s over 1000 s on 2 processors");
        assert_eq!(usage.process, 5.0, "9 s over the 90 s since it started");
    }

    #[test]
    fn process_cpu_use_never_reads_above_the_host() {
        let since = CpuTimes::default();
        let now = CpuTimes {
            uptime: 10.0,
            total: 1.0,
            process: 2.0,
            process_start: 0.0,
        };

        let usage = cpu_usage_between(&since, &now, 1);
        assert_eq!(usage.process, usage.total);
    }

    #[test]
    fn self_stat_fields_are_counted_after_the_command_name() {
        let stat = "4242 (ferrous dns) S 1 4242 4242 0 -1 4194560 100 0 0 0 \
                    150 30 0 0 20 0 8 0 777 123456 789";

        assert_eq!(parse_self_stat(stat), Some((180, 777)));
    }

    #[test]
    fn database_file_reports_size_type_and_owner() {
        let path = std::env::temp_dir().join(format!("ferrous-info-db-{}", std::process::id()));
        std::fs::write(&path, b"12345").expect("failed to write the file");
        let meta = std::fs::metadata(&path).expect("failed to stat the file");

        let file = read_database_file(&path);
        std::fs::remove_file(&path).expect("failed to remove the file");

        assert_eq!(file.size, 5);
        assert_eq!(file.file_type, "Regular file");
        assert_eq!(file.mode, permission_string(meta.mode()));
        assert_eq!(file.mtime, meta.mtime());
        assert_eq!(file.owner.user.uid, meta.uid());
        assert_eq!(file.owner.group.gid, meta.gid());
    }

    /// A sysfs-like tree under the temp dir: `class/hwmon` holds the chips,
    /// one of them a link into `devices/` as on a real system.
    fn fake_hwmon(test: &str) -> PathBuf {
        let base =
            std::env::temp_dir().join(format!("ferrous-hwmon-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("class/hwmon");
        let write = |path: PathBuf, text: &str| {
            std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            std::fs::write(path, text).expect("write");
        };

        write(root.join("hwmon0/name"), "nvme\n");
        write(root.join("hwmon0/temp1_input"), "45850\n");
        write(root.join("hwmon0/temp1_label"), "Composite\n");
        write(root.join("hwmon0/temp1_max"), "82850\n");
        write(root.join("hwmon0/temp1_crit"), "89850\n");

        let device = base.join("devices/platform/coretemp.0/hwmon/hwmon10");
        write(device.join("name"), "coretemp\n");
        write(device.join("temp2_input"), "52000\n");
        write(device.join("temp2_label"), "Core 0\n");
        write(device.join("temp1_input"), "57000\n");
        write(device.join("temp1_label"), "Package id 0\n");
        write(device.join("temp3_input"), "0\n");
        std::os::unix::fs::symlink(
            "../../devices/platform/coretemp.0/hwmon/hwmon10",
            root.join("hwmon10"),
        )
        .expect("symlink");

        std::fs::create_dir_all(root.join("hwmon2")).expect("mkdir");
        base
    }

    #[test]
    fn hwmon_lists_every_chip_in_index_order_with_its_nonzero_temperatures() {
        let base = fake_hwmon("list");

        let chips = read_hwmon_at(&base.join("class/hwmon"));
        std::fs::remove_dir_all(&base).expect("cleanup");

        let names: Vec<(&str, &str)> = chips
            .iter()
            .map(|c| (c.path.as_str(), c.name.as_str()))
            .collect();
        // hwmon2 has no name file, so FTL names it after its directory.
        assert_eq!(
            names,
            [
                ("hwmon0", "nvme"),
                ("hwmon2", "hwmon2"),
                ("hwmon10", "coretemp")
            ]
        );

        let nvme = &chips[0];
        assert_eq!(nvme.source, None, "not a link");
        assert_eq!(nvme.temps.len(), 1);
        assert_eq!(nvme.temps[0].name.as_deref(), Some("Composite"));
        assert_eq!(nvme.temps[0].value, 45.85);
        assert_eq!(nvme.temps[0].max, Some(82.85));
        assert_eq!(nvme.temps[0].crit, Some(89.85));
        assert_eq!(nvme.temps[0].sensor, "temp1");

        assert!(chips[1].temps.is_empty());

        let core = &chips[2];
        assert_eq!(core.source.as_deref(), Some("devices/platform/coretemp.0"));
        let temps: Vec<(&str, f64)> = core
            .temps
            .iter()
            .map(|t| (t.sensor.as_str(), t.value))
            .collect();
        assert_eq!(temps, [("temp1", 57.0), ("temp2", 52.0)], "temp3 reads 0");
        assert_eq!(core.temps[1].max, None);
        assert_eq!(core.temps[1].crit, None);
    }

    #[test]
    fn cpu_temperature_is_the_first_reading_of_the_cpu_chip() {
        let base = fake_hwmon("cpu");

        let chips = read_hwmon_at(&base.join("class/hwmon"));
        std::fs::remove_dir_all(&base).expect("cleanup");

        assert_eq!(cpu_temp(&chips), Some(57.0));
        assert_eq!(cpu_temp(&chips[..2]), None, "no CPU-named chip");
    }
}
