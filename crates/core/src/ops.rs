//! Operations features: server hooks + database dumps (Phase 18),
//! personal known-folder presets (Phase 19), schedule generators
//! (Phase 20), and small helpers for structured logging / JSON
//! status (Phases 33-34).
//!
//! Hooks and dump commands come from the user's own config file and
//! run through the platform shell (`sh -c` / `cmd /C`), exactly like
//! cron/systemd `ExecStart` shell lines. They are never taken from a
//! snapshot, manifest, or remote data. Backup secrets
//! (`TB_BACKUP_PASSPHRASE*`, S3 keys, recovery/escrow material) are
//! scrubbed from the child environment so a hook cannot read them.

use crate::{Error, Result};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Environment variables never passed to hooks/dump commands.
const SECRET_ENV: &[&str] = &[
    "TB_BACKUP_PASSPHRASE",
    "TB_BACKUP_PASSPHRASE_FILE",
    "TB_BACKUP_NEW_PASSPHRASE",
    "TB_BACKUP_NEW_PASSPHRASE_FILE",
    "TB_BACKUP_S3_ACCESS_KEY",
    "TB_BACKUP_S3_SECRET_KEY",
    "TB_BACKUP_RECOVERY_KEY_FILE",
    "TB_BACKUP_ESCROW_PACKAGE",
];

/// Context exported to hook/dump child processes as `TB_BACKUP_*`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HookContext {
    /// "pre", "post", or "dump".
    pub phase: String,
    pub profile: String,
    pub device_name: String,
    pub store_dir: PathBuf,
    pub config_path: Option<PathBuf>,
    /// Set for post hooks after a snapshot was stored.
    pub snapshot_id: Option<String>,
    /// "success" / "failure" for post hooks.
    pub status: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookOutcome {
    pub command: String,
    pub success: bool,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
    /// Last bytes of combined stdout+stderr (for error reporting;
    /// hooks should not print secrets — we never add any).
    pub output_tail: String,
}

impl HookOutcome {
    pub fn describe_failure(&self) -> String {
        if self.timed_out {
            format!("hook timed out and was killed: {}", self.command)
        } else {
            format!(
                "hook failed (exit {}): {}{}",
                self.exit_code.map(|c| c.to_string()).unwrap_or_else(|| "signal".into()),
                self.command,
                if self.output_tail.trim().is_empty() {
                    String::new()
                } else {
                    format!("\n--- hook output (tail) ---\n{}", self.output_tail.trim_end())
                }
            )
        }
    }
}

/// Result of running a hook list: outcomes up to and including the
/// first failure (later hooks do not run after a failure).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HookRun {
    pub outcomes: Vec<HookOutcome>,
    pub failure: Option<String>,
}

impl HookRun {
    pub fn is_ok(&self) -> bool {
        self.failure.is_none()
    }
}

fn shell_command(command: &str) -> Command {
    if cfg!(windows) {
        let mut c = Command::new("cmd");
        c.args(["/C", command]);
        c
    } else {
        let mut c = Command::new("sh");
        c.args(["-c", command]);
        c
    }
}

fn apply_context(cmd: &mut Command, ctx: &HookContext) {
    for name in SECRET_ENV {
        cmd.env_remove(name);
    }
    cmd.env("TB_BACKUP_PHASE", &ctx.phase);
    cmd.env("TB_BACKUP_PROFILE", &ctx.profile);
    cmd.env("TB_BACKUP_DEVICE_NAME", &ctx.device_name);
    cmd.env("TB_BACKUP_STORE_DIR", &ctx.store_dir);
    if let Some(path) = &ctx.config_path {
        cmd.env("TB_BACKUP_CONFIG", path);
    }
    if let Some(id) = &ctx.snapshot_id {
        cmd.env("TB_BACKUP_SNAPSHOT_ID", id);
    }
    if let Some(status) = &ctx.status {
        cmd.env("TB_BACKUP_STATUS", status);
    }
}

/// Wait for a child with a timeout; kill it when the deadline passes.
/// Returns (exit_code, timed_out). Reader threads are joined by the
/// caller after this returns (pipes close when the child dies).
fn wait_with_timeout(child: &mut Child, timeout: Duration) -> (Option<i32>, bool) {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return (status.code(), false),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let status = child.wait().ok();
                    return (status.and_then(|s| s.code()), true);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return (None, false),
        }
    }
}

fn tail(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut start = text.len() - max;
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    format!("...{}", &text[start..])
}

/// Run one hook command through the shell with a timeout. Output is
/// captured (not inherited) so scheduled runs stay quiet; the tail
/// is surfaced on failure.
pub fn run_hook(command: &str, ctx: &HookContext, timeout_secs: u64) -> Result<HookOutcome> {
    let started = Instant::now();
    let mut cmd = shell_command(command);
    apply_context(&mut cmd, ctx);
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| Error::Io(std::io::Error::new(e.kind(), format!("spawn hook '{command}': {e}"))))?;
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = out_pipe.as_mut() {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = err_pipe.as_mut() {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let (exit_code, timed_out) = wait_with_timeout(&mut child, Duration::from_secs(timeout_secs.max(1)));
    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&stdout),
        String::from_utf8_lossy(&stderr)
    );
    Ok(HookOutcome {
        command: command.to_string(),
        success: !timed_out && exit_code == Some(0),
        exit_code,
        timed_out,
        duration_ms: started.elapsed().as_millis() as u64,
        output_tail: tail(&combined, 2000),
    })
}

/// Run hooks in order, stopping at the first failure.
pub fn run_hooks(commands: &[String], ctx: &HookContext, timeout_secs: u64) -> HookRun {
    let mut run = HookRun::default();
    for command in commands {
        match run_hook(command, ctx, timeout_secs) {
            Ok(outcome) => {
                let failed = !outcome.success;
                if failed {
                    run.failure = Some(outcome.describe_failure());
                }
                run.outcomes.push(outcome);
                if failed {
                    break;
                }
            }
            Err(e) => {
                run.failure = Some(e.to_string());
                break;
            }
        }
    }
    run
}

// ---------- Database dumps (Phase 18) ----------

/// One configured dump: `name=command`. The command's stdout is the
/// dump (e.g. `app=pg_dump appdb`, `site=mysqldump site`). The name
/// becomes the file name inside the snapshot under `db-dumps/`
/// (`.dump` appended when it has no extension).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbDump {
    pub name: String,
    pub command: String,
}

impl DbDump {
    pub fn file_name(&self) -> String {
        if self.name.contains('.') {
            self.name.clone()
        } else {
            format!("{}.dump", self.name)
        }
    }
}

pub fn parse_db_dump(spec: &str) -> Result<DbDump> {
    let (name, command) = spec.split_once('=').ok_or_else(|| {
        Error::InvalidConfig(format!(
            "db dump '{spec}' must be name=command (e.g. app=pg_dump appdb)"
        ))
    })?;
    let (name, command) = (name.trim(), command.trim());
    if name.is_empty()
        || name.starts_with('.')
        || name.contains("..")
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
    {
        return Err(Error::InvalidConfig(format!(
            "db dump name '{name}' must be letters/digits/._- only (it becomes a file name)"
        )));
    }
    if command.is_empty() {
        return Err(Error::InvalidConfig(format!("db dump '{name}' has an empty command")));
    }
    Ok(DbDump { name: name.to_string(), command: command.to_string() })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DumpOutcome {
    pub name: String,
    pub file_name: String,
    pub bytes: u64,
    pub duration_ms: u64,
}

/// Run every dump into `staging_dir` (created if needed), streaming
/// stdout to `<name>.partial` then renaming, so a failed dump never
/// leaves a half file that could be snapshotted. Any failure (non-zero
/// exit, timeout, empty output) aborts with an error: a backup that
/// silently misses its database is worse than no backup.
pub fn run_db_dumps(
    dumps: &[DbDump],
    staging_dir: &Path,
    ctx: &HookContext,
    timeout_secs: u64,
) -> Result<Vec<DumpOutcome>> {
    fs::create_dir_all(staging_dir)?;
    let mut outcomes = Vec::new();
    for dump in dumps {
        let started = Instant::now();
        let partial = staging_dir.join(format!("{}.partial", dump.file_name()));
        let final_path = staging_dir.join(dump.file_name());
        let file = fs::File::create(&partial)?;
        let mut cmd = shell_command(&dump.command);
        let mut dump_ctx = ctx.clone();
        dump_ctx.phase = "dump".to_string();
        apply_context(&mut cmd, &dump_ctx);
        cmd.env("TB_BACKUP_DUMP_NAME", &dump.name);
        cmd.stdin(Stdio::null()).stdout(Stdio::from(file)).stderr(Stdio::piped());
        let mut child = cmd.spawn().map_err(|e| {
            Error::Io(std::io::Error::new(e.kind(), format!("spawn dump '{}': {e}", dump.name)))
        })?;
        let mut err_pipe = child.stderr.take();
        let err_thread = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(p) = err_pipe.as_mut() {
                let _ = p.read_to_end(&mut buf);
            }
            buf
        });
        let (exit_code, timed_out) =
            wait_with_timeout(&mut child, Duration::from_secs(timeout_secs.max(1)));
        let stderr = String::from_utf8_lossy(&err_thread.join().unwrap_or_default()).to_string();
        let bytes = fs::metadata(&partial).map(|m| m.len()).unwrap_or(0);
        if timed_out || exit_code != Some(0) || bytes == 0 {
            let _ = fs::remove_file(&partial);
            let why = if timed_out {
                "timed out and was killed".to_string()
            } else if exit_code != Some(0) {
                format!("exit {}", exit_code.map(|c| c.to_string()).unwrap_or_else(|| "signal".into()))
            } else {
                "produced empty output".to_string()
            };
            return Err(Error::InvalidConfig(format!(
                "db dump '{}' failed ({why}): {}{}",
                dump.name,
                dump.command,
                if stderr.trim().is_empty() {
                    String::new()
                } else {
                    format!("\n--- dump stderr (tail) ---\n{}", tail(stderr.trim_end(), 2000))
                }
            )));
        }
        fs::rename(&partial, &final_path)?;
        outcomes.push(DumpOutcome {
            name: dump.name.clone(),
            file_name: dump.file_name(),
            bytes,
            duration_ms: started.elapsed().as_millis() as u64,
        });
    }
    Ok(outcomes)
}

// ---------- Known folders (Phase 19) ----------

/// Preset keys understood by `known_folder_presets` / `--folder`.
pub const KNOWN_FOLDER_KEYS: &[&str] =
    &["documents", "desktop", "pictures", "downloads", "music", "videos"];
/// Default personal preset when none is configured.
pub const DEFAULT_KNOWN_FOLDERS: &[&str] = &["documents", "desktop", "pictures"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownFolder {
    pub key: &'static str,
    /// Snapshot label / display name, e.g. "Documents".
    pub label: &'static str,
    pub path: PathBuf,
    pub exists: bool,
}

fn folder_label(key: &str, os: &str) -> &'static str {
    match (key, os) {
        ("documents", _) => "Documents",
        ("desktop", _) => "Desktop",
        ("pictures", _) => "Pictures",
        ("downloads", _) => "Downloads",
        ("music", _) => "Music",
        ("videos", "macos") => "Movies",
        ("videos", _) => "Videos",
        _ => "Folder",
    }
}

/// Parse an XDG `user-dirs.dirs` file into key -> path (expanding
/// `$HOME`). Unknown/malformed lines are ignored.
pub fn parse_xdg_user_dirs(text: &str, home: &Path) -> Vec<(&'static str, PathBuf)> {
    const MAP: &[(&str, &str)] = &[
        ("XDG_DOCUMENTS_DIR", "documents"),
        ("XDG_DESKTOP_DIR", "desktop"),
        ("XDG_PICTURES_DIR", "pictures"),
        ("XDG_DOWNLOAD_DIR", "downloads"),
        ("XDG_MUSIC_DIR", "music"),
        ("XDG_VIDEOS_DIR", "videos"),
    ];
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else { continue };
        let Some((_, key)) = MAP.iter().find(|(n, _)| *n == name.trim()) else { continue };
        let value = value.trim().trim_matches('"');
        let path = if let Some(rest) = value.strip_prefix("$HOME") {
            home.join(rest.trim_start_matches('/'))
        } else if value.starts_with('/') {
            PathBuf::from(value)
        } else {
            continue;
        };
        out.push((*key, path));
    }
    out
}

/// Resolve known folders for an OS from an environment lookup. Pure
/// apart from `exists` checks, so tests can point HOME at a temp dir.
/// `os` is "linux" | "macos" | "windows" (anything else = linux-like).
/// Windows prefers OneDrive-redirected folders when they exist.
pub fn known_folders_from_env(
    os: &str,
    env: &dyn Fn(&str) -> Option<String>,
    xdg_dirs_text: Option<&str>,
) -> Vec<KnownFolder> {
    let home = if os == "windows" {
        env("USERPROFILE").or_else(|| env("HOME"))
    } else {
        env("HOME")
    };
    let Some(home) = home.filter(|h| !h.is_empty()).map(PathBuf::from) else {
        return Vec::new();
    };
    let xdg = if os == "linux" {
        xdg_dirs_text.map(|t| parse_xdg_user_dirs(t, &home)).unwrap_or_default()
    } else {
        Vec::new()
    };
    let onedrive = if os == "windows" {
        env("OneDrive").filter(|v| !v.is_empty()).map(PathBuf::from)
    } else {
        None
    };
    KNOWN_FOLDER_KEYS
        .iter()
        .map(|key| {
            let label = folder_label(key, os);
            let path = if let Some((_, p)) = xdg.iter().find(|(k, _)| k == key) {
                p.clone()
            } else if let Some(od) = &onedrive {
                let redirected = od.join(label);
                if redirected.is_dir() {
                    redirected
                } else {
                    home.join(label)
                }
            } else {
                home.join(label)
            };
            let exists = path.is_dir();
            KnownFolder { key, label, path, exists }
        })
        .collect()
}

/// Detect known folders on this machine.
pub fn detect_known_folders() -> Vec<KnownFolder> {
    let os = if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    };
    let xdg_text = if os == "linux" {
        let config_home = std::env::var("XDG_CONFIG_HOME")
            .ok()
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| std::env::var("HOME").ok().map(|h| PathBuf::from(h).join(".config")));
        config_home.and_then(|dir| fs::read_to_string(dir.join("user-dirs.dirs")).ok())
    } else {
        None
    };
    known_folders_from_env(os, &|name| std::env::var(name).ok(), xdg_text.as_deref())
}

/// Pick the preset folders that exist. Empty `presets` means the
/// default personal set. Unknown preset names are an error; missing
/// folders are reported in the second return value, never silently
/// treated as backed up.
pub fn select_known_folders(
    all: &[KnownFolder],
    presets: &[String],
) -> Result<(Vec<KnownFolder>, Vec<KnownFolder>)> {
    let wanted: Vec<String> = if presets.is_empty() {
        DEFAULT_KNOWN_FOLDERS.iter().map(|s| s.to_string()).collect()
    } else {
        presets.iter().map(|p| p.to_ascii_lowercase()).collect()
    };
    for name in &wanted {
        if !KNOWN_FOLDER_KEYS.contains(&name.as_str()) {
            return Err(Error::InvalidConfig(format!(
                "unknown known-folder preset '{name}' (expected one of {})",
                KNOWN_FOLDER_KEYS.join(", ")
            )));
        }
    }
    let mut present = Vec::new();
    let mut missing = Vec::new();
    for folder in all {
        if wanted.iter().any(|w| w == folder.key) {
            if folder.exists {
                present.push(folder.clone());
            } else {
                missing.push(folder.clone());
            }
        }
    }
    Ok((present, missing))
}

// ---------- Scheduling (Phase 20) ----------

/// Parsed schedule spec: `daily:02:30`, `02:30`, `weekly:mon:02:30`,
/// `hourly`, `hourly:15`, `every:6h`, `every:30m`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleSpec {
    Daily { hour: u32, minute: u32 },
    /// weekday 0 = Sunday .. 6 = Saturday.
    Weekly { weekday: u32, hour: u32, minute: u32 },
    Hourly { minute: u32 },
    EveryMinutes(u32),
}

const WEEKDAYS: &[&str] = &["sun", "mon", "tue", "wed", "thu", "fri", "sat"];
const WEEKDAYS_LONG: &[&str] =
    &["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

fn parse_hhmm(text: &str) -> Result<(u32, u32)> {
    let bad = || Error::InvalidConfig(format!("bad time '{text}' (expected HH:MM, 24h)"));
    let (h, m) = text.split_once(':').ok_or_else(bad)?;
    let hour: u32 = h.parse().map_err(|_| bad())?;
    let minute: u32 = m.parse().map_err(|_| bad())?;
    if hour > 23 || minute > 59 {
        return Err(bad());
    }
    Ok((hour, minute))
}

impl ScheduleSpec {
    pub fn parse(spec: &str) -> Result<Self> {
        let spec = spec.trim().to_ascii_lowercase();
        let bad = || {
            Error::InvalidConfig(format!(
                "bad schedule '{spec}' (expected daily:HH:MM, weekly:mon:HH:MM, hourly[:MM], every:Nh or every:Nm)"
            ))
        };
        if let Some(rest) = spec.strip_prefix("daily:") {
            let (hour, minute) = parse_hhmm(rest)?;
            return Ok(ScheduleSpec::Daily { hour, minute });
        }
        if let Some(rest) = spec.strip_prefix("weekly:") {
            let (day, time) = rest.split_once(':').ok_or_else(bad)?;
            let weekday = WEEKDAYS
                .iter()
                .position(|d| *d == &day[..day.len().min(3)])
                .ok_or_else(bad)? as u32;
            let (hour, minute) = parse_hhmm(time)?;
            return Ok(ScheduleSpec::Weekly { weekday, hour, minute });
        }
        if spec == "hourly" {
            return Ok(ScheduleSpec::Hourly { minute: 0 });
        }
        if let Some(rest) = spec.strip_prefix("hourly:") {
            let minute: u32 = rest.parse().map_err(|_| bad())?;
            if minute > 59 {
                return Err(bad());
            }
            return Ok(ScheduleSpec::Hourly { minute });
        }
        if let Some(rest) = spec.strip_prefix("every:") {
            if let Some(n) = rest.strip_suffix('h') {
                let hours: u32 = n.parse().map_err(|_| bad())?;
                if hours == 0 || hours > 24 * 7 {
                    return Err(bad());
                }
                return Ok(ScheduleSpec::EveryMinutes(hours * 60));
            }
            if let Some(n) = rest.strip_suffix('m') {
                let minutes: u32 = n.parse().map_err(|_| bad())?;
                if minutes == 0 || minutes > 60 * 24 * 7 {
                    return Err(bad());
                }
                return Ok(ScheduleSpec::EveryMinutes(minutes));
            }
            return Err(bad());
        }
        // Bare HH:MM means daily.
        if spec.contains(':') {
            let (hour, minute) = parse_hhmm(&spec)?;
            return Ok(ScheduleSpec::Daily { hour, minute });
        }
        Err(bad())
    }

    pub fn describe(&self) -> String {
        match self {
            ScheduleSpec::Daily { hour, minute } => format!("daily at {hour:02}:{minute:02}"),
            ScheduleSpec::Weekly { weekday, hour, minute } => format!(
                "weekly on {} at {hour:02}:{minute:02}",
                WEEKDAYS_LONG[*weekday as usize]
            ),
            ScheduleSpec::Hourly { minute } => format!("hourly at minute {minute:02}"),
            ScheduleSpec::EveryMinutes(m) if m % 60 == 0 => {
                format!("every {} hour(s)", m / 60)
            }
            ScheduleSpec::EveryMinutes(m) => format!("every {m} minute(s)"),
        }
    }

    fn systemd_on_calendar(&self) -> Option<String> {
        match self {
            ScheduleSpec::Daily { hour, minute } => Some(format!("*-*-* {hour:02}:{minute:02}:00")),
            ScheduleSpec::Weekly { weekday, hour, minute } => {
                let day = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][*weekday as usize];
                Some(format!("{day} *-*-* {hour:02}:{minute:02}:00"))
            }
            ScheduleSpec::Hourly { minute } => Some(format!("*-*-* *:{minute:02}:00")),
            ScheduleSpec::EveryMinutes(_) => None,
        }
    }
}

/// Quote one argument for a systemd ExecStart / shell line.
pub fn shell_quote(arg: &str) -> String {
    if !arg.is_empty()
        && arg.chars().all(|c| c.is_ascii_alphanumeric() || "-_./:=@%+".contains(c))
    {
        // systemd treats % as a specifier; escape it even unquoted.
        return arg.replace('%', "%%");
    }
    format!("\"{}\"", arg.replace('\\', "\\\\").replace('"', "\\\"").replace('%', "%%"))
}

pub fn join_command(args: &[String]) -> String {
    args.iter().map(|a| shell_quote(a)).collect::<Vec<_>>().join(" ")
}

/// The scheduled command: backup, optionally chained with push.
/// Chaining uses `sh -c '... && ...'` so push only runs after a
/// successful backup on every platform.
pub fn backup_command_args(binary: &str, config: &Path, push: bool) -> Vec<String> {
    backup_command_args_full(binary, config, push, false)
}

/// As above, optionally chaining an integrity scrub (Phase 31) so
/// scheduled runs verify the store after backing up.
pub fn backup_command_args_full(
    binary: &str,
    config: &Path,
    push: bool,
    scrub: bool,
) -> Vec<String> {
    let mut steps = vec!["backup"];
    if push {
        steps.push("push");
    }
    if scrub {
        steps.push("scrub");
    }
    if steps.len() == 1 {
        return vec![
            binary.to_string(),
            "backup".into(),
            "--config".into(),
            config.display().to_string(),
        ];
    }
    let inner = steps
        .iter()
        .map(|step| {
            join_command(&[
                binary.to_string(),
                step.to_string(),
                "--config".into(),
                config.display().to_string(),
            ])
        })
        .collect::<Vec<_>>()
        .join(" && ");
    vec!["/bin/sh".into(), "-c".into(), inner]
}

/// systemd user service + timer unit contents.
pub fn systemd_units(
    spec: &ScheduleSpec,
    args: &[String],
    env_file: Option<&Path>,
) -> (String, String) {
    let mut service = String::from(
        "[Unit]\nDescription=TinyBucket Backup\nAfter=network-online.target\n\n[Service]\nType=oneshot\n",
    );
    if let Some(env) = env_file {
        // Leading '-' = optional: missing env file must not fail the run.
        service.push_str(&format!("EnvironmentFile=-{}\n", env.display()));
    }
    service.push_str(&format!("ExecStart={}\n", join_command(args)));
    let mut timer = String::from("[Unit]\nDescription=TinyBucket Backup schedule\n\n[Timer]\n");
    match spec.systemd_on_calendar() {
        Some(cal) => timer.push_str(&format!("OnCalendar={cal}\nPersistent=true\n")),
        None => {
            if let ScheduleSpec::EveryMinutes(m) = spec {
                timer.push_str(&format!("OnBootSec=5min\nOnUnitActiveSec={m}min\n"));
            }
        }
    }
    timer.push_str("RandomizedDelaySec=120\nUnit=tb-backup.service\n\n[Install]\nWantedBy=timers.target\n");
    (service, timer)
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// launchd plist (~/Library/LaunchAgents/<label>.plist).
pub fn launchd_plist(spec: &ScheduleSpec, label: &str, args: &[String], log_path: &Path) -> String {
    let mut s = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n",
    );
    s.push_str(&format!("  <key>Label</key>\n  <string>{}</string>\n", xml_escape(label)));
    s.push_str("  <key>ProgramArguments</key>\n  <array>\n");
    for arg in args {
        s.push_str(&format!("    <string>{}</string>\n", xml_escape(arg)));
    }
    s.push_str("  </array>\n");
    match spec {
        ScheduleSpec::Daily { hour, minute } => {
            s.push_str(&format!(
                "  <key>StartCalendarInterval</key>\n  <dict>\n    <key>Hour</key><integer>{hour}</integer>\n    <key>Minute</key><integer>{minute}</integer>\n  </dict>\n"
            ));
        }
        ScheduleSpec::Weekly { weekday, hour, minute } => {
            s.push_str(&format!(
                "  <key>StartCalendarInterval</key>\n  <dict>\n    <key>Weekday</key><integer>{weekday}</integer>\n    <key>Hour</key><integer>{hour}</integer>\n    <key>Minute</key><integer>{minute}</integer>\n  </dict>\n"
            ));
        }
        ScheduleSpec::Hourly { minute } => {
            s.push_str(&format!(
                "  <key>StartCalendarInterval</key>\n  <dict>\n    <key>Minute</key><integer>{minute}</integer>\n  </dict>\n"
            ));
        }
        ScheduleSpec::EveryMinutes(m) => {
            s.push_str(&format!(
                "  <key>StartInterval</key>\n  <integer>{}</integer>\n",
                m * 60
            ));
        }
    }
    s.push_str(&format!(
        "  <key>StandardOutPath</key>\n  <string>{}</string>\n  <key>StandardErrorPath</key>\n  <string>{}</string>\n</dict>\n</plist>\n",
        xml_escape(&log_path.display().to_string()),
        xml_escape(&log_path.display().to_string())
    ));
    s
}

/// Windows Task Scheduler XML (import with
/// `schtasks /Create /TN TinyBucketBackup /XML file.xml`).
/// `command`/`arguments` are separate because Task Scheduler does
/// not run through a shell; for backup+push chaining pass
/// `cmd.exe` with `/C "... && ..."` as arguments.
pub fn windows_task_xml(spec: &ScheduleSpec, command: &str, arguments: &str) -> String {
    let trigger = match spec {
        ScheduleSpec::Daily { hour, minute } => format!(
            "    <CalendarTrigger>\n      <StartBoundary>2026-01-01T{hour:02}:{minute:02}:00</StartBoundary>\n      <Enabled>true</Enabled>\n      <ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>\n    </CalendarTrigger>\n"
        ),
        ScheduleSpec::Weekly { weekday, hour, minute } => {
            let day = WEEKDAYS_LONG[*weekday as usize];
            format!(
                "    <CalendarTrigger>\n      <StartBoundary>2026-01-01T{hour:02}:{minute:02}:00</StartBoundary>\n      <Enabled>true</Enabled>\n      <ScheduleByWeek><WeeksInterval>1</WeeksInterval><DaysOfWeek><{day}/></DaysOfWeek></ScheduleByWeek>\n    </CalendarTrigger>\n"
            )
        }
        ScheduleSpec::Hourly { minute } => format!(
            "    <CalendarTrigger>\n      <StartBoundary>2026-01-01T00:{minute:02}:00</StartBoundary>\n      <Enabled>true</Enabled>\n      <Repetition><Interval>PT1H</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition>\n      <ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>\n    </CalendarTrigger>\n"
        ),
        ScheduleSpec::EveryMinutes(m) => {
            let interval = if m % 60 == 0 {
                format!("PT{}H", m / 60)
            } else {
                format!("PT{m}M")
            };
            format!(
                "    <TimeTrigger>\n      <StartBoundary>2026-01-01T00:00:00</StartBoundary>\n      <Enabled>true</Enabled>\n      <Repetition><Interval>{interval}</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition>\n    </TimeTrigger>\n"
            )
        }
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n  <RegistrationInfo>\n    <Description>TinyBucket Backup ({})</Description>\n  </RegistrationInfo>\n  <Triggers>\n{trigger}  </Triggers>\n  <Principals>\n    <Principal id=\"Author\">\n      <LogonType>InteractiveToken</LogonType>\n      <RunLevel>LeastPrivilege</RunLevel>\n    </Principal>\n  </Principals>\n  <Settings>\n    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n    <StartWhenAvailable>true</StartWhenAvailable>\n    <ExecutionTimeLimit>PT12H</ExecutionTimeLimit>\n  </Settings>\n  <Actions Context=\"Author\">\n    <Exec>\n      <Command>{}</Command>\n      <Arguments>{}</Arguments>\n    </Exec>\n  </Actions>\n</Task>\n",
        spec.describe(),
        xml_escape(command),
        xml_escape(arguments)
    )
}

/// Equivalent one-line `schtasks` command for simple daily/hourly
/// schedules (XML covers weekly/interval cases precisely).
pub fn windows_schtasks_command(spec: &ScheduleSpec, task_command: &str) -> Option<String> {
    let quoted = format!("\"{}\"", task_command.replace('"', "\\\""));
    match spec {
        ScheduleSpec::Daily { hour, minute } => Some(format!(
            "schtasks /Create /TN TinyBucketBackup /SC DAILY /ST {hour:02}:{minute:02} /TR {quoted} /F"
        )),
        ScheduleSpec::Hourly { minute } => Some(format!(
            "schtasks /Create /TN TinyBucketBackup /SC HOURLY /ST 00:{minute:02} /TR {quoted} /F"
        )),
        ScheduleSpec::EveryMinutes(m) => Some(format!(
            "schtasks /Create /TN TinyBucketBackup /SC MINUTE /MO {m} /TR {quoted} /F"
        )),
        ScheduleSpec::Weekly { weekday, hour, minute } => Some(format!(
            "schtasks /Create /TN TinyBucketBackup /SC WEEKLY /D {} /ST {hour:02}:{minute:02} /TR {quoted} /F",
            WEEKDAYS[*weekday as usize].to_ascii_uppercase()
        )),
    }
}

// ---------- Structured log + JSON helpers (Phases 33-34) ----------

/// Append one `key=value` line to `<store>/backup.log`, rotating to
/// `backup.log.1` past 1 MiB. Best effort: logging must never fail
/// a backup, so errors are returned for the caller to ignore.
pub fn append_backup_log(store_dir: &Path, line: &str) -> Result<()> {
    fs::create_dir_all(store_dir)?;
    let path = store_dir.join("backup.log");
    if fs::metadata(&path).map(|m| m.len()).unwrap_or(0) > 1024 * 1024 {
        let _ = fs::rename(&path, store_dir.join("backup.log.1"));
    }
    use std::io::Write;
    let mut file = fs::OpenOptions::new().create(true).append(true).open(&path)?;
    writeln!(file, "{}", line.replace('\n', " "))?;
    Ok(())
}

pub fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn json_string(text: &str) -> String {
    format!("\"{}\"", json_escape(text))
}
