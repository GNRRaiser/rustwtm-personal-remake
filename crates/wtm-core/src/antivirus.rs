//! On-demand virus scans: Microsoft Defender as the main engine and ClamAV,
//! when it is installed, as a second opinion.
//!
//! Scans only report: nothing is removed until the user picks an action.
//! Nothing here reaches the network except [`update_signatures`], which
//! runs Defender's and ClamAV's own updaters when the user asks for it.

use std::io::Read;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use winreg::RegKey;
use winreg::enums::HKEY_LOCAL_MACHINE;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const DEFENDER_KEY: &str = r"SOFTWARE\Microsoft\Windows Defender";

/// Which scanner found something.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Engine {
    Defender,
    ClamAv,
}

impl Engine {
    pub fn name(self) -> &'static str {
        match self {
            Self::Defender => "Microsoft Defender",
            Self::ClamAv => "ClamAV",
        }
    }
}

/// What to scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanKind {
    /// The places malware usually starts from.
    Quick,
    /// Every local drive.
    Full,
    /// One file or folder and everything in it.
    Folder(PathBuf),
    /// These files only, such as the programs running now.
    Files(Vec<String>),
}

/// One threat found by one engine.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Detection {
    pub engine: Engine,
    /// The engine's name for it, such as `Trojan:Win32/Wacatac.B!ml`.
    pub threat: String,
    /// What was found: `file`, `process`, `regkey`, `startup`… (Defender's
    /// words); ClamAV only reports files.
    pub kind: String,
    /// The file (or key) it was found in.
    pub path: String,
}

/// Microsoft Defender as installed here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefenderStatus {
    pub exe: PathBuf,
    pub signatures: Option<String>,
    pub engine: Option<String>,
    /// When the signatures were last updated, seconds since 1970.
    pub updated: Option<u64>,
    /// Real-time protection is switched off (or another antivirus runs).
    pub realtime_off: bool,
}

/// ClamAV as installed here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClamStatus {
    pub clamscan: PathBuf,
    pub freshclam: Option<PathBuf>,
    /// `clamscan --version`: `ClamAV 1.4.1/27500/Sun Dec  6 09:31:02 2026`.
    pub version: Option<String>,
}

/// The scanners found on this PC.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    pub defender: Option<DefenderStatus>,
    pub clamav: Option<ClamStatus>,
}

/// Looks for Defender and ClamAV and reads their signature versions.
pub fn status() -> Status {
    Status {
        defender: mpcmdrun().map(defender_status),
        clamav: clamav(),
    }
}

/// The newest `MpCmdRun.exe`: the platform folder Defender updates itself
/// into, else the copy that came with Windows.
fn mpcmdrun() -> Option<PathBuf> {
    let program_data = std::env::var_os("ProgramData")?;
    let platform = Path::new(&program_data).join(r"Microsoft\Windows Defender\Platform");
    let newest = std::fs::read_dir(platform)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path().join("MpCmdRun.exe"))
        .filter(|p| p.is_file())
        .max_by(|a, b| version_key(a).cmp(&version_key(b)));
    newest.or_else(|| {
        let pf = std::env::var_os("ProgramFiles")?;
        let p = Path::new(&pf).join(r"Windows Defender\MpCmdRun.exe");
        p.is_file().then_some(p)
    })
}

/// `…\Platform\4.18.24090.11-0\MpCmdRun.exe` → `[4, 18, 24090, 11, 0]`.
fn version_key(exe: &Path) -> Vec<u64> {
    exe.parent()
        .and_then(Path::file_name)
        .map(|n| {
            n.to_string_lossy()
                .split(['.', '-'])
                .map(|p| p.parse().unwrap_or(0))
                .collect()
        })
        .unwrap_or_default()
}

fn defender_status(exe: PathBuf) -> DefenderStatus {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let updates = hklm
        .open_subkey(format!(r"{DEFENDER_KEY}\Signature Updates"))
        .ok();
    let text = |name: &str| {
        updates
            .as_ref()
            .and_then(|k| k.get_value::<String, _>(name).ok())
            .filter(|v| !v.is_empty())
    };
    let updated = updates
        .as_ref()
        .and_then(|k| k.get_raw_value("SignaturesLastUpdated").ok())
        .and_then(|v| filetime_to_unix(&v.bytes));
    let realtime_off = hklm
        .open_subkey(format!(r"{DEFENDER_KEY}\Real-Time Protection"))
        .ok()
        .and_then(|k| k.get_value::<u32, _>("DisableRealtimeMonitoring").ok())
        == Some(1)
        || hklm
            .open_subkey(DEFENDER_KEY)
            .ok()
            .and_then(|k| k.get_value::<u32, _>("PassiveMode").ok())
            == Some(1);
    DefenderStatus {
        exe,
        signatures: text("AVSignatureVersion"),
        engine: text("EngineVersion"),
        updated,
        realtime_off,
    }
}

/// A little-endian FILETIME (100 ns since 1601) as seconds since 1970.
fn filetime_to_unix(bytes: &[u8]) -> Option<u64> {
    let ticks = u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?);
    (ticks / 10_000_000).checked_sub(11_644_473_600)
}

fn clamav() -> Option<ClamStatus> {
    let mut folders: Vec<PathBuf> = ["ProgramFiles", "ProgramFiles(x86)"]
        .iter()
        .filter_map(std::env::var_os)
        .map(|pf| Path::new(&pf).join("ClamAV"))
        .collect();
    if let Some(path) = std::env::var_os("PATH") {
        folders.extend(std::env::split_paths(&path));
    }
    let folder = folders
        .into_iter()
        .find(|f| f.join("clamscan.exe").is_file())?;
    let clamscan = folder.join("clamscan.exe");
    let version = Command::new(&clamscan)
        .arg("--version")
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|v| !v.is_empty());
    let freshclam = Some(folder.join("freshclam.exe")).filter(|p| p.is_file());
    Some(ClamStatus {
        clamscan,
        freshclam,
        version,
    })
}

/// Folders Defender is told to skip, which ClamAV then skips too. Reading
/// them needs administrator rights; without them the list is empty.
pub fn defender_excluded_folders() -> Vec<String> {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(format!(r"{DEFENDER_KEY}\Exclusions\Paths"))
        .ok()
        .map(|k| k.enum_values().flatten().map(|(name, _)| name).collect())
        .unwrap_or_default()
}

/// A finished scan by one engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub engine: Engine,
    pub detections: Vec<Detection>,
    /// Why the engine could not finish, if it could not.
    pub error: Option<String>,
    /// Files of a file-by-file scan that could not be scanned; `error` then
    /// says how many.
    pub failed: Vec<String>,
}

/// Scans `kind` with Defender. Threats are only reported, not removed.
/// Setting `cancel` stops the scan.
pub fn scan_with_defender(
    exe: &Path,
    kind: &ScanKind,
    cancel: &AtomicBool,
    progress: &AtomicUsize,
) -> Outcome {
    let mut args: Vec<String> = vec!["-Scan".into(), "-ScanType".into()];
    match kind {
        ScanKind::Quick => args.push("1".into()),
        ScanKind::Full => args.push("2".into()),
        ScanKind::Folder(path) => {
            args.extend(["3".into(), "-File".into(), path.display().to_string()]);
        }
        ScanKind::Files(files) => return defender_files(exe, files, cancel, progress),
    }
    args.push("-DisableRemediation".into());
    let result = run(exe, &args, cancel);
    if cancel.load(Ordering::Relaxed) {
        // Killing MpCmdRun leaves Defender's own scan running.
        let _ = Command::new(exe)
            .args(["-Scan", "-Cancel"])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .output();
    }
    let (code, out) = match result {
        Ok(r) => r,
        Err(e) => return failed(Engine::Defender, e),
    };
    match code {
        Some(0) => clean(Engine::Defender),
        Some(2) => Outcome {
            engine: Engine::Defender,
            detections: parse_defender(&out),
            error: None,
            failed: Vec::new(),
        },
        _ if cancel.load(Ordering::Relaxed) => failed(Engine::Defender, "Stopped".into()),
        _ => failed(
            Engine::Defender,
            last_line(&out).unwrap_or_else(|| {
                "Defender could not scan (it may be off or replaced by another antivirus)".into()
            }),
        ),
    }
}

/// MpCmdRun takes one file per run: a few run side by side, and `progress`
/// counts the files done.
fn defender_files(
    exe: &Path,
    files: &[String],
    cancel: &AtomicBool,
    progress: &AtomicUsize,
) -> Outcome {
    let next = AtomicUsize::new(0);
    let failures = std::sync::Mutex::new(Vec::new());
    let detections = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..DEFENDER_FILE_WORKERS {
            scope.spawn(|| {
                while !cancel.load(Ordering::Relaxed) {
                    let Some(file) = files.get(next.fetch_add(1, Ordering::Relaxed)) else {
                        break;
                    };
                    let args = [
                        "-Scan",
                        "-ScanType",
                        "3",
                        "-File",
                        file,
                        "-DisableRemediation",
                    ]
                    .map(str::to_owned);
                    match run(exe, &args, cancel) {
                        Ok((Some(0), _)) => {}
                        Ok((Some(2), out)) => detections
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .extend(parse_defender(&out)),
                        _ if cancel.load(Ordering::Relaxed) => {}
                        _ => failures
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(file.clone()),
                    }
                    progress.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
    });
    let failed = failures
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    Outcome {
        engine: Engine::Defender,
        detections: detections
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        error: if cancel.load(Ordering::Relaxed) {
            Some("Stopped".into())
        } else {
            (!failed.is_empty()).then(|| {
                format!(
                    "{} of {} files could not be scanned",
                    failed.len(),
                    files.len()
                )
            })
        },
        failed,
    }
}

/// Defender scans of single files that run at once.
const DEFENDER_FILE_WORKERS: usize = 3;

/// Scans `kind` with ClamAV, skipping `excluded` folders.
pub fn scan_with_clamav(
    clamscan: &Path,
    kind: &ScanKind,
    excluded: &[String],
    cancel: &AtomicBool,
) -> Outcome {
    let targets: Vec<String> = match kind {
        ScanKind::Quick => quick_folders(),
        ScanKind::Full => local_drives(),
        ScanKind::Folder(path) => vec![path.display().to_string()],
        ScanKind::Files(files) => return clamav_files(clamscan, files, cancel),
    };
    if targets.is_empty() {
        return failed(Engine::ClamAv, "Nothing to scan".into());
    }
    let mut args: Vec<String> = vec![
        "--recursive".into(),
        "--infected".into(),
        "--no-summary".into(),
    ];
    for pattern in excluded.iter().filter_map(|f| exclusion_regex(f)) {
        // An exclusion can name a folder or a single file.
        args.push(format!("--exclude-dir={pattern}"));
        args.push(format!("--exclude={pattern}"));
    }
    args.extend(targets);
    let (code, out) = match run(clamscan, &args, cancel) {
        Ok(r) => r,
        Err(e) => return failed(Engine::ClamAv, e),
    };
    if cancel.load(Ordering::Relaxed) {
        return failed(Engine::ClamAv, "Stopped".into());
    }
    if let Some(problem) = clamav_problem(&out) {
        return failed(Engine::ClamAv, problem);
    }
    // 0: clean, 1: found something, 2: some files could not be read (the
    // rest was still scanned).
    match code {
        Some(0..=2) => Outcome {
            engine: Engine::ClamAv,
            detections: parse_clamav(&out),
            error: None,
            failed: Vec::new(),
        },
        _ => failed(
            Engine::ClamAv,
            last_line(&out).unwrap_or_else(|| "ClamAV could not scan".into()),
        ),
    }
}

/// Scans `files` in a few runs, each with a command line Windows accepts.
fn clamav_files(clamscan: &Path, files: &[String], cancel: &AtomicBool) -> Outcome {
    let mut detections = Vec::new();
    let mut unread = Vec::new();
    let mut batch: Vec<String> = Vec::new();
    let mut length = 0;
    let mut error = None;
    for (i, file) in files.iter().enumerate() {
        length += file.len() + 3;
        batch.push(file.clone());
        if length < 24_000 && i + 1 < files.len() {
            continue;
        }
        let mut args = vec!["--infected".to_owned(), "--no-summary".to_owned()];
        args.append(&mut batch);
        length = 0;
        match run(clamscan, &args, cancel) {
            Ok((_, out)) if clamav_problem(&out).is_some() => {
                return failed(Engine::ClamAv, clamav_problem(&out).unwrap_or_default());
            }
            Ok((Some(0..=2), out)) => {
                detections.extend(parse_clamav(&out));
                unread.extend(parse_clamav_errors(&out));
            }
            Ok((_, out)) => {
                error = Some(last_line(&out).unwrap_or_else(|| "ClamAV could not scan".into()));
            }
            Err(e) => error = Some(e),
        }
        if cancel.load(Ordering::Relaxed) {
            return failed(Engine::ClamAv, "Stopped".into());
        }
    }
    if error.is_none() && !unread.is_empty() {
        error = Some(format!(
            "{} of {} files could not be scanned",
            unread.len(),
            files.len()
        ));
    }
    Outcome {
        engine: Engine::ClamAv,
        detections,
        error,
        failed: unread,
    }
}

/// A problem that stops ClamAV from scanning anything, though it still
/// exits as if only some files could not be read.
fn clamav_problem(out: &str) -> Option<String> {
    let lower = out.to_lowercase();
    (lower.contains("no supported database files found")
        || lower.contains("can't open file or directory") && lower.contains("database"))
    .then(|| {
        "ClamAV has no signatures yet: click Update signatures now (as administrator) first".into()
    })
}

/// Where malware usually lands or starts from.
fn quick_folders() -> Vec<String> {
    let env = |name: &str| std::env::var_os(name).map(PathBuf::from);
    let mut folders = Vec::new();
    if let Some(home) = env("USERPROFILE") {
        folders.extend(["Downloads", "Desktop"].map(|f| home.join(f)));
    }
    folders.extend(env("TEMP"));
    if let Some(appdata) = env("APPDATA") {
        folders.push(appdata.join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
    }
    if let Some(data) = env("ProgramData") {
        folders.push(data.join(r"Microsoft\Windows\Start Menu\Programs\StartUp"));
    }
    folders
        .into_iter()
        .filter(|f| f.is_dir())
        .map(|f| f.display().to_string())
        .collect()
}

fn local_drives() -> Vec<String> {
    // Local disks only: not network shares, DVDs or USB sticks.
    wtm_sys::volumes::volumes()
        .into_iter()
        .filter(|v| v.kind == wtm_sys::volumes::DriveKind::Fixed)
        .map(|v| v.root)
        .collect()
}

/// `%VAR%` parts of a Defender exclusion, filled in from the environment.
fn expand(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find('%') {
        let Some(len) = rest[start + 1..].find('%') else {
            break;
        };
        let name = &rest[start + 1..start + 1 + len];
        match std::env::var(name) {
            Ok(value) if !name.is_empty() => {
                out.push_str(&rest[..start]);
                out.push_str(&value);
            }
            _ => out.push_str(&rest[..start + len + 2]),
        }
        rest = &rest[start + len + 2..];
    }
    out.push_str(rest);
    out
}

/// An excluded folder or file as a ClamAV pattern: the path and everything
/// under it, in any letter case (Windows paths ignore case), with Defender's
/// `*` and `?` wildcards.
fn exclusion_regex(folder: &str) -> Option<String> {
    let path = expand(folder.trim().trim_matches('"'));
    let path = path.trim_end_matches(['\\', '/']);
    if path.is_empty() {
        return None;
    }
    let mut out = String::from("^");
    for c in path.chars() {
        match c {
            '*' => out.push_str("[^\\\\]*"),
            '?' => out.push_str("[^\\\\]"),
            '/' | '\\' => out.push_str("\\\\"),
            c if c.is_alphabetic() && c.to_lowercase().ne(c.to_uppercase()) => {
                out.push('[');
                out.extend(c.to_lowercase());
                out.extend(c.to_uppercase());
                out.push(']');
            }
            c if ".+()|[]{}^$".contains(c) => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
    }
    out.push_str("(\\\\|$)");
    Some(out)
}

/// Whether `path` is one of the `excluded` folders or files, or inside one.
/// Wildcards are not matched: such exclusions only reach ClamAV's own folder
/// scans.
pub fn is_excluded(path: &str, excluded: &[String]) -> bool {
    let path = path.to_lowercase().replace('/', "\\");
    excluded.iter().any(|folder| {
        let folder = expand(folder.trim().trim_matches('"'))
            .to_lowercase()
            .replace('/', "\\");
        let folder = folder.trim_end_matches('\\');
        !folder.is_empty()
            && !folder.contains(['*', '?'])
            && path
                .strip_prefix(folder)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'))
    })
}

/// The file on disk behind a finding: Defender names a file inside an
/// archive as `C:\x.zip->inner.exe`.
pub fn on_disk(path: &str) -> &str {
    path.split_once("->").map_or(path, |(outer, _)| outer)
}

fn clean(engine: Engine) -> Outcome {
    Outcome {
        engine,
        detections: Vec::new(),
        error: None,
        failed: Vec::new(),
    }
}

fn failed(engine: Engine, error: String) -> Outcome {
    Outcome {
        engine,
        detections: Vec::new(),
        error: Some(error),
        failed: Vec::new(),
    }
}

fn last_line(out: &str) -> Option<String> {
    out.lines()
        .map(str::trim)
        .rfind(|l| !l.is_empty())
        .map(str::to_owned)
}

/// Runs `exe` without a window and returns its exit code and output, or
/// stops it as soon as `cancel` is set.
fn run(exe: &Path, args: &[String], cancel: &AtomicBool) -> Result<(Option<i32>, String), String> {
    let mut child = Command::new(exe)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Could not start {}: {e}", exe.display()))?;
    let mut stdout = child.stdout.take().ok_or("no output")?;
    let mut stderr = child.stderr.take().ok_or("no output")?;
    // Read both while it runs, so a full pipe never blocks the scanner.
    let out = std::thread::spawn(move || {
        let mut text = Vec::new();
        let _ = stdout.read_to_end(&mut text);
        text
    });
    let err = std::thread::spawn(move || {
        let mut text = Vec::new();
        let _ = stderr.read_to_end(&mut text);
        text
    });
    let code = loop {
        if cancel.load(Ordering::Relaxed) {
            let _ = child.kill();
            break child.wait().ok().and_then(|s| s.code());
        }
        match child.try_wait() {
            Ok(Some(status)) => break status.code(),
            Ok(None) => std::thread::sleep(Duration::from_millis(200)),
            Err(e) => return Err(e.to_string()),
        }
    };
    let mut text = String::from_utf8_lossy(&out.join().unwrap_or_default()).into_owned();
    text.push_str(&String::from_utf8_lossy(&err.join().unwrap_or_default()));
    Ok((code, text))
}

/// Reads the threat list `MpCmdRun -DisableRemediation` prints:
///
/// ```text
/// Threat                  : Virus:DOS/EICAR_Test_File
/// Resources               : 1 total
///     file                : C:\Users\me\Downloads\eicar.com
/// ```
pub fn parse_defender(out: &str) -> Vec<Detection> {
    let mut found = Vec::new();
    let mut threat: Option<String> = None;
    for line in out.lines() {
        let trimmed = line.trim();
        // The `-----` and `<=====>` rules end one threat's block. Indentation
        // is not relied on: it may differ between Defender versions.
        if trimmed.starts_with('-') || trimmed.starts_with('<') {
            threat = None;
            continue;
        }
        let Some((key, value)) = trimmed.split_once(':') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        match key {
            "Threat" => threat = (!value.is_empty()).then(|| value.to_owned()),
            "Resources" => {}
            // `file : C:\x` splits at the first colon only: the drive's
            // colon stays in the value.
            _ => {
                if let Some(threat) = &threat
                    && !key.is_empty()
                    && !value.is_empty()
                    && !key.contains(' ')
                {
                    found.push(Detection {
                        engine: Engine::Defender,
                        threat: threat.clone(),
                        kind: key.to_owned(),
                        path: value.to_owned(),
                    });
                }
            }
        }
    }
    found
}

/// Reads ClamAV's `C:\x\y.exe: Win.Trojan.Agent-123 FOUND` lines.
pub fn parse_clamav(out: &str) -> Vec<Detection> {
    out.lines()
        .filter_map(|line| {
            let line = line.trim_end().strip_suffix(" FOUND")?;
            let (path, threat) = line.rsplit_once(": ")?;
            Some(Detection {
                engine: Engine::ClamAv,
                threat: threat.trim().to_owned(),
                kind: "file".into(),
                path: path.trim().to_owned(),
            })
        })
        .collect()
}

/// The files ClamAV could not read: `C:\x.sys: Can't open file or directory ERROR`.
pub fn parse_clamav_errors(out: &str) -> Vec<String> {
    out.lines()
        .filter_map(|line| {
            line.trim_end().strip_suffix(" ERROR")?;
            // A path holds no ": " (only the drive's colon, before a `\`).
            let (path, _) = line.split_once(": ")?;
            Some(path.trim().to_owned())
        })
        .collect()
}

/// How long a clean result lets an unchanged file skip the next scan.
pub const CLEAN_FOR: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// Files that scanned clean, so that scanning the running programs again
/// skips those that have not changed since. A file counts as unchanged while
/// its size and modification time are the same; results older than
/// [`CLEAN_FOR`], or from other scanners, are not trusted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CleanFiles {
    /// The scanners the results come from, e.g. `Defender+ClamAV`.
    pub engines: String,
    /// Lower-case path: (size, modified, scanned), times in seconds since 1970.
    pub files: std::collections::HashMap<String, (u64, u64, u64)>,
}

impl CleanFiles {
    /// `%LOCALAPPDATA%\Kestrel\clean-files.json`.
    pub fn location() -> Option<PathBuf> {
        let local = std::env::var_os("LOCALAPPDATA")?;
        Some(Path::new(&local).join(r"Kestrel\clean-files.json"))
    }

    /// The saved results for `engines`; none when unreadable or from other
    /// scanners.
    pub fn load(engines: &str) -> Self {
        let saved = Self::location()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|bytes| serde_json::from_slice::<Self>(&bytes).ok())
            .unwrap_or_default();
        Self::for_engines(saved, engines)
    }

    fn for_engines(saved: Self, engines: &str) -> Self {
        if saved.engines == engines {
            saved
        } else {
            Self {
                engines: engines.to_owned(),
                files: Default::default(),
            }
        }
    }

    pub fn save(&self) -> std::io::Result<()> {
        let path =
            Self::location().ok_or_else(|| std::io::Error::other("LOCALAPPDATA is not set"))?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let text = serde_json::to_vec(self).map_err(std::io::Error::other)?;
        // Written whole, then moved over the old file: never half written.
        let temp = path.with_extension("json.tmp");
        std::fs::write(&temp, text)?;
        std::fs::rename(&temp, &path)
    }

    /// Whether `path` scanned clean recently and has not changed since.
    pub fn is_clean(&self, path: &str, now: u64) -> bool {
        self.files
            .get(&path.to_lowercase())
            .is_some_and(|&(size, modified, scanned)| {
                now.saturating_sub(scanned) < CLEAN_FOR.as_secs()
                    && fingerprint(Path::new(path)) == Some((size, modified))
            })
    }

    pub fn mark_clean(&mut self, path: &str, now: u64) {
        if let Some((size, modified)) = fingerprint(Path::new(path)) {
            self.files
                .insert(path.to_lowercase(), (size, modified, now));
        }
    }

    /// Forgets results too old to be used.
    pub fn prune(&mut self, now: u64) {
        self.files
            .retain(|_, &mut (_, _, scanned)| now.saturating_sub(scanned) < CLEAN_FOR.as_secs());
    }
}

/// A file's size and modification time (seconds since 1970).
fn fingerprint(path: &Path) -> Option<(u64, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    let modified = meta
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_secs();
    meta.is_file().then_some((meta.len(), modified))
}

/// The files of a file-by-file scan that every scanner checked and found
/// clean. None when a scanner stopped, or failed other than file by file.
pub fn clean_files(files: &[String], outcomes: &[Outcome]) -> Vec<String> {
    let finished = outcomes
        .iter()
        .all(|o| o.error.is_none() || !o.failed.is_empty());
    if !finished || outcomes.is_empty() {
        return Vec::new();
    }
    let flagged = |file: &str| {
        outcomes.iter().any(|o| {
            o.failed.iter().any(|f| f.eq_ignore_ascii_case(file))
                || o.detections
                    .iter()
                    .any(|d| on_disk(&d.path).eq_ignore_ascii_case(file))
        })
    };
    files.iter().filter(|f| !flagged(f)).cloned().collect()
}

/// Lets Defender act on one file it flagged: it quarantines or removes it
/// as its settings say. `Ok` once the file is gone.
pub fn defender_remediate(exe: &Path, path: &str) -> Result<(), String> {
    let path = on_disk(path);
    let never = AtomicBool::new(false);
    let args = ["-Scan", "-ScanType", "3", "-File", path].map(str::to_owned);
    let (code, out) = run(exe, &args, &never)?;
    if !Path::new(path).exists() {
        return Ok(());
    }
    Err(match code {
        Some(0) => "Defender no longer flags this file".into(),
        _ => last_line(&out).unwrap_or_else(|| "Defender did not remove the file".into()),
    })
}

/// Kestrel's own quarantine, for files only ClamAV flags.
pub fn quarantine_folder() -> PathBuf {
    let data = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
    Path::new(&data).join(r"Kestrel\Quarantine")
}

/// A file in Kestrel's quarantine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quarantined {
    /// The quarantined copy.
    pub file: PathBuf,
    pub original: String,
    pub threat: String,
}

/// Moves `path` into the quarantine under a name that cannot run, and
/// notes where it came from beside it.
pub fn quarantine(path: &str, threat: &str) -> Result<PathBuf, String> {
    let path = on_disk(path);
    let folder = quarantine_folder();
    std::fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let name = Path::new(path)
        .file_name()
        .map_or_else(|| "file".into(), |n| n.to_string_lossy().into_owned());
    let target = folder.join(format!("{stamp}-{name}.quarantined"));
    std::fs::write(
        target.with_extension("quarantined.txt"),
        format!("{path}\n{threat}\n"),
    )
    .map_err(|e| e.to_string())?;
    if let Err(e) = move_file(Path::new(path), &target) {
        let _ = std::fs::remove_file(target.with_extension("quarantined.txt"));
        return Err(e);
    }
    Ok(target)
}

/// Moves a file, also to another drive (copy, then delete the original;
/// the copy is removed again when the original cannot be deleted).
fn move_file(from: &Path, to: &Path) -> Result<(), String> {
    if std::fs::rename(from, to).is_ok() {
        return Ok(());
    }
    std::fs::copy(from, to).map_err(|e| e.to_string())?;
    if let Err(e) = std::fs::remove_file(from) {
        let _ = std::fs::remove_file(to);
        return Err(e.to_string());
    }
    Ok(())
}

/// What is in Kestrel's quarantine, newest first.
pub fn quarantined() -> Vec<Quarantined> {
    let mut items: Vec<Quarantined> = std::fs::read_dir(quarantine_folder())
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "quarantined"))
        .map(|file| {
            let note =
                std::fs::read_to_string(file.with_extension("quarantined.txt")).unwrap_or_default();
            let mut lines = note.lines();
            Quarantined {
                original: lines.next().unwrap_or_default().to_owned(),
                threat: lines.next().unwrap_or_default().to_owned(),
                file,
            }
        })
        .collect();
    items.sort_by(|a, b| b.file.cmp(&a.file));
    items
}

/// Puts a quarantined file back where it came from.
pub fn restore(item: &Quarantined) -> Result<(), String> {
    if item.original.is_empty() {
        return Err("Its original location is not known".into());
    }
    if Path::new(&item.original).exists() {
        return Err("A file already exists at its original location".into());
    }
    move_file(&item.file, Path::new(&item.original))?;
    let _ = std::fs::remove_file(item.file.with_extension("quarantined.txt"));
    Ok(())
}

/// Deletes a quarantined file for good.
pub fn delete_quarantined(item: &Quarantined) -> Result<(), String> {
    std::fs::remove_file(&item.file).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(item.file.with_extension("quarantined.txt"));
    Ok(())
}

/// Updates Defender's and ClamAV's signatures with their own updaters
/// (Defender from Microsoft, ClamAV from its official mirror). One line
/// per engine says how it went.
pub fn update_signatures(status: &Status) -> Vec<(Engine, Result<(), String>)> {
    let never = AtomicBool::new(false);
    let mut results = Vec::new();
    if let Some(d) = &status.defender {
        let args = ["-SignatureUpdate".to_owned()];
        results.push((
            Engine::Defender,
            match run(&d.exe, &args, &never) {
                Ok((Some(0), _)) => Ok(()),
                Ok((_, out)) => Err(last_line(&out).unwrap_or_else(|| "Update failed".into())),
                Err(e) => Err(e),
            },
        ));
    }
    if let Some(c) = &status.clamav {
        results.push((Engine::ClamAv, update_clamav(c, &never)));
    }
    results
}

fn update_clamav(clam: &ClamStatus, never: &AtomicBool) -> Result<(), String> {
    let freshclam = clam
        .freshclam
        .as_ref()
        .ok_or("freshclam.exe is not installed with ClamAV")?;
    let folder = clam.clamscan.parent().ok_or("unknown ClamAV folder")?;
    let database = folder.join("database");
    std::fs::create_dir_all(&database).map_err(|e| e.to_string())?;
    // ClamAV ships only example settings; this minimal one works without
    // editing them.
    let config = std::env::temp_dir().join("kestrel-freshclam.conf");
    std::fs::write(
        &config,
        format!(
            "DatabaseDirectory {}\nDatabaseMirror database.clamav.net\n",
            database.display()
        ),
    )
    .map_err(|e| e.to_string())?;
    let args = [
        format!("--config-file={}", config.display()),
        "--stdout".into(),
    ];
    let result = run(freshclam, &args, never);
    let _ = std::fs::remove_file(&config);
    match result? {
        // 1: the signatures were already up to date.
        (Some(0 | 1), _) => Ok(()),
        (_, out) => Err(last_line(&out).unwrap_or_else(|| "Update failed".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defender_threats_are_read_with_each_resource() {
        let out = [
            "Scan starting...",
            "Scan finished.",
            "Scanning C:\\x found 2 threats.",
            "",
            "<===========================LIST OF DETECTED THREATS==========================>",
            "----------------------------- Threat information ------------------------------",
            "Threat                  : Virus:DOS/EICAR_Test_File",
            "Resources               : 2 total",
            "    file                : C:\\Users\\me\\Downloads\\eicar.com",
            "    file                : C:\\Users\\me\\Downloads\\eicar copy.com",
            "-------------------------------------------------------------------------------",
            "----------------------------- Threat information ------------------------------",
            "Threat                  : Trojan:Win32/Wacatac.B!ml",
            "Resources               : 1 total",
            "    startup             : HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\\\bad",
            "-------------------------------------------------------------------------------",
        ]
        .join("\r\n");
        let found = parse_defender(&out);
        assert_eq!(found.len(), 3, "{found:#?}");
        assert_eq!(found[0].threat, "Virus:DOS/EICAR_Test_File");
        assert_eq!(found[0].path, r"C:\Users\me\Downloads\eicar.com");
        assert_eq!(found[1].path, r"C:\Users\me\Downloads\eicar copy.com");
        assert_eq!(found[2].kind, "startup");
        assert_eq!(found[2].threat, "Trojan:Win32/Wacatac.B!ml");
    }

    #[test]
    fn clamav_errors_name_the_unread_files() {
        let out = "C:\\a b\\x.exe: Win.Test.EICAR_HDB-1 FOUND\n\
C:\\locked.sys: Can't open file or directory ERROR\r\n";
        assert_eq!(parse_clamav_errors(out), [r"C:\locked.sys"]);
    }

    #[test]
    fn only_files_every_scanner_finished_clean_are_remembered() {
        let files: Vec<String> = [r"C:\a.exe", r"C:\b.exe", r"C:\c.exe", r"C:\d.zip"]
            .map(String::from)
            .to_vec();
        let defender = Outcome {
            engine: Engine::Defender,
            detections: vec![Detection {
                engine: Engine::Defender,
                threat: "T".into(),
                kind: "file".into(),
                path: r"C:\D.ZIP->inner.exe".into(),
            }],
            error: Some("1 of 4 files could not be scanned".into()),
            failed: vec![r"c:\b.exe".into()],
        };
        let clam = Outcome {
            engine: Engine::ClamAv,
            detections: Vec::new(),
            error: None,
            failed: Vec::new(),
        };
        assert_eq!(
            clean_files(&files, &[defender.clone(), clam.clone()]),
            [r"C:\a.exe", r"C:\c.exe"]
        );
        // A stopped scanner proves nothing.
        let stopped = Outcome {
            error: Some("Stopped".into()),
            failed: Vec::new(),
            ..clam
        };
        assert!(clean_files(&files, &[defender, stopped]).is_empty());
        assert!(clean_files(&files, &[]).is_empty());
    }

    #[test]
    fn clean_results_from_other_scanners_are_dropped() {
        let mut saved = CleanFiles {
            engines: "Defender".into(),
            files: Default::default(),
        };
        saved.files.insert("c:\\a.exe".into(), (1, 2, 3));
        assert_eq!(CleanFiles::for_engines(saved.clone(), "Defender"), saved);
        let other = CleanFiles::for_engines(saved, "Defender+ClamAV");
        assert!(other.files.is_empty());
        assert_eq!(other.engines, "Defender+ClamAV");
    }

    #[test]
    fn old_clean_results_are_pruned() {
        let mut cache = CleanFiles::default();
        cache.files.insert("old".into(), (1, 1, 0));
        cache
            .files
            .insert("new".into(), (1, 1, CLEAN_FOR.as_secs()));
        cache.prune(CLEAN_FOR.as_secs() + 1);
        assert_eq!(cache.files.keys().collect::<Vec<_>>(), ["new"]);
    }

    #[test]
    fn clamav_found_lines_are_read_and_errors_skipped() {
        let out = "C:\\a b\\x.exe: Win.Test.EICAR_HDB-1 FOUND\n\
C:\\locked.sys: Can't open file or directory ERROR\n\
C:\\y.zip: Win.Trojan.Agent-1 FOUND\r\n";
        let found = parse_clamav(out);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].path, r"C:\a b\x.exe");
        assert_eq!(found[0].threat, "Win.Test.EICAR_HDB-1");
        assert_eq!(found[1].path, r"C:\y.zip");
    }

    #[test]
    fn filetimes_and_platform_versions() {
        // 2026-01-01 00:00:00 UTC.
        let ticks: u64 = (1_767_225_600 + 11_644_473_600) * 10_000_000;
        assert_eq!(filetime_to_unix(&ticks.to_le_bytes()), Some(1_767_225_600));
        assert_eq!(filetime_to_unix(&[1, 2]), None);
        assert_eq!(
            version_key(Path::new(r"C:\P\4.18.24090.11-0\MpCmdRun.exe")),
            [4, 18, 24090, 11, 0]
        );
    }

    #[test]
    fn exclusions_cover_their_folder_in_any_case_but_not_its_neighbours() {
        let excluded = vec![r"C:\Games\Tools\".to_owned(), r"D:\x.exe".to_owned()];
        assert!(is_excluded(r"c:\games\tools", &excluded));
        assert!(is_excluded(r"C:\GAMES\Tools\a\b.exe", &excluded));
        assert!(!is_excluded(r"C:\Games\ToolsOld\b.exe", &excluded));
        assert!(is_excluded(r"D:\X.EXE", &excluded));
        assert_eq!(
            exclusion_regex(r"C:\A.b\").as_deref(),
            Some(r"^[cC]:\\[aA]\.[bB](\\|$)")
        );
        assert_eq!(
            exclusion_regex(r"C:\*\x?").as_deref(),
            Some(r"^[cC]:\\[^\\]*\\[xX][^\\](\\|$)")
        );
        assert_eq!(exclusion_regex("  "), None);
        assert_eq!(on_disk(r"C:\a.zip->b\c.exe"), r"C:\a.zip");
        assert_eq!(on_disk(r"C:\a.exe"), r"C:\a.exe");
    }

    #[test]
    fn a_missing_clamav_database_is_an_error_not_a_clean_result() {
        assert!(
            clamav_problem(
                "LibClamAV Error: cli_loaddbdir(): No supported database files found in C:\\x"
            )
            .is_some()
        );
        assert!(clamav_problem("C:\\y.exe: Win.Test FOUND").is_none());
    }
}
