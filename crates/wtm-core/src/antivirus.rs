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
    let failures = AtomicUsize::new(0);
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
                        _ => {
                            failures.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    progress.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
    });
    let failures = failures.into_inner();
    Outcome {
        engine: Engine::Defender,
        detections: detections
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        error: if cancel.load(Ordering::Relaxed) {
            Some("Stopped".into())
        } else {
            (failures > 0)
                .then(|| format!("{failures} of {} files could not be scanned", files.len()))
        },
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
    args.extend(excluded.iter().filter(|f| !f.trim().is_empty()).map(|f| {
        format!(
            "--exclude-dir=^{}",
            regex_escape(f.trim().trim_end_matches('\\'))
        )
    }));
    args.extend(targets);
    let (code, out) = match run(clamscan, &args, cancel) {
        Ok(r) => r,
        Err(e) => return failed(Engine::ClamAv, e),
    };
    if cancel.load(Ordering::Relaxed) {
        return failed(Engine::ClamAv, "Stopped".into());
    }
    // 0: clean, 1: found something, 2: some files could not be read (the
    // rest was still scanned).
    match code {
        Some(0..=2) => Outcome {
            engine: Engine::ClamAv,
            detections: parse_clamav(&out),
            error: None,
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
            Ok((Some(0..=2), out)) => detections.extend(parse_clamav(&out)),
            Ok((_, out)) => {
                error = Some(last_line(&out).unwrap_or_else(|| "ClamAV could not scan".into()));
            }
            Err(e) => error = Some(e),
        }
        if cancel.load(Ordering::Relaxed) {
            return failed(Engine::ClamAv, "Stopped".into());
        }
    }
    Outcome {
        engine: Engine::ClamAv,
        detections,
        error,
    }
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

fn regex_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 2);
    for c in text.chars() {
        if "\\.+*?()|[]{}^$".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn clean(engine: Engine) -> Outcome {
    Outcome {
        engine,
        detections: Vec::new(),
        error: None,
    }
}

fn failed(engine: Engine, error: String) -> Outcome {
    Outcome {
        engine,
        detections: Vec::new(),
        error: Some(error),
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
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let (indented, key, value) = (
            line.starts_with(char::is_whitespace),
            key.trim(),
            value.trim(),
        );
        if !indented && key == "Threat" {
            threat = Some(value.to_owned());
        } else if indented && let Some(threat) = &threat {
            // `file : C:\x` splits at the first colon only: the drive's
            // colon stays in the value.
            if !key.is_empty() && !value.is_empty() && !key.contains(' ') {
                found.push(Detection {
                    engine: Engine::Defender,
                    threat: threat.clone(),
                    kind: key.to_owned(),
                    path: value.to_owned(),
                });
            }
        } else if !indented && key != "Resources" {
            threat = None;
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

/// Lets Defender act on one file it flagged: it quarantines or removes it
/// as its settings say. `Ok` once the file is gone.
pub fn defender_remediate(exe: &Path, path: &str) -> Result<(), String> {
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
    if let Err(e) = std::fs::rename(path, &target) {
        let _ = std::fs::remove_file(target.with_extension("quarantined.txt"));
        return Err(e.to_string());
    }
    Ok(target)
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
    std::fs::rename(&item.file, &item.original).map_err(|e| e.to_string())?;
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
        (Some(0), _) => Ok(()),
        (_, out) => Err(last_line(&out).unwrap_or_else(|| "Update failed".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defender_threats_are_read_with_each_resource() {
        let out = "Scan starting...\r\nScan finished.\r\nScanning C:\\x found 2 threats.\r\n\r\n\
<===========================LIST OF DETECTED THREATS==========================>\r\n\
----------------------------- Threat information ------------------------------\r\n\
Threat                  : Virus:DOS/EICAR_Test_File\r\n\
Resources               : 2 total\r\n\
    file                : C:\\Users\\me\\Downloads\\eicar.com\r\n\
    file                : C:\\Users\\me\\Downloads\\eicar copy.com\r\n\
-------------------------------------------------------------------------------\r\n\
----------------------------- Threat information ------------------------------\r\n\
Threat                  : Trojan:Win32/Wacatac.B!ml\r\n\
Resources               : 1 total\r\n\
    startup             : HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\\\bad\r\n\
-------------------------------------------------------------------------------\r\n";
        let found = parse_defender(out);
        assert_eq!(found.len(), 3, "{found:#?}");
        assert_eq!(found[0].threat, "Virus:DOS/EICAR_Test_File");
        assert_eq!(found[0].path, r"C:\Users\me\Downloads\eicar.com");
        assert_eq!(found[1].path, r"C:\Users\me\Downloads\eicar copy.com");
        assert_eq!(found[2].kind, "startup");
        assert_eq!(found[2].threat, "Trojan:Win32/Wacatac.B!ml");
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
        assert_eq!(regex_escape(r"C:\Games (x)"), r"C:\\Games \(x\)");
    }
}
