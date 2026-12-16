//! Updates from GitHub Releases. `scripts\update.ps1` publishes every new
//! version's one-file `Kestrel-<version>.exe` as a release of the private
//! repository; with a read-only token saved here, an installed Kestrel can
//! look for a newer release, download it and install it in place.
//!
//! Kestrel's only online feature besides the opt-in signature updates: it
//! asks nothing until a token is saved. The download is installed only
//! when it is signed by the same certificate as this program, so neither
//! GitHub nor the network can slip in another program.
//!
//! The requests go through Windows PowerShell (.NET's HTTP client), so
//! Kestrel itself carries no HTTP code; the token reaches it in an
//! environment variable, never on a command line.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use eframe::egui::{self, Ui};
use serde::Deserialize;
use winreg::RegKey;
use winreg::enums::{HKEY_CURRENT_USER, REG_BINARY};

/// The repository `update.ps1` publishes to, unless another is saved.
pub const DEFAULT_REPO: &str = "GNRRaiser/rustwtm-personal-remake";
const KEY: &str = r"Software\Kestrel";
const REPO_VALUE: &str = "UpdateRepository";
const TOKEN_VALUE: &str = "UpdateToken";
/// Seals the token for this purpose alone (see `wtm_sys::dpapi`).
const ENTROPY: &[u8] = b"Kestrel GitHub update token v1";
/// How often a saved token is used to look for a new release.
const CHECK_EVERY: Duration = Duration::from_secs(6 * 60 * 60);
/// The first look, a while after Kestrel opens.
const FIRST_CHECK: Duration = Duration::from_secs(30);
/// Longest a request may take.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
/// Larger downloads are refused: Kestrel is about 40 MB.
const MAX_DOWNLOAD: u64 = 256 << 20;

/// The repository to update from.
pub fn repository() -> String {
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(KEY)
        .and_then(|k| k.get_value::<String, _>(REPO_VALUE))
        .ok()
        .filter(|r| valid_repository(r))
        .unwrap_or_else(|| DEFAULT_REPO.to_owned())
}

/// `owner/name`, with GitHub's characters only.
fn valid_repository(repo: &str) -> bool {
    let mut parts = repo.split('/');
    let ok = |p: Option<&str>| {
        p.is_some_and(|p| {
            !p.is_empty()
                && p.len() <= 100
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        })
    };
    ok(parts.next()) && ok(parts.next()) && parts.next().is_none()
}

/// The saved token, opened for this user.
fn token() -> Option<String> {
    let sealed = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(KEY)
        .and_then(|k| k.get_raw_value(TOKEN_VALUE))
        .ok()?;
    let open = wtm_sys::dpapi::unprotect(&sealed.bytes, ENTROPY).ok()?;
    String::from_utf8(open).ok().filter(|t| !t.is_empty())
}

/// Whether a token is saved.
pub fn has_token() -> bool {
    token().is_some()
}

/// Saves the repository and, when given, the token (sealed for this user).
fn save(repo: &str, new_token: Option<&str>) -> Result<(), String> {
    if !valid_repository(repo) {
        return Err(crate::i18n::tr("The repository must look like owner/name.").to_owned());
    }
    let (key, _) = RegKey::predef(HKEY_CURRENT_USER)
        .create_subkey(KEY)
        .map_err(|e| e.to_string())?;
    key.set_value(REPO_VALUE, &repo.to_owned())
        .map_err(|e| e.to_string())?;
    if let Some(t) = new_token {
        let t = t.trim();
        if t.is_empty() || !t.chars().all(|c| c.is_ascii_graphic()) {
            return Err(crate::i18n::tr("That does not look like a GitHub token.").to_owned());
        }
        let sealed = wtm_sys::dpapi::protect(t.as_bytes(), ENTROPY).map_err(|e| e.to_string())?;
        key.set_raw_value(
            TOKEN_VALUE,
            &winreg::RegValue {
                bytes: sealed.into(),
                vtype: REG_BINARY,
            },
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn forget_token() -> Result<(), String> {
    match RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(KEY, winreg::enums::KEY_WRITE)
        .and_then(|k| k.delete_value(TOKEN_VALUE))
    {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

/// A release that can be installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub version: Version,
    pub notes: String,
    asset_id: u64,
}

/// `major.minor.patch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(u32, u32, u32);

impl Version {
    /// `1.2.3` or `v1.2.3`.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let text = text.strip_prefix(['v', 'V']).unwrap_or(text);
        let mut parts = text.split('.').map(|p| p.parse::<u32>().ok());
        let version = Version(parts.next()??, parts.next()??, parts.next()??);
        parts.next().is_none().then_some(version)
    }

    pub fn current() -> Self {
        Self::parse(env!("CARGO_PKG_VERSION")).unwrap_or(Version(0, 0, 0))
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

#[derive(Deserialize)]
struct GitHubRelease {
    tag_name: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
}

#[derive(Deserialize)]
struct GitHubAsset {
    id: u64,
    name: String,
    #[serde(default)]
    size: u64,
}

/// The release in GitHub's answer, when it carries a Kestrel to install.
fn release_from(json: &str) -> Result<Release, String> {
    let release: GitHubRelease = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let version = Version::parse(&release.tag_name)
        .filter(|_| !release.draft)
        .ok_or_else(|| {
            crate::i18n::format(
                "The latest release, {0}, is not a Kestrel version.",
                std::slice::from_ref(&release.tag_name),
            )
        })?;
    let asset = release
        .assets
        .iter()
        .find(|a| {
            let name = a.name.to_ascii_lowercase();
            name.starts_with("kestrel-") && name.ends_with(".exe") && a.size <= MAX_DOWNLOAD
        })
        .ok_or_else(|| {
            crate::i18n::format(
                "Release {0} has no Kestrel-<version>.exe to install.",
                std::slice::from_ref(&release.tag_name),
            )
        })?;
    Ok(Release {
        version,
        notes: release.body.unwrap_or_default().trim().to_owned(),
        asset_id: asset.id,
    })
}

/// The PowerShell part: `check` prints the latest release's JSON, `get`
/// saves an asset. Redirects are followed by hand so the token goes to
/// GitHub's API alone, never to the download host.
const SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
function Ask([string]$url, [string]$accept, [bool]$auth) {
    $r = [Net.HttpWebRequest]::Create($url)
    $r.UserAgent = 'Kestrel-updater'
    $r.Accept = $accept
    $r.AllowAutoRedirect = $false
    $r.Timeout = 60000
    $r.ReadWriteTimeout = 60000
    if ($auth) {
        $r.Headers['Authorization'] = 'Bearer ' + $env:KESTREL_UPDATE_TOKEN
        $r.Headers['X-GitHub-Api-Version'] = '2022-11-28'
    }
    try { return $r.GetResponse() } catch {
        $e = $_.Exception
        while ($e -and -not ($e -is [Net.WebException])) { $e = $e.InnerException }
        if ($e -and $e.Response) { return $e.Response }
        throw
    }
}
function Fail($response) {
    [Console]::Error.Write("GitHub answered $([int]$response.StatusCode) $($response.StatusDescription)")
    exit 2
}
$api = 'https://api.github.com/repos/' + $env:KESTREL_UPDATE_REPO
if ($env:KESTREL_UPDATE_MODE -eq 'check') {
    $response = Ask ($api + '/releases/latest') 'application/vnd.github+json' $true
    if ([int]$response.StatusCode -ne 200) { Fail $response }
    $reader = New-Object IO.StreamReader($response.GetResponseStream(), [Text.Encoding]::UTF8)
    [Console]::Out.Write($reader.ReadToEnd())
    exit 0
}
$response = Ask ($api + '/releases/assets/' + $env:KESTREL_UPDATE_ASSET) 'application/octet-stream' $true
$code = [int]$response.StatusCode
if ($code -ge 300 -and $code -lt 400) {
    $next = $response.Headers['Location']
    $response.Close()
    if (-not $next -or -not $next.StartsWith('https://')) { throw 'GitHub sent no download address' }
    $r = [Net.HttpWebRequest]::Create($next)
    $r.UserAgent = 'Kestrel-updater'
    $r.Timeout = 60000
    $r.ReadWriteTimeout = 60000
    $response = $r.GetResponse()
    $code = [int]$response.StatusCode
}
if ($code -ne 200) { Fail $response }
if ($response.ContentLength -gt [long]$env:KESTREL_UPDATE_MAX) { throw 'The download is too large' }
$out = [IO.File]::Open($env:KESTREL_UPDATE_OUT, 'Create', 'Write', 'None')
try {
    $in = $response.GetResponseStream()
    $buffer = New-Object byte[] 65536
    $total = 0
    while (($n = $in.Read($buffer, 0, $buffer.Length)) -gt 0) {
        $total += $n
        if ($total -gt [long]$env:KESTREL_UPDATE_MAX) { throw 'The download is too large' }
        $out.Write($buffer, 0, $n)
    }
} finally { $out.Close(); $response.Close() }
exit 0
"#;

/// Runs [`SCRIPT`] with `vars` and returns what it printed.
fn powershell(vars: &[(&str, String)]) -> Result<String, String> {
    use std::io::Read;
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let token = token().ok_or_else(|| {
        crate::i18n::tr("Save a GitHub token first: updates come from your private repository.")
            .to_owned()
    })?;
    let exe = wtm_sys::shell::system_directory()
        .map_err(|e| e.to_string())?
        .join(r"WindowsPowerShell\v1.0\powershell.exe");
    let mut command = std::process::Command::new(exe);
    command
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            &wtm_core::powershell::encode_command(SCRIPT),
        ])
        .env("KESTREL_UPDATE_TOKEN", token)
        .env("KESTREL_UPDATE_REPO", repository())
        .env("KESTREL_UPDATE_MAX", MAX_DOWNLOAD.to_string())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);
    for (name, value) in vars {
        command.env(name, value);
    }
    let mut child = command.spawn().map_err(|e| e.to_string())?;
    // Read both pipes while waiting, so a long answer cannot stall it.
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let out = std::thread::spawn(move || {
        let mut text = String::new();
        if let Some(s) = stdout.as_mut() {
            let _ = s.read_to_string(&mut text);
        }
        text
    });
    let err = std::thread::spawn(move || {
        let mut text = String::new();
        if let Some(s) = stderr.as_mut() {
            let _ = s.read_to_string(&mut text);
        }
        text
    });
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            break status;
        }
        if start.elapsed() > REQUEST_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            return Err(crate::i18n::tr("GitHub did not answer in time.").to_owned());
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let out = out.join().unwrap_or_default();
    let err = err.join().unwrap_or_default();
    if status.success() {
        Ok(out)
    } else {
        Err(explain(err.trim()))
    }
}

/// GitHub's refusals, said plainly.
fn explain(error: &str) -> String {
    let hint = if error.contains(" 401 ") {
        Some("GitHub did not accept the token. It may have expired: make a new one.")
    } else if error.contains(" 404 ") {
        Some(
            "No release found. Either none is published yet, or the token cannot read this repository.",
        )
    } else if error.contains(" 403 ") {
        Some("GitHub refused the request. The token needs read access to Contents.")
    } else {
        None
    };
    match hint {
        Some(hint) => crate::i18n::tr(hint).to_owned(),
        None if error.is_empty() => crate::i18n::tr("GitHub could not be reached.").to_owned(),
        None => error.lines().next().unwrap_or(error).to_owned(),
    }
}

/// The latest release.
fn latest() -> Result<Release, String> {
    let json = powershell(&[("KESTREL_UPDATE_MODE", "check".to_owned())])?;
    release_from(&json)
}

/// Downloads `release`, checks that the same certificate as this program
/// signed it and returns where it is.
fn download(release: &Release) -> Result<PathBuf, String> {
    let own = std::env::current_exe().map_err(|e| e.to_string())?;
    let own_signer = match wtm_sys::modules::embedded_signer(&own.to_string_lossy()) {
        Ok(Some(signer)) => signer,
        Ok(None) => {
            return Err(crate::i18n::tr(
                "This Kestrel is not signed, so it cannot tell your builds from others. Install a signed build first.",
            )
            .to_owned());
        }
        Err(e) => {
            return Err(crate::i18n::format(
                "This PC does not trust your signing certificate ({0}). Import kestrel-personal.cer first.",
                &[e],
            ));
        }
    };
    let dir = std::env::temp_dir().join("Kestrel-update");
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let file = dir.join(format!("Kestrel-{}.exe", release.version));
    let _ = std::fs::remove_file(&file);
    let result = powershell(&[
        ("KESTREL_UPDATE_MODE", "get".to_owned()),
        ("KESTREL_UPDATE_ASSET", release.asset_id.to_string()),
        ("KESTREL_UPDATE_OUT", file.to_string_lossy().into_owned()),
    ])
    .and_then(|_| verify(&file, &own_signer.subject));
    if result.is_err() {
        let _ = std::fs::remove_file(&file);
    }
    result.map(|()| file)
}

/// The download must carry a valid signature by `subject`.
fn verify(file: &Path, subject: &str) -> Result<(), String> {
    match wtm_sys::modules::embedded_signer(&file.to_string_lossy()) {
        Ok(Some(signer)) if signer.subject == subject => Ok(()),
        Ok(Some(signer)) => Err(crate::i18n::format(
            "The download is signed by {0}, not by your certificate. It was not installed.",
            &[signer.name],
        )),
        Ok(None) => {
            Err(crate::i18n::tr("The download is not signed, so it was not installed.").to_owned())
        }
        Err(e) => Err(crate::i18n::format(
            "The download's signature does not hold ({0}). It was not installed.",
            &[e],
        )),
    }
}

/// What the card last learned.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Found {
    UpToDate(Version),
    Newer(Release),
}

enum Job {
    Check(Found),
    Installed,
}

/// The Settings card of an installed Kestrel, and the background check.
#[derive(Default)]
pub struct View {
    task: crate::background::Task<Job>,
    repo: String,
    token: String,
    has_token: bool,
    found: Option<Found>,
    message: Option<String>,
    next_check: Option<Instant>,
    announced: Option<Version>,
    installing: bool,
    installed: bool,
}

impl View {
    /// Looks for a release now and then while a token is saved. Returns a
    /// new version once, for a notification.
    pub fn tick(&mut self, ctx: &egui::Context) -> Option<Version> {
        let mut fresh = None;
        if let Some(result) = self.task.poll() {
            self.finish(result);
            if let Some(Found::Newer(release)) = &self.found
                && self.announced != Some(release.version)
            {
                self.announced = Some(release.version);
                fresh = Some(release.version);
            }
        }
        let now = Instant::now();
        let next = *self.next_check.get_or_insert_with(|| {
            self.has_token = has_token();
            self.repo = repository();
            now + FIRST_CHECK
        });
        if now >= next && !self.task.busy() {
            self.next_check = Some(now + CHECK_EVERY);
            if self.has_token && crate::install_here::installed_here() {
                self.check(ctx);
            }
        }
        fresh
    }

    fn check(&mut self, ctx: &egui::Context) {
        let language = crate::i18n::Language::current();
        self.task.start(ctx, move || {
            let _language = crate::i18n::scope(language);
            let release = latest()?;
            Ok(Job::Check(if release.version > Version::current() {
                Found::Newer(release)
            } else {
                Found::UpToDate(release.version)
            }))
        });
    }

    fn finish(&mut self, result: Result<Job, String>) {
        let installing = std::mem::take(&mut self.installing);
        match result {
            Ok(Job::Check(found)) => {
                self.message = None;
                self.found = Some(found);
            }
            Ok(Job::Installed) => {
                self.message = None;
                self.installed = true;
            }
            Err(e) => {
                self.message = Some(e);
                if installing {
                    // Keep offering the release that failed to install.
                } else {
                    self.found = None;
                }
            }
        }
    }

    /// Once, after an update was installed: the caller opens the new
    /// Kestrel and closes this one.
    pub fn take_installed(&mut self) -> bool {
        std::mem::take(&mut self.installed)
    }

    /// The Settings card.
    pub fn show(&mut self, ui: &mut Ui) {
        if let Some(result) = self.task.poll() {
            self.finish(result);
        }
        if !crate::install_here::installed_here() {
            return;
        }
        if self.repo.is_empty() {
            self.repo = repository();
            self.has_token = has_token();
        }
        crate::theme::option_group(ui, crate::i18n::tr("Updates from GitHub"));
        ui.weak(crate::i18n::format(
            "Installs new versions you publish as releases of {0}. Needs a read-only GitHub token; Kestrel goes online only for this, and installs only programs signed with your certificate.",
            std::slice::from_ref(&self.repo),
        ));
        let busy = self.task.busy();
        ui.horizontal_wrapped(|ui| {
            ui.label(crate::i18n::tr("Repository"));
            ui.add(egui::TextEdit::singleline(&mut self.repo).desired_width(260.0));
        });
        ui.horizontal_wrapped(|ui| {
            ui.label(crate::i18n::tr("Token"));
            let hint = if self.has_token {
                crate::i18n::tr("saved; paste a new one to replace it")
            } else {
                crate::i18n::tr("github_pat_…")
            };
            ui.add(
                egui::TextEdit::singleline(&mut self.token)
                    .password(true)
                    .hint_text(hint)
                    .desired_width(260.0),
            );
            if ui
                .add_enabled(!busy, egui::Button::new(crate::i18n::tr("Save")))
                .clicked()
            {
                let new_token = (!self.token.trim().is_empty()).then(|| self.token.clone());
                match save(self.repo.trim(), new_token.as_deref()) {
                    Ok(()) => {
                        self.token.clear();
                        self.has_token = has_token();
                        self.repo = repository();
                        self.message = None;
                        self.found = None;
                    }
                    Err(e) => self.message = Some(e),
                }
            }
            if self.has_token
                && ui
                    .add_enabled(!busy, egui::Button::new(crate::i18n::tr("Forget token")))
                    .clicked()
            {
                match forget_token() {
                    Ok(()) => {
                        self.has_token = false;
                        self.found = None;
                    }
                    Err(e) => self.message = Some(e),
                }
            }
        });
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    !busy && self.has_token,
                    egui::Button::new(crate::i18n::tr("Check for updates")),
                )
                .clicked()
            {
                self.message = None;
                self.check(ui.ctx());
            }
            if let Some(Found::Newer(release)) = self.found.clone()
                && ui
                    .add_enabled(
                        !busy,
                        egui::Button::new(crate::i18n::format(
                            "Update to {0}…",
                            &[release.version.to_string()],
                        )),
                    )
                    .clicked()
            {
                self.message = None;
                self.installing = true;
                let language = crate::i18n::Language::current();
                self.task.start(ui.ctx(), move || {
                    let _language = crate::i18n::scope(language);
                    let file = download(&release)?;
                    let result = crate::install_here::install_from(&file);
                    let _ = std::fs::remove_file(&file);
                    result.map(|()| Job::Installed)
                });
            }
            if busy {
                ui.spinner();
                ui.weak(crate::i18n::tr(if self.installing {
                    "Downloading and installing…"
                } else {
                    "Checking…"
                }));
            }
        });
        match &self.found {
            Some(Found::UpToDate(latest)) => {
                ui.weak(crate::i18n::format(
                    "Up to date: this is {0}, and the latest release is {1}.",
                    &[Version::current().to_string(), latest.to_string()],
                ));
            }
            Some(Found::Newer(release)) => {
                crate::theme::colored(
                    ui,
                    crate::theme::GOOD,
                    crate::i18n::format(
                        "Kestrel {0} is available (this is {1}).",
                        &[release.version.to_string(), Version::current().to_string()],
                    ),
                );
                if !release.notes.is_empty() {
                    egui::CollapsingHeader::new(crate::i18n::tr("What's new"))
                        .id_salt("update-notes")
                        .show(ui, |ui| {
                            ui.label(release.notes.as_str());
                        });
                }
            }
            None => {}
        }
        if let Some(message) = &self.message {
            crate::theme::colored(ui, crate::theme::BAD, message.as_str());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_parse_and_order() {
        assert_eq!(Version::parse("v1.2.3"), Some(Version(1, 2, 3)));
        assert_eq!(Version::parse("1.10.0"), Some(Version(1, 10, 0)));
        assert!(Version::parse("1.10.0") > Version::parse("1.9.9"));
        assert_eq!(Version::parse("1.2"), None);
        assert_eq!(Version::parse("1.2.3.4"), None);
        assert_eq!(Version::parse("latest"), None);
        assert_eq!(Version::current().to_string(), env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn repositories_are_owner_and_name() {
        assert!(valid_repository(DEFAULT_REPO));
        assert!(!valid_repository("owner"));
        assert!(!valid_repository("a/b/c"));
        assert!(!valid_repository("a/b c"));
        assert!(!valid_repository("a/$(calc)"));
    }

    #[test]
    fn a_release_needs_a_version_tag_and_a_kestrel_exe() {
        let json = r#"{"tag_name":"v1.3.0","body":"Notes","draft":false,
            "assets":[{"id":7,"name":"other.zip","size":10},
                      {"id":9,"name":"Kestrel-1.3.0.exe","size":40000000}]}"#;
        let release = release_from(json).unwrap();
        assert_eq!(release.version, Version(1, 3, 0));
        assert_eq!(release.asset_id, 9);
        assert_eq!(release.notes, "Notes");
        assert!(release_from(r#"{"tag_name":"nightly","assets":[]}"#).is_err());
        assert!(release_from(r#"{"tag_name":"v1.3.0","assets":[]}"#).is_err());
        let huge = r#"{"tag_name":"v1.3.0","assets":[{"id":1,"name":"Kestrel-1.3.0.exe","size":999999999999}]}"#;
        assert!(release_from(huge).is_err());
    }

    #[test]
    fn refusals_are_explained() {
        assert!(explain("GitHub answered 401 Unauthorized").contains("token"));
        assert!(explain("GitHub answered 404 Not Found").contains("release"));
        assert_eq!(explain(""), "GitHub could not be reached.");
    }
}
