# Kestrel

Kestrel is a personal build of [RustWTM](https://github.com/rustwtm/rustwtm)
(MIT, © OXOGNET OÜ; see LICENSE), changed to never talk to the internet on its own.

Removed:

- **AI assistant**: the `wtm-ai` crate, the `wtm ai` and `wtm mcp` CLI commands,
  the "Ask AI" buttons and the AI settings page.
- **Telegram bot**: the service's bot, its settings page and its IPC messages.
- **Update checks and self-updating**: the GitHub release check, the update bar,
  the MSI download and install.
- **"Search online"**: the process menu item that opened a Bing search.
- **The WinHTTP client** (`wtm_sys::http`) that all of the above used, along with
  the `Win32_Networking_WinHttp` feature, so no HTTP client is compiled in.

Kept, since they only act when you use them:

- Links on the About page open in your browser when clicked.
- The Packages page uses Microsoft's WinGet PowerShell module (if installed)
  to list and apply package updates you review.
- The Docker view talks to the local Docker Engine over its named pipe.

Added back, opt-in (since 1.3.0): **updates from your own GitHub releases**.
`scripts\update.ps1` publishes each new version's one-file
`Kestrel-<version>.exe` as a release of this private repository (with
GitHub CLI). An installed Kestrel with a read-only token saved under
Settings › Updates from GitHub looks for a newer release on start and every
six hours, and installs it in place when you click Update. It asks
api.github.com (and the download host GitHub redirects to) only while a
token is saved, sends the token to the API alone, and installs only files
signed with the same certificate as itself (`crates/wtm-gui/src/updates.rs`).
The requests go through Windows PowerShell, so still no HTTP client is
compiled in.

The text redactor used by support bundles moved from `wtm-ai` to
`crates/wtm-gui/src/redact.rs`.

## Build (Windows)

1. Install [Rust](https://rustup.rs) and the Visual Studio Build Tools
   ("Desktop development with C++").
2. In this folder: `cargo build --release -p wtm-gui`
   (rustup fetches the pinned toolchain from `rust-toolchain.toml` by itself).
3. Run `target\release\kestrel.exe`. It runs without the background service;
   don't install `kestrel-service` unless you want the governor.

## Name

The app is called Kestrel, with its own icon (`assets/kestrel.ico`, drawn by
`crates/wtm-gui/src/logo.rs`). The programs are `kestrel.exe` (the app),
`kestrel-cli.exe` (command line, upstream's `wtm.exe`) and `kestrel-service.exe`
(upstream's `wtm-service.exe`). The Windows service, its pipe and the settings
folders (`%ProgramData%\Kestrel`, `%LOCALAPPDATA%\Kestrel`, `HKCU\Software\Kestrel`)
use the Kestrel name too. The Rust crates keep their `wtm-*` names so upstream
changes still merge. To use it in place of Task Manager, copy `kestrel.exe` into
an admin-only folder such as `C:\Program Files\Kestrel`.

## Added

- **Check on VirusTotal** (process menu and details panel): hashes the file
  locally (SHA-256) and opens its VirusTotal page in your browser. Nothing is uploaded.
- **Thread call stacks**: the Stack button in a process's Threads panel walks
  that thread's stack with dbghelp, using only symbols already on this PC
  (no symbol server). 64-bit processes only.

## CI

The GitHub Actions workflows were removed (2026-12-03) since this is only
built locally; they are still in git history if wanted again.
- **Sections view**: a fourth Processes layout next to List, Tree and Apps that
  lists Apps (programs with a taskbar window, plus their same-named helpers),
  Background processes and Windows processes under their own headings, like
  Windows' Task Manager.
- **Percent values**: Processes > Columns > "Show memory, disk and network as
  percentages", like Task Manager's Resource values option.
- **Fewer details**: the small-window button in the Processes toolbar shows only
  apps with a window and End task, like Task Manager's compact mode.
- **Highlight**: new processes flash green and ending ones stay a moment in
  red (Columns > Highlight new and ending processes).
- **Restart** in the process menu: ends a program and starts its command line
  again. Not offered for service processes (restart those from Services) or
  for Kestrel itself.
- **Startup timing**: every start writes `%LOCALAPPDATA%\Kestrel\startup.log`
  with how long each step took.
- **Service controls in Settings**: install, start, stop and uninstall the
  Kestrel service from Settings (next to the Ctrl+Shift+Esc option), through
  `kestrel-service.exe` beside `kestrel.exe`, with a UAC prompt each time.
- **Static C runtime** (`.cargo/config.toml`): the exes run without the Visual
  C++ Redistributable.
- **Personal signing**: `scripts/sign-local.ps1` signs the three exes with a
  self-made certificate that only PCs you set up trust.
- **One-command update**: `scripts/update.ps1` (admin PowerShell) pulls,
  builds, signs, stops the service and Kestrel, copies the programs into
  `C:\Program Files\Kestrel` and starts again what was running. It keeps the
  replaced programs in `<install>\previous`, puts them back if copying fails,
  always restarts what it stopped, and `-Rollback` returns to them.
  It empties the build folder (`target`) before building once it passes 20 GB
  (`-MaxBuildGB`), or always with `-Clean`.
- **install.ps1** only builds a checkout (`-FromSource`): Kestrel has no
  releases, and the download would have fetched upstream RustWTM.
- **Virus scan page**: quick, full and folder scans with Microsoft Defender
  (`MpCmdRun`, threats listed before anything is removed) and ClamAV as a
  second opinion when it is installed. Results offer Quarantine (Defender's,
  or Kestrel's own in `%ProgramData%\Kestrel\Quarantine` for ClamAV-only
  finds), Ignore, Open location and VirusTotal. "Update signatures now" runs
  Defender's and ClamAV's own updaters; a daily update is opt-in (off by
  default) and is the page's only network use.
- **Scan running programs** (Virus scan page): checks the file of every
  running program with Defender (three at a time) and ClamAV, and lists the
  ones without a valid signature. Exclusions (Kestrel's and Defender's) are
  honoured, a ClamAV without its database reports an error instead of a clean
  result, and finds inside archives open the archive's location.
- **Startup apps signatures**: the Startup page has a Signature column,
  counts the apps without a valid signature and has "Scan startup apps for
  viruses", which scans their files on the Virus scan page.
- **Program warnings** (Virus scan > Scan settings, both off by default): a
  notification when a suspicious program starts (unsigned from Temp,
  Downloads or AppData, a broken signature, a Windows name outside Windows),
  or optionally any unsigned program. Each file once per run, at most three
  notifications a minute, trusted folders skipped; listed on the Virus scan
  page and in Events.
- **Weekly scan** (off by default): a quick scan on a chosen day and hour
  while Kestrel runs (the tray is enough), caught up at the next start if
  missed; the result stays on the Virus scan page until dismissed and a
  notification says when it found something.
- **Faster repeat scans**: scans of running or startup programs skip files
  that scanned clean in the last 7 days and have not changed (size and
  modification time), kept in `%LOCALAPPDATA%\Kestrel\clean-files.json`.
- **Settings backup** (Settings > This window > Backup): export and import of
  the window's settings and the service's config.toml in one JSON file.
- **Merged RustWTM 0.41.4** (2026-12-07): its audit fixes, without the AI
  assistant and Telegram parts.

## Versions

Kestrel has its own version numbers, starting at 1.0.0 (built on RustWTM
0.41.4). Each update Caleb installs gets a new number in `Cargo.toml`
(`[workspace.package] version`) and a section in `CHANGES.md`. After an
update Kestrel shows that section once ("Kestrel was updated"), and
`scripts\update.ps1` prints the old and new version. RustWTM's own history
stays in `CHANGELOG.md`; when merging upstream, keep Kestrel's version.

## One file

Since 1.2.0, `kestrel.exe` can carry `kestrel-service.exe` and
`kestrel-cli.exe` inside it. `crates/wtm-gui/build.rs` embeds them when
`KESTREL_EMBED_DIR` names a folder holding them (`scripts\update.ps1`
builds and signs those two first, then builds `kestrel.exe` with it). A
build without it is the usual three-file Kestrel. Settings › "Install on
this PC" (`crates/wtm-gui/src/install_here.rs`) writes the files to
`C:\Program Files\Kestrel` from the embedded copies (or the files beside
it), installs and starts the service and turns on the Ctrl+Shift+Esc
replacement.
