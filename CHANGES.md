# Kestrel changes

What changed in each Kestrel version. Kestrel shows the section of the
version it runs after an update ("What's new"), and on the About page.
Kestrel is built on RustWTM; its own changes are in CHANGELOG.md.

Each update gets a new version number here and in `Cargo.toml`
(`[workspace.package] version`), with a section below.

## [Unreleased]

## [1.3.0] - 2026-12-16

### Added

- **Updates from GitHub.** `scripts\update.ps1` now publishes each new
  version as a release of your private repository (needs GitHub CLI,
  signed in once). On another PC, save a read-only token under Settings ›
  Updates from GitHub: Kestrel then checks for a newer release on start and
  every six hours, tells you when one is ready and installs it with one
  click. It installs only programs signed with your certificate.

### Fixed

- A Kestrel copy outside `C:\Program Files\Kestrel` (such as a downloaded
  `Kestrel-1.2.1.exe`) did nothing when opened while the installed Kestrel
  was running. It now opens on its own.

## [1.2.1] - 2026-12-16

### Fixed

- With "Run as administrator" on, Ctrl+Shift+Esc could open Kestrel
  where nobody could see it: when the same account was also signed in
  another way, such as over SSH, Windows could start the administrator
  copy in that sign-in. It now always opens in the session that asked.

## [1.2.0] - 2026-12-16

### Added

- **One file.** `kestrel.exe` now carries the background service and the
  command line inside it, so it is the only file another PC needs.
  `scripts\update.ps1` leaves a copy as `target\Kestrel-<version>.exe`.
- **Settings › Install on this PC.** Copies Kestrel to
  `C:\Program Files\Kestrel`, installs and starts the service (Monitoring
  only at first) and makes Ctrl+Shift+Esc open Kestrel, all after one
  administrator prompt. Run it again from a newer copy to update; the
  stock Task Manager stays on the PC.

## [1.1.0] - 2026-12-16

### Added

- **Ctrl+1 … Ctrl+9** open the main pages: Overview, Processes,
  Performance, App history, Startup apps, Users, Services, Virus scan and
  Settings.
- The keyboard shortcut list (F1) now also shows holding Ctrl to freeze
  the list and charts, Delete to end a process, and Shift+Delete to end it
  without asking.

## [1.0.0] - 2026-12-15

The first numbered Kestrel version, built on RustWTM 0.41.4.

### Added

- **What's new**: after an update, Kestrel shows what changed, once. The
  version number is shown in the window, on the About page and by the
  update script.
- **Efficiency mode for an app, always**: right-click a process, then
  Efficiency mode, then Always for this app. It opens a rule to review and
  save; the service then applies it to every copy of the app.
- **Virus scan page**: scans with Microsoft Defender, and with ClamAV when
  it is installed. Quarantine, ignore, or look a file up on VirusTotal.
  Scan running programs or startup apps, a weekly quick scan (off by
  default), and faster repeat scans that skip files found clean in the last
  7 days.
- **Program warnings**: optional notices when a suspicious or unsigned
  program starts (both off by default).
- **Startup apps**: a Signature column and a count of unsigned startup apps.
- **Settings backup**: export and import Kestrel's settings, and the
  service's limits and rules, as one file.
- **VirusTotal lookup** of a process's file (only its hash is sent, by your
  browser) and **thread call stacks** with local symbols.
- **Sections view** like Task Manager's (Apps, Background processes,
  Windows processes), **Fewer details** compact window, percent values,
  green and red highlights for new and ended processes, and **Restart** in
  the process menu.
- **Kestrel service** settings: install, start, stop and uninstall the
  service from Settings.
- **Update script** (`scripts\update.ps1`): pulls, builds, installs, keeps
  the replaced programs to roll back, and cleans up old build files.

### Changed

- **Name and icon**: the app is Kestrel (`kestrel.exe`, `kestrel-cli.exe`,
  `kestrel-service.exe`) with its own bird icon.
- **Opens in front**: Kestrel comes to the front when it opens, also when it
  restarts itself as administrator.
- **The app in use is left alone**: long-term insights no longer put the
  app you are using (a game, say) into efficiency mode.
- **Game streaming**: Sunshine is never slowed down by the governor or game
  mode (new settings files; add `"sunshine*.exe"` to an existing one).
- **Starts faster**: the first measurements arrive sooner after opening.
- **Free memory** leaves busy apps, the app in front (and what it
  started), Kestrel itself and apps using under 64 MB alone. Trimming them
  only made them stutter while reading their memory back in.
- **Runs without extra installs**: the Visual C++ runtime is built in.

### Fixed

- The service now says it is stopping when asked to stop; the update
  script could fail with "stop failed" while it stopped.
- The service's recent-load reply was read as a different reply, so the
  last few minutes of the graphs could be missing while the service ran.
- Automatic policies could end `kestrel-service.exe` or `kestrel-cli.exe`;
  all of Kestrel's programs are protected again.

### Removed

- Everything that went online on its own: the AI assistant, the Telegram
  bot, update checks and self-updating, "Search online", and the HTTP
  client they used. Virus signature updates are the only network use, and
  only when you turn them on.
