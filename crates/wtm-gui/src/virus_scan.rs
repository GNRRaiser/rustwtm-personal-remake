//! The Virus scan page: Microsoft Defender and, when installed, ClamAV scan
//! on demand or once a week. Threats are listed first; the user decides
//! what happens. It also sets what the program watch warns about.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::{Datelike, TimeZone};
use eframe::egui::{self, RichText, Ui};
use wtm_core::antivirus::{
    self, CleanFiles, Detection, Engine, Outcome, Quarantined, ScanKind, Status,
};

use crate::background::Task;
use crate::program_watch::{ProgramAlert, WatchSettings};
use crate::theme::{BAD, GOOD, WARN};

/// Signatures older than this are flagged, and the daily update runs.
const DAY: u64 = 24 * 60 * 60;

/// The days of the week, Monday first, as chrono counts them.
const WEEKDAYS: [&str; 7] = [
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
];

/// What the page remembers between runs.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Scan with ClamAV too when it is installed.
    pub use_clamav: bool,
    /// Update the signatures once a day while Kestrel runs. Off until the
    /// user turns it on: it is the page's only use of the network.
    pub daily_updates: bool,
    /// When the signatures were last updated from Kestrel, seconds since 1970.
    pub last_update: u64,
    /// Trusted folders: ClamAV, scans of running and startup programs and
    /// the program watch skip them (Defender keeps its own exclusions).
    pub excluded: Vec<String>,
    /// Findings the user said to ignore: (threat, path).
    pub ignored: Vec<(String, String)>,
    /// Scanning the running or startup programs skips files that scanned
    /// clean in the last week and have not changed since.
    pub skip_clean: bool,
    /// Warn when a program without a valid signature starts.
    pub alert_unsigned: bool,
    /// Warn when a suspicious program starts.
    pub alert_suspicious: bool,
    /// Run a quick scan once a week.
    pub weekly: bool,
    /// The day of the weekly scan, 0 for Monday.
    pub weekly_day: u8,
    /// Its hour, local time.
    pub weekly_hour: u8,
    /// When the weekly scan last started, seconds since 1970.
    pub weekly_last: u64,
    /// What the last weekly scan found.
    pub report: Option<Report>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            use_clamav: true,
            daily_updates: false,
            last_update: 0,
            excluded: Vec::new(),
            ignored: Vec::new(),
            skip_clean: true,
            alert_unsigned: false,
            alert_suspicious: false,
            weekly: false,
            weekly_day: 6,
            weekly_hour: 12,
            weekly_last: 0,
            report: None,
        }
    }
}

/// The outcome of a weekly scan, kept until the user has seen it.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Report {
    /// When it finished, seconds since 1970.
    pub at: u64,
    pub threats: usize,
    /// Scanners that could not finish, and why.
    pub problems: Vec<String>,
    pub seen: bool,
}

/// The start of the most recent weekly slot (`day`, 0 for Monday, at
/// `hour`) at or before `now`, seconds since 1970.
fn last_slot<Tz: TimeZone>(now: &chrono::DateTime<Tz>, day: u8, hour: u8) -> Option<i64> {
    let zone = now.timezone();
    let today = now.date_naive();
    let back =
        (i64::from(today.weekday().num_days_from_monday()) - i64::from(day.min(6))).rem_euclid(7);
    let slot = |days: i64| {
        let date = today.checked_sub_days(chrono::Days::new(days as u64))?;
        let at = date.and_hms_opt(u32::from(hour.min(23)), 0, 0)?;
        // A slot inside a daylight-saving gap starts at the first instant after it.
        zone.from_local_datetime(&at)
            .earliest()
            .or_else(|| {
                zone.from_local_datetime(&(at + chrono::Duration::hours(1)))
                    .earliest()
            })
            .map(|t| t.timestamp())
    };
    let this_week = slot(back)?;
    if this_week <= now.timestamp() {
        Some(this_week)
    } else {
        slot(back + 7)
    }
}

/// Whether the weekly scan is due: its last slot passed after it last ran.
/// A slot missed while Kestrel was not running is caught up on.
fn weekly_due<Tz: TimeZone>(now: &chrono::DateTime<Tz>, day: u8, hour: u8, last: u64) -> bool {
    last_slot(now, day, hour).is_some_and(|slot| (last as i64) < slot)
}

/// A scan waiting to start once the scanners are known.
struct Pending {
    kind: ScanKind,
    label: &'static str,
    programs: Vec<(String, String)>,
    scheduled: bool,
}

struct Running {
    label: &'static str,
    started: Instant,
    cancel: Arc<AtomicBool>,
    /// Files done, out of how many, when Defender goes file by file.
    progress: Arc<AtomicUsize>,
    total: Arc<AtomicUsize>,
    /// The weekly scan, which reports when it is done.
    scheduled: bool,
    done: Receiver<Done>,
}

/// What a scan thread hands back.
struct Done {
    outcomes: Vec<Outcome>,
    unsigned: Vec<Unsigned>,
    /// Unchanged files skipped because they scanned clean recently.
    skipped: usize,
}

/// A running program whose file has no valid signature.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Unsigned {
    path: String,
    name: String,
    /// Not signed, or why its signature does not hold.
    why: String,
}

struct Results {
    label: &'static str,
    took: Duration,
    outcomes: Vec<Outcome>,
    unsigned: Vec<Unsigned>,
    skipped: usize,
    /// Findings acted on, with what happened.
    handled: Vec<(Detection, String)>,
}

#[derive(Default)]
pub struct View {
    pub settings: Settings,
    status: Option<Result<Status, String>>,
    status_task: Task<Status>,
    running: Option<Running>,
    results: Option<Results>,
    folder: String,
    new_exclusion: String,
    updating: Task<Vec<(Engine, Result<(), String>)>>,
    action: Task<(Detection, String)>,
    quarantine: Option<Vec<Quarantined>>,
    quarantine_task: Task<Vec<Quarantined>>,
    quarantine_action: Task<String>,
    /// The VirusTotal address of a file being hashed.
    lookup: Task<String>,
    message: Option<(bool, String)>,
    /// An address to open in the browser on the next frame.
    open_url: Option<String>,
    pending: Option<Pending>,
    /// What the program watch was last told.
    sent_watch: Option<WatchSettings>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl View {
    /// Runs the daily signature update and the weekly scan when they are
    /// due, and starts a scan asked for from another page. Called every
    /// frame, whatever page shows. Returns what the program watch should
    /// now warn about, when that changed.
    pub fn background(&mut self, ctx: &egui::Context) -> Option<WatchSettings> {
        self.poll();
        if self.settings.daily_updates
            && now().saturating_sub(self.settings.last_update) >= DAY
            && !self.updating.busy()
            && self.running.is_none()
        {
            self.start_update(ctx);
        }
        if self.settings.weekly
            && self.running.is_none()
            && self.pending.is_none()
            && weekly_due(
                &chrono::Local::now(),
                self.settings.weekly_day,
                self.settings.weekly_hour,
                self.settings.weekly_last,
            )
        {
            self.settings.weekly_last = now();
            self.pending = Some(Pending {
                kind: ScanKind::Quick,
                label: "Weekly scan",
                programs: Vec::new(),
                scheduled: true,
            });
        }
        self.start_pending(ctx);
        let watch = WatchSettings {
            unsigned: self.settings.alert_unsigned,
            suspicious: self.settings.alert_suspicious,
            excluded: self.settings.excluded.clone(),
        };
        (self.sent_watch.as_ref() != Some(&watch)).then(|| {
            self.sent_watch = Some(watch.clone());
            watch
        })
    }

    /// Scans `programs` (path, name) file by file: their files with the
    /// scanners and their signatures. Starts as soon as it can.
    pub fn queue_files(&mut self, label: &'static str, programs: Vec<(String, String)>) {
        let files = programs.iter().map(|(path, _)| path.clone()).collect();
        self.pending = Some(Pending {
            kind: ScanKind::Files(files),
            label,
            programs,
            scheduled: false,
        });
    }

    /// Starts the waiting scan once the scanners are known and none runs.
    fn start_pending(&mut self, ctx: &egui::Context) {
        if self.pending.is_none() || self.running.is_some() {
            return;
        }
        match &self.status {
            None => {
                if !self.status_task.busy() {
                    self.status_task.start(ctx, || Ok(antivirus::status()));
                }
            }
            Some(Err(e)) => {
                let e = e.clone();
                if let Some(pending) = self.pending.take()
                    && pending.scheduled
                {
                    self.report(0, vec![e.clone()]);
                }
                self.message = Some((false, e));
            }
            Some(Ok(_)) => {
                if let Some(p) = self.pending.take() {
                    self.start_scan(ctx, p.kind, p.label, p.programs, p.scheduled);
                }
            }
        }
    }

    /// Keeps what the weekly scan found, and says so when it found anything.
    fn report(&mut self, threats: usize, problems: Vec<String>) {
        if threats > 0 || !problems.is_empty() {
            let body = if threats > 0 {
                crate::i18n::format("{0} threats found", &[threats.to_string()])
            } else {
                crate::i18n::format("It could not finish: {0}", &[problems.join("; ")])
            };
            crate::backend::toast(crate::i18n::tr("Kestrel weekly scan").to_owned(), body);
        }
        self.settings.report = Some(Report {
            at: now(),
            threats,
            problems,
            seen: false,
        });
    }

    fn start_update(&mut self, ctx: &egui::Context) {
        self.settings.last_update = now();
        self.updating.start(ctx, || {
            Ok(antivirus::update_signatures(&antivirus::status()))
        });
    }

    fn poll(&mut self) {
        if let Some(status) = self.status_task.poll() {
            self.status = Some(status);
        }
        if let Some(result) = self.updating.poll() {
            self.message = Some(match result {
                Ok(results) if results.is_empty() => (
                    false,
                    crate::i18n::tr("No virus scanner was found to update.").into(),
                ),
                Ok(results) => {
                    let ok = results.iter().all(|(_, r)| r.is_ok());
                    let lines: Vec<String> = results
                        .into_iter()
                        .map(|(engine, r)| match r {
                            Ok(()) => crate::i18n::format(
                                "{0}: signatures are up to date",
                                &[engine.name().into()],
                            ),
                            Err(e) => crate::i18n::format(
                                "{0}: update failed: {1}",
                                &[engine.name().into(), e],
                            ),
                        })
                        .collect();
                    (ok, lines.join("\n"))
                }
                Err(e) => (false, e),
            });
            // Show the new signature versions.
            self.status = None;
        }
        if let Some(running) = &self.running
            && let Ok(done) = running.done.try_recv()
        {
            let scheduled = running.scheduled;
            let results = Results {
                label: running.label,
                took: running.started.elapsed(),
                outcomes: done.outcomes,
                unsigned: done.unsigned,
                skipped: done.skipped,
                handled: Vec::new(),
            };
            self.running = None;
            if scheduled {
                let threats = results
                    .outcomes
                    .iter()
                    .flat_map(|o| &o.detections)
                    .filter(|d| !self.ignored(d))
                    .count();
                let problems = results
                    .outcomes
                    .iter()
                    .filter_map(|o| Some(format!("{}: {}", o.engine.name(), o.error.as_ref()?)))
                    .collect();
                self.report(threats, problems);
            }
            self.results = Some(results);
        }
        if let Some(result) = self.action.poll() {
            match result {
                Ok((detection, outcome)) => {
                    if let Some(results) = &mut self.results {
                        results.handled.push((detection, outcome));
                    }
                }
                Err(e) => self.message = Some((false, e)),
            }
            self.quarantine = None;
        }
        if let Some(url) = self.lookup.poll() {
            match url {
                Ok(url) => self.open_url = Some(url),
                Err(e) => self.message = Some((false, e)),
            }
        }
        if let Some(list) = self.quarantine_task.poll() {
            self.quarantine = Some(list.unwrap_or_default());
        }
        if let Some(result) = self.quarantine_action.poll() {
            self.message = Some(match result {
                Ok(text) => (true, text),
                Err(e) => (false, e),
            });
            self.quarantine = None;
        }
    }

    /// Starts a scan; the signatures of `programs` (path, name) are checked
    /// too. `scheduled`: the weekly scan.
    fn start_scan(
        &mut self,
        ctx: &egui::Context,
        kind: ScanKind,
        label: &'static str,
        programs: Vec<(String, String)>,
        scheduled: bool,
    ) {
        let Some(Ok(status)) = self.status.clone() else {
            return;
        };
        let mut excluded = self.settings.excluded.clone();
        excluded.extend(antivirus::defender_excluded_folders());
        let clamav = status.clamav.clone().filter(|_| self.settings.use_clamav);
        // Clean results only count for the scanners that found them.
        let engines = [
            status.defender.is_some().then_some("Defender"),
            clamav.is_some().then_some("ClamAV"),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join("+");
        let skip_clean = self.settings.skip_clean;
        let defender_counts = status.defender.is_some();
        let language = crate::i18n::Language::current();
        let progress = Arc::new(AtomicUsize::new(0));
        let total = Arc::new(AtomicUsize::new(0));
        let (counted, totals) = (progress.clone(), total.clone());
        let cancel = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let stop = cancel.clone();
        let ctx = ctx.clone();
        // Both engines run side by side; each reports when it is done.
        let spawned = std::thread::Builder::new()
            .name("virus-scan".into())
            .spawn(move || {
                let _language = crate::i18n::scope(language);
                let mut clean = match &kind {
                    ScanKind::Files(_) if skip_clean => Some(CleanFiles::load(&engines)),
                    _ => None,
                };
                let mut skipped = 0;
                let kind = match kind {
                    ScanKind::Files(files) => {
                        let at = now();
                        let files: Vec<String> = files
                            .into_iter()
                            // Programs in excluded folders are trusted:
                            // neither scanner checks them.
                            .filter(|f| !antivirus::is_excluded(f, &excluded))
                            .filter(|f| {
                                let fresh = clean.as_ref().is_some_and(|c| c.is_clean(f, at));
                                skipped += usize::from(fresh);
                                !fresh
                            })
                            .collect();
                        // Only Defender's file-by-file scan counts its progress.
                        if defender_counts {
                            totals.store(files.len(), Ordering::Relaxed);
                        }
                        ScanKind::Files(files)
                    }
                    kind => kind,
                };
                let outcomes = match &kind {
                    ScanKind::Files(files) if files.is_empty() => Vec::new(),
                    _ => std::thread::scope(|scope| {
                        let defender = status.defender.as_ref().map(|d| {
                            let (kind, stop, counted) = (&kind, &stop, &counted);
                            scope.spawn(move || {
                                antivirus::scan_with_defender(&d.exe, kind, stop, counted)
                            })
                        });
                        let clam = clamav.as_ref().map(|c| {
                            let (kind, stop, excluded) = (&kind, &stop, &excluded);
                            scope.spawn(move || {
                                antivirus::scan_with_clamav(&c.clamscan, kind, excluded, stop)
                            })
                        });
                        [defender, clam]
                            .into_iter()
                            .flatten()
                            .filter_map(|h| h.join().ok())
                            .collect::<Vec<_>>()
                    }),
                };
                if let (Some(cache), ScanKind::Files(files)) = (&mut clean, &kind) {
                    let at = now();
                    cache.prune(at);
                    for file in antivirus::clean_files(files, &outcomes) {
                        cache.mark_clean(&file, at);
                    }
                    let _ = cache.save();
                }
                let unsigned = programs
                    .into_iter()
                    .take_while(|_| !stop.load(Ordering::Relaxed))
                    .filter_map(|(path, name)| {
                        let why = match wtm_core::signature(&path) {
                            wtm_core::Signature::Signed { .. } => return None,
                            wtm_core::Signature::Unsigned => {
                                crate::i18n::tr("Not signed").to_owned()
                            }
                            wtm_core::Signature::Invalid(why) => why,
                        };
                        Some(Unsigned { path, name, why })
                    })
                    .collect();
                let _ = tx.send(Done {
                    outcomes,
                    unsigned,
                    skipped,
                });
                ctx.request_repaint();
            });
        if spawned.is_ok() {
            self.results = None;
            self.message = None;
            self.running = Some(Running {
                label,
                started: Instant::now(),
                cancel,
                progress,
                total,
                scheduled,
                done: rx,
            });
        } else if scheduled {
            self.report(
                0,
                vec![crate::i18n::tr("The scan could not start").to_owned()],
            );
        }
    }

    fn ignored(&self, d: &Detection) -> bool {
        self.settings
            .ignored
            .iter()
            .any(|(threat, path)| *threat == d.threat && path.eq_ignore_ascii_case(&d.path))
    }

    /// A file or folder dropped on the page becomes the one to scan.
    pub fn dropped(&mut self, path: &std::path::Path) {
        self.folder = path.display().to_string();
    }

    /// `programs`: the file and name of every running program, once each;
    /// `alerts`: the program watch's warnings. True when the user clears
    /// those.
    pub fn show(
        &mut self,
        ui: &mut Ui,
        programs: &[(String, String)],
        alerts: &VecDeque<ProgramAlert>,
    ) -> bool {
        self.poll();
        self.start_pending(ui.ctx());
        if let Some(url) = self.open_url.take() {
            ui.ctx().open_url(egui::OpenUrl::new_tab(url));
        }
        if self.status.is_none() && !self.status_task.busy() {
            self.status_task.start(ui.ctx(), || Ok(antivirus::status()));
        }
        if self.running.is_some() || self.updating.busy() || self.action.busy() {
            ui.ctx().request_repaint_after(Duration::from_secs(1));
        }
        self.weekly_report(ui);
        self.engines(ui);
        ui.add_space(6.0);
        self.scan_controls(ui, programs);
        if let Some((ok, text)) = &self.message {
            ui.add_space(4.0);
            crate::theme::colored(ui, if *ok { GOOD } else { BAD }, text.as_str());
        }
        ui.add_space(6.0);
        self.results(ui);
        ui.add_space(6.0);
        let clear = self.alerts_card(ui, alerts);
        ui.add_space(6.0);
        self.quarantine_card(ui);
        ui.add_space(6.0);
        self.settings_card(ui);
        clear
    }

    /// The last weekly scan's outcome, until the user has seen it.
    fn weekly_report(&mut self, ui: &mut Ui) {
        let Some(report) = self.settings.report.as_mut().filter(|r| !r.seen) else {
            return;
        };
        let when = chrono::Local
            .timestamp_opt(report.at as i64, 0)
            .single()
            .map(|t| t.format("%Y-%m-%d %H:%M").to_string())
            .unwrap_or_default();
        let (color, text) = if report.threats > 0 {
            (
                BAD,
                crate::i18n::format(
                    "The weekly scan on {0} found {1} threats.",
                    &[when, report.threats.to_string()],
                ),
            )
        } else if !report.problems.is_empty() {
            (
                WARN,
                crate::i18n::format(
                    "The weekly scan on {0} could not finish: {1}",
                    &[when, report.problems.join("; ")],
                ),
            )
        } else {
            (
                GOOD,
                crate::i18n::format("The weekly scan on {0} found no threats.", &[when]),
            )
        };
        let mut seen = false;
        let mut again = false;
        crate::theme::card(ui, crate::i18n::tr("Weekly scan"), |ui| {
            crate::theme::colored(ui, color, text.as_str());
            ui.horizontal_wrapped(|ui| {
                if ui.button(crate::i18n::tr("Dismiss")).clicked() {
                    seen = true;
                }
                // The details are gone once Kestrel has restarted.
                if report.threats > 0
                    && self.results.is_none()
                    && self.running.is_none()
                    && ui.button(crate::i18n::tr("Scan again")).clicked()
                {
                    again = true;
                }
            });
        });
        if seen {
            report.seen = true;
        }
        if again {
            report.seen = true;
            self.pending = Some(Pending {
                kind: ScanKind::Quick,
                label: "Quick scan",
                programs: Vec::new(),
                scheduled: false,
            });
        }
        ui.add_space(6.0);
    }

    /// Warnings about programs that started; true when the user clears them.
    fn alerts_card(&mut self, ui: &mut Ui, alerts: &VecDeque<ProgramAlert>) -> bool {
        let watching = self.settings.alert_unsigned || self.settings.alert_suspicious;
        if alerts.is_empty() && !watching {
            return false;
        }
        let mut clear = false;
        let mut act: Option<(String, Action)> = None;
        let title = crate::i18n::format("Program warnings ({0})", &[alerts.len().to_string()]);
        egui::CollapsingHeader::new(title)
            .id_salt("virus_alerts")
            .default_open(!alerts.is_empty())
            .show(ui, |ui| {
                if alerts.is_empty() {
                    ui.weak(crate::i18n::tr(
                        "Nothing so far. Programs that start from now on are checked.",
                    ));
                    return;
                }
                egui::Grid::new("virus_alert_rows")
                    .num_columns(4)
                    .striped(true)
                    .spacing([12.0, 6.0])
                    .show(ui, |ui| {
                        for a in alerts {
                            let when = chrono::Local
                                .timestamp_millis_opt(a.unix_ms as i64)
                                .single()
                                .map(|t| t.format("%m-%d %H:%M").to_string())
                                .unwrap_or_default();
                            ui.weak(when);
                            ui.label(&a.name).on_hover_text(&a.path);
                            crate::theme::colored(
                                ui,
                                if a.suspicious { BAD } else { WARN },
                                a.why.as_str(),
                            );
                            ui.horizontal(|ui| {
                                if ui.button(crate::i18n::tr("Open location")).clicked() {
                                    act = Some((a.path.clone(), Action::Reveal));
                                }
                                if ui.button("VirusTotal").clicked() {
                                    act = Some((a.path.clone(), Action::VirusTotal));
                                }
                                if ui
                                    .add_enabled(
                                        self.running.is_none(),
                                        egui::Button::new(crate::i18n::tr("Scan")),
                                    )
                                    .clicked()
                                {
                                    act = Some((a.path.clone(), Action::Scan(a.name.clone())));
                                }
                            });
                            ui.end_row();
                        }
                    });
                if ui.button(crate::i18n::tr("Clear the list")).clicked() {
                    clear = true;
                }
            });
        if let Some((path, action)) = act {
            match action {
                Action::Scan(name) => self.queue_files("Custom scan", vec![(path, name)]),
                action => self.act_on_file(ui.ctx(), path, action),
            }
        }
        clear
    }

    /// Shows `path` in Explorer or opens its VirusTotal report.
    fn act_on_file(&mut self, ctx: &egui::Context, path: String, action: Action) {
        match action {
            Action::Reveal => {
                let path = antivirus::on_disk(&path);
                if let Err(e) = crate::backend::reveal(std::path::Path::new(path)) {
                    self.message = Some((false, e.to_string()));
                }
            }
            Action::VirusTotal => {
                // A large file takes a while to hash: not on the window's thread.
                let path = antivirus::on_disk(&path).to_owned();
                self.lookup.start(ctx, move || {
                    wtm_sys::filehash::sha256_file(std::path::Path::new(&path))
                        .map(|digest| {
                            crate::backend::virustotal_url(&wtm_sys::filehash::hex(&digest))
                        })
                        .map_err(|e| e.to_string())
                });
            }
            _ => {}
        }
    }

    fn engines(&mut self, ui: &mut Ui) {
        crate::theme::card(ui, crate::i18n::tr("Scanners"), |ui| {
            let status = match &self.status {
                None => {
                    crate::theme::loading(ui, crate::i18n::tr("Looking for virus scanners…"));
                    return;
                }
                Some(Err(e)) => {
                    crate::theme::colored(ui, BAD, e.as_str());
                    return;
                }
                Some(Ok(status)) => status,
            };
            match &status.defender {
                Some(d) => {
                    ui.horizontal_wrapped(|ui| {
                        ui.strong("Microsoft Defender");
                        let age = d.updated.map(|at| now().saturating_sub(at));
                        let stale = age.is_none_or(|a| a > 3 * DAY);
                        crate::theme::colored(
                            ui,
                            if stale { WARN } else { GOOD },
                            match age {
                                Some(a) => crate::i18n::format(
                                    "Signatures {0} (updated {1} ago)",
                                    &[
                                        d.signatures.clone().unwrap_or_else(|| "?".into()),
                                        crate::i18n::duration(Duration::from_secs(a)),
                                    ],
                                ),
                                None => crate::i18n::tr("Signature age unknown").into(),
                            },
                        );
                    });
                    if d.realtime_off {
                        crate::theme::colored(
                            ui,
                            WARN,
                            crate::i18n::tr(
                                "Real-time protection is off or another antivirus is in charge. Scans may not run.",
                            ),
                        );
                    }
                }
                None => {
                    crate::theme::colored(
                        ui,
                        BAD,
                        crate::i18n::tr("Microsoft Defender was not found on this PC."),
                    );
                }
            }
            ui.add_space(4.0);
            match &status.clamav {
                Some(c) => {
                    ui.horizontal_wrapped(|ui| {
                        ui.strong("ClamAV");
                        ui.weak(c.version.as_deref().unwrap_or("?"));
                        ui.checkbox(
                            &mut self.settings.use_clamav,
                            crate::i18n::tr("Use as a second opinion"),
                        );
                    });
                }
                None => {
                    ui.weak(crate::i18n::tr(
                        "ClamAV is not installed. Install it from clamav.net to get a second opinion on every scan.",
                    ));
                }
            }
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                let busy = self.updating.busy();
                if crate::theme::primary_action(
                    ui,
                    !busy && self.running.is_none(),
                    crate::i18n::tr("Update signatures now"),
                )
                .clicked()
                {
                    self.start_update(ui.ctx());
                }
                if busy {
                    crate::theme::loading(ui, crate::i18n::tr("Updating signatures…"));
                }
                if ui.button(crate::i18n::tr("Check again")).clicked() {
                    self.status = None;
                }
            });
        });
    }

    fn scan_controls(&mut self, ui: &mut Ui, programs: &[(String, String)]) {
        crate::theme::card(ui, crate::i18n::tr("Scan"), |ui| {
            if let Some(running) = &self.running {
                ui.horizontal_wrapped(|ui| {
                    crate::theme::loading(
                        ui,
                        &crate::i18n::format(
                            "{0} running for {1}…",
                            &[
                                crate::i18n::tr(running.label).into(),
                                crate::i18n::duration(Duration::from_secs(
                                    running.started.elapsed().as_secs(),
                                )),
                            ],
                        ),
                    );
                    let stopping = running.cancel.load(Ordering::Relaxed);
                    if ui
                        .add_enabled(!stopping, egui::Button::new(crate::i18n::tr("Stop")))
                        .clicked()
                    {
                        running.cancel.store(true, Ordering::Relaxed);
                    }
                });
                let total = running.total.load(Ordering::Relaxed);
                if total > 0 {
                    let done = running.progress.load(Ordering::Relaxed).min(total);
                    ui.add(egui::ProgressBar::new(done as f32 / total as f32).text(
                        crate::i18n::format(
                            "{0} of {1} programs checked",
                            &[done.to_string(), total.to_string()],
                        ),
                    ));
                } else {
                    ui.weak(crate::i18n::tr(
                        "Defender does not report its progress. A full scan can take an hour or more; you can keep using Kestrel meanwhile.",
                    ));
                }
                return;
            }
            let ready =
                matches!(&self.status, Some(Ok(s)) if s.defender.is_some() || s.clamav.is_some());
            ui.horizontal_wrapped(|ui| {
                if crate::theme::primary_action(ui, ready, crate::i18n::tr("Quick scan"))
                    .on_hover_text(crate::i18n::tr(
                        "Memory, startup locations, Downloads, Desktop and Temp. A few minutes.",
                    ))
                    .clicked()
                {
                    self.start_scan(ui.ctx(), ScanKind::Quick, "Quick scan", Vec::new(), false);
                }
                if ui
                    .add_enabled(ready, egui::Button::new(crate::i18n::tr("Full scan")))
                    .on_hover_text(crate::i18n::tr(
                        "Every file on every local drive. Can take hours.",
                    ))
                    .clicked()
                {
                    self.start_scan(ui.ctx(), ScanKind::Full, "Full scan", Vec::new(), false);
                }
                if ui
                    .add_enabled(
                        ready && !programs.is_empty(),
                        egui::Button::new(crate::i18n::format(
                            "Scan running programs ({0})",
                            &[programs.len().to_string()],
                        )),
                    )
                    .on_hover_text(crate::i18n::tr(
                        "Scans the file of every program running now and lists those without a valid signature. A minute or two.",
                    ))
                    .clicked()
                {
                    self.queue_files("Running programs scan", programs.to_vec());
                    self.start_pending(ui.ctx());
                }
            });
            ui.horizontal_wrapped(|ui| {
                let label = ui.label(crate::i18n::tr("Folder or file:"));
                ui.add(
                    egui::TextEdit::singleline(&mut self.folder)
                        .desired_width(320.0)
                        .hint_text(r"C:\Users\you\Downloads"),
                )
                .labelled_by(label.id);
                let path = self.folder.trim().trim_matches('"').to_owned();
                let exists = !path.is_empty() && std::path::Path::new(&path).exists();
                if ui
                    .add_enabled(
                        ready && exists,
                        egui::Button::new(crate::i18n::tr("Scan this")),
                    )
                    .clicked()
                {
                    self.start_scan(
                        ui.ctx(),
                        ScanKind::Folder(path.into()),
                        "Custom scan",
                        Vec::new(),
                        false,
                    );
                }
            });
            ui.weak(crate::i18n::tr(
                "Tip: drop a file or folder on this page to fill in the path.",
            ));
        });
    }

    fn results(&mut self, ui: &mut Ui) {
        let Some(results) = &self.results else {
            return;
        };
        let visible: Vec<Detection> = results
            .outcomes
            .iter()
            .flat_map(|o| o.detections.iter().cloned())
            .filter(|d| !self.ignored(d))
            .collect();
        let ignored = results
            .outcomes
            .iter()
            .flat_map(|o| &o.detections)
            .filter(|d| self.ignored(d))
            .count();
        let title = crate::i18n::format(
            "{0} results ({1})",
            &[
                crate::i18n::tr(results.label).into(),
                crate::i18n::duration(Duration::from_secs(results.took.as_secs())),
            ],
        );
        let defender_exe = match &self.status {
            Some(Ok(s)) => s.defender.as_ref().map(|d| d.exe.clone()),
            _ => None,
        };
        let mut act: Option<(Detection, Action)> = None;
        crate::theme::card(ui, &title, |ui| {
            for outcome in &results.outcomes {
                match &outcome.error {
                    Some(e) => {
                        crate::theme::colored(
                            ui,
                            WARN,
                            crate::i18n::format(
                                "{0} could not finish: {1}",
                                &[outcome.engine.name().into(), e.clone()],
                            ),
                        );
                    }
                    None if outcome.detections.is_empty() => {
                        crate::theme::colored(
                            ui,
                            GOOD,
                            crate::i18n::format(
                                "{0}: no threats found",
                                &[outcome.engine.name().into()],
                            ),
                        );
                    }
                    None => {
                        crate::theme::colored(
                            ui,
                            BAD,
                            crate::i18n::format(
                                "{0}: {1} threats found",
                                &[
                                    outcome.engine.name().into(),
                                    outcome.detections.len().to_string(),
                                ],
                            ),
                        );
                    }
                }
            }
            if results.skipped > 0 {
                ui.weak(crate::i18n::format(
                    "{0} unchanged programs that scanned clean in the last week were skipped",
                    &[results.skipped.to_string()],
                ));
            }
            if ignored > 0 {
                ui.weak(crate::i18n::format(
                    "{0} ignored findings are hidden",
                    &[ignored.to_string()],
                ));
            }
            if visible.is_empty() {
                return;
            }
            ui.add_space(4.0);
            egui::Grid::new("virus_results")
                .num_columns(4)
                .striped(true)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.strong(crate::i18n::tr("Threat"));
                    ui.strong(crate::i18n::tr("Found by"));
                    ui.strong(crate::i18n::tr("Location"));
                    ui.strong("");
                    ui.end_row();
                    for d in &visible {
                        crate::theme::colored(ui, BAD, d.threat.as_str());
                        ui.label(d.engine.name());
                        ui.add(
                            egui::Label::new(RichText::new(&d.path).monospace().size(11.5))
                                .truncate(),
                        )
                        .on_hover_text(&d.path);
                        let handled = results
                            .handled
                            .iter()
                            .find(|(h, _)| h == d)
                            .map(|(_, what)| what.clone());
                        ui.horizontal(|ui| {
                            if let Some(what) = handled {
                                ui.weak(what);
                                return;
                            }
                            let file = d.kind == "file";
                            // Defender cleans up its non-file finds (startup
                            // entries, registry keys) from Windows Security.
                            let quarantine = file
                                && match d.engine {
                                    Engine::Defender => defender_exe.is_some(),
                                    Engine::ClamAv => true,
                                };
                            if !file
                                && d.engine == Engine::Defender
                                && ui
                                    .button(crate::i18n::tr("Windows Security"))
                                    .on_hover_text(crate::i18n::tr(
                                        "Opens Protection history, where Defender can remove it",
                                    ))
                                    .clicked()
                            {
                                ui.ctx().open_url(egui::OpenUrl::new_tab(
                                    "windowsdefender://threat/",
                                ));
                            }
                            if ui
                                .add_enabled(
                                    quarantine && !self.action.busy(),
                                    egui::Button::new(
                                        RichText::new(crate::i18n::tr("Quarantine"))
                                            .color(crate::theme::text_color(ui, BAD)),
                                    ),
                                )
                                .on_hover_text(match d.engine {
                                    Engine::Defender => crate::i18n::tr(
                                        "Defender quarantines or removes it, as its settings say",
                                    ),
                                    Engine::ClamAv => crate::i18n::tr(
                                        "Moves it into Kestrel's quarantine, where it cannot run",
                                    ),
                                })
                                .clicked()
                            {
                                act = Some((d.clone(), Action::Quarantine));
                            }
                            if ui.button(crate::i18n::tr("Ignore")).clicked() {
                                act = Some((d.clone(), Action::Ignore));
                            }
                            if file && ui.button(crate::i18n::tr("Open location")).clicked() {
                                act = Some((d.clone(), Action::Reveal));
                            }
                            if file
                                && ui
                                    .button("VirusTotal")
                                    .on_hover_text(crate::i18n::tr(
                                        "Opens its VirusTotal report in your browser. Only the file's hash is sent.",
                                    ))
                                    .clicked()
                            {
                                act = Some((d.clone(), Action::VirusTotal));
                            }
                        });
                        ui.end_row();
                    }
                });
        });
        if !results.unsigned.is_empty() {
            ui.add_space(6.0);
            let title = crate::i18n::format(
                "Programs without a valid signature ({0})",
                &[results.unsigned.len().to_string()],
            );
            crate::theme::card(ui, &title, |ui| {
                ui.weak(crate::i18n::tr(
                    "Many safe programs are not signed, so this is not a verdict. Check any you do not recognise on VirusTotal.",
                ));
                egui::Grid::new("virus_unsigned")
                    .num_columns(4)
                    .striped(true)
                    .spacing([12.0, 6.0])
                    .show(ui, |ui| {
                        for u in &results.unsigned {
                            ui.label(&u.name);
                            crate::theme::colored(ui, WARN, u.why.as_str());
                            ui.add(
                                egui::Label::new(RichText::new(&u.path).monospace().size(11.5))
                                    .truncate(),
                            )
                            .on_hover_text(&u.path);
                            ui.horizontal(|ui| {
                                let file = Detection {
                                    engine: Engine::Defender,
                                    threat: String::new(),
                                    kind: "file".into(),
                                    path: u.path.clone(),
                                };
                                if ui.button(crate::i18n::tr("Open location")).clicked() {
                                    act = Some((file.clone(), Action::Reveal));
                                }
                                if ui.button("VirusTotal").clicked() {
                                    act = Some((file, Action::VirusTotal));
                                }
                            });
                            ui.end_row();
                        }
                    });
            });
        }
        let Some((d, action)) = act else {
            return;
        };
        match action {
            Action::Ignore => self.settings.ignored.push((d.threat, d.path)),
            Action::Reveal | Action::VirusTotal => self.act_on_file(ui.ctx(), d.path, action),
            Action::Scan(_) => {}
            Action::Quarantine => {
                let exe = defender_exe;
                let language = crate::i18n::Language::current();
                self.action.start(ui.ctx(), move || {
                    let _language = crate::i18n::scope(language);
                    let result = match d.engine {
                        Engine::Defender => exe
                            .ok_or_else(|| "Defender not found".to_owned())
                            .and_then(|exe| antivirus::defender_remediate(&exe, &d.path))
                            .map(|()| crate::i18n::tr("Removed by Defender").to_owned()),
                        Engine::ClamAv => antivirus::quarantine(&d.path, &d.threat)
                            .map(|_| crate::i18n::tr("Quarantined").to_owned()),
                    };
                    let what =
                        result.unwrap_or_else(|e| crate::i18n::format("Not removed: {0}", &[e]));
                    Ok((d, what))
                });
            }
        }
    }

    fn quarantine_card(&mut self, ui: &mut Ui) {
        let header = egui::CollapsingHeader::new(crate::i18n::tr("Kestrel quarantine"))
            .id_salt("virus_quarantine")
            .show(ui, |ui| {
                ui.weak(crate::i18n::tr(
                    "Files only ClamAV flagged are kept here. Defender's quarantine is in Windows Security > Protection history.",
                ));
                let Some(items) = &self.quarantine else {
                    crate::theme::loading(ui, crate::i18n::tr("Reading the quarantine…"));
                    return;
                };
                if items.is_empty() {
                    ui.weak(crate::i18n::tr("Nothing is quarantined."));
                    return;
                }
                let mut chosen: Option<(Quarantined, bool)> = None;
                egui::Grid::new("virus_quarantine_items")
                    .num_columns(3)
                    .striped(true)
                    .spacing([12.0, 6.0])
                    .show(ui, |ui| {
                        for item in items {
                            ui.label(&item.threat);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&item.original).monospace().size(11.5),
                                )
                                .truncate(),
                            );
                            ui.horizontal(|ui| {
                                let free = !self.quarantine_action.busy();
                                if ui
                                    .add_enabled(free, egui::Button::new(crate::i18n::tr("Restore")))
                                    .clicked()
                                {
                                    chosen = Some((item.clone(), true));
                                }
                                if ui
                                    .add_enabled(
                                        free,
                                        egui::Button::new(
                                            RichText::new(crate::i18n::tr("Delete"))
                                                .color(crate::theme::text_color(ui, BAD)),
                                        ),
                                    )
                                    .clicked()
                                {
                                    chosen = Some((item.clone(), false));
                                }
                            });
                            ui.end_row();
                        }
                    });
                if let Some((item, restore)) = chosen {
                    let language = crate::i18n::Language::current();
                    self.quarantine_action.start(ui.ctx(), move || {
                        let _language = crate::i18n::scope(language);
                        if restore {
                            antivirus::restore(&item)
                                .map(|()| crate::i18n::tr("Restored to its original location").to_owned())
                        } else {
                            antivirus::delete_quarantined(&item)
                                .map(|()| crate::i18n::tr("Deleted").to_owned())
                        }
                    });
                }
            });
        if header.body_returned.is_some()
            && self.quarantine.is_none()
            && !self.quarantine_task.busy()
        {
            self.quarantine_task
                .start(ui.ctx(), || Ok(antivirus::quarantined()));
        }
    }

    fn settings_card(&mut self, ui: &mut Ui) {
        egui::CollapsingHeader::new(crate::i18n::tr("Scan settings"))
            .id_salt("virus_settings")
            .show(ui, |ui| {
                ui.checkbox(
                    &mut self.settings.daily_updates,
                    crate::i18n::tr("Update signatures once a day while Kestrel runs"),
                )
                .on_hover_text(crate::i18n::tr(
                    "Defender updates from Microsoft and ClamAV from its official mirror. This is the only thing on this page that uses the internet.",
                ));
                ui.add_space(4.0);
                ui.strong(crate::i18n::tr("Weekly scan"));
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .checkbox(
                            &mut self.settings.weekly,
                            crate::i18n::tr("Run a quick scan every week on"),
                        )
                        .changed()
                        && self.settings.weekly
                    {
                        // The first one runs at the next slot, not now.
                        self.settings.weekly_last = now();
                    }
                    let day = &mut self.settings.weekly_day;
                    egui::ComboBox::from_id_salt("virus_weekly_day")
                        .selected_text(crate::i18n::tr(WEEKDAYS[usize::from((*day).min(6))]))
                        .show_ui(ui, |ui| {
                            for (i, name) in WEEKDAYS.into_iter().enumerate() {
                                ui.selectable_value(day, i as u8, crate::i18n::tr(name));
                            }
                        });
                    ui.label(crate::i18n::tr("at"));
                    ui.add(
                        egui::DragValue::new(&mut self.settings.weekly_hour)
                            .range(0..=23)
                            .custom_formatter(|h, _| format!("{h:02}:00")),
                    );
                });
                ui.weak(crate::i18n::tr(
                    "Kestrel must be running, in the tray is enough. A scan it missed runs the next time it starts.",
                ));
                ui.add_space(4.0);
                ui.strong(crate::i18n::tr("Faster repeat scans"));
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(
                        &mut self.settings.skip_clean,
                        crate::i18n::tr(
                            "Skip unchanged programs that scanned clean in the last week",
                        ),
                    )
                    .on_hover_text(crate::i18n::tr(
                        "Applies to scanning running and startup programs. A program is scanned again as soon as its file changes.",
                    ));
                    if ui.button(crate::i18n::tr("Forget clean results")).clicked() {
                        if let Some(path) = CleanFiles::location() {
                            let _ = std::fs::remove_file(path);
                        }
                        self.message = Some((
                            true,
                            crate::i18n::tr("The next scan checks every program again.").into(),
                        ));
                    }
                });
                ui.add_space(4.0);
                ui.strong(crate::i18n::tr("Warnings when programs start"));
                ui.checkbox(
                    &mut self.settings.alert_suspicious,
                    crate::i18n::tr(
                        "Warn about suspicious programs: unsigned ones from Temp, Downloads or AppData, broken signatures, fake Windows names",
                    ),
                );
                ui.checkbox(
                    &mut self.settings.alert_unsigned,
                    crate::i18n::tr("Warn about every program without a valid signature"),
                );
                ui.weak(crate::i18n::tr(
                    "Each program is reported once while Kestrel runs, with at most three notifications a minute (the tray's Notifications switch turns them off). Programs in the folders below are trusted.",
                ));
                ui.add_space(4.0);
                ui.strong(crate::i18n::tr("Trusted folders"));
                ui.weak(crate::i18n::tr(
                    "Skipped by ClamAV, by scans of running and startup programs, and by the warnings above. Defender's own exclusions count too.",
                ));
                let mut remove = None;
                for (i, folder) in self.settings.excluded.iter().enumerate() {
                    ui.horizontal(|ui| {
                        ui.monospace(folder);
                        if ui.small_button(crate::i18n::tr("Remove")).clicked() {
                            remove = Some(i);
                        }
                    });
                }
                if let Some(i) = remove {
                    self.settings.excluded.remove(i);
                }
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.new_exclusion)
                            .desired_width(320.0)
                            .hint_text(r"D:\Games\Tools"),
                    );
                    let folder = self.new_exclusion.trim().trim_matches('"').to_owned();
                    if ui
                        .add_enabled(!folder.is_empty(), egui::Button::new(crate::i18n::tr("Add")))
                        .clicked()
                    {
                        self.settings.excluded.push(folder);
                        self.new_exclusion.clear();
                    }
                });
                if !self.settings.ignored.is_empty() {
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.weak(crate::i18n::format(
                            "{0} findings are ignored",
                            &[self.settings.ignored.len().to_string()],
                        ));
                        if ui.button(crate::i18n::tr("Show them again")).clicked() {
                            self.settings.ignored.clear();
                        }
                    });
                }
            });
    }
}

enum Action {
    Quarantine,
    Ignore,
    Reveal,
    VirusTotal,
    /// Scan this program's file (its name).
    Scan(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignored_findings_match_threat_and_path_case_insensitively() {
        let mut view = View::default();
        view.settings
            .ignored
            .push(("Win.Test".into(), r"C:\Tools\x.exe".into()));
        let d = |threat: &str, path: &str| Detection {
            engine: Engine::ClamAv,
            threat: threat.into(),
            kind: "file".into(),
            path: path.into(),
        };
        assert!(view.ignored(&d("Win.Test", r"c:\tools\X.EXE")));
        assert!(!view.ignored(&d("Win.Other", r"C:\Tools\x.exe")));
    }

    #[test]
    fn the_weekly_slot_is_the_last_one_that_began() {
        use chrono::Utc;
        let at = |d: u32, h: u32| Utc.with_ymd_and_hms(2026, 12, d, h, 0, 0).unwrap();
        // Wednesday 9 December 2026, 10:00.
        let now = at(9, 10);
        assert_eq!(last_slot(&now, 0, 12), Some(at(7, 12).timestamp()));
        // Later today: last week's.
        assert_eq!(last_slot(&now, 2, 12), Some(at(2, 12).timestamp()));
        // Right now counts.
        assert_eq!(last_slot(&now, 2, 10), Some(now.timestamp()));
        assert!(weekly_due(&now, 0, 12, 0));
        assert!(!weekly_due(&now, 0, 12, at(7, 12).timestamp() as u64));
        // A slot missed while Kestrel was not running is caught up on.
        assert!(weekly_due(&now, 0, 12, at(7, 11).timestamp() as u64));
    }

    #[test]
    fn the_program_watch_hears_of_each_change_once() {
        let ctx = egui::Context::default();
        let mut view = View::default();
        assert_eq!(view.background(&ctx), Some(WatchSettings::default()));
        assert_eq!(view.background(&ctx), None);
        view.settings.alert_suspicious = true;
        let sent = view.background(&ctx).unwrap();
        assert!(sent.suspicious && !sent.unsigned);
        assert_eq!(view.background(&ctx), None);
    }

    #[test]
    fn the_weekly_scan_waits_for_its_first_slot() {
        let mut settings = Settings::default();
        assert!(!settings.weekly);
        settings.weekly = true;
        settings.weekly_last = now();
        let local = chrono::Local::now();
        assert!(!weekly_due(
            &local,
            settings.weekly_day,
            settings.weekly_hour,
            settings.weekly_last
        ));
    }

    #[test]
    fn the_daily_update_is_off_until_turned_on() {
        assert!(!Settings::default().daily_updates);
        let mut view = View::default();
        view.background(&egui::Context::default());
        assert!(!view.updating.busy());
    }
}
