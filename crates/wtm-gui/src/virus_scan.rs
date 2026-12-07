//! The Virus scan page: Microsoft Defender and, when installed, ClamAV scan
//! on demand. Threats are listed first; the user decides what happens.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use eframe::egui::{self, RichText, Ui};
use wtm_core::antivirus::{self, Detection, Engine, Outcome, Quarantined, ScanKind, Status};

use crate::background::Task;
use crate::theme::{BAD, GOOD, WARN};

/// Signatures older than this are flagged, and the daily update runs.
const DAY: u64 = 24 * 60 * 60;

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
    /// Folders ClamAV skips (Defender keeps its own exclusions).
    pub excluded: Vec<String>,
    /// Findings the user said to ignore: (threat, path).
    pub ignored: Vec<(String, String)>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            use_clamav: true,
            daily_updates: false,
            last_update: 0,
            excluded: Vec::new(),
            ignored: Vec::new(),
        }
    }
}

struct Running {
    label: &'static str,
    started: Instant,
    cancel: Arc<AtomicBool>,
    /// Files done, out of how many, when the scan goes file by file.
    progress: Arc<AtomicUsize>,
    total: usize,
    done: Receiver<(Vec<Outcome>, Vec<Unsigned>)>,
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
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl View {
    /// Runs the daily signature update when it is due. Called every frame,
    /// whatever page shows.
    pub fn background(&mut self, ctx: &egui::Context) {
        self.poll();
        if self.settings.daily_updates
            && now().saturating_sub(self.settings.last_update) >= DAY
            && !self.updating.busy()
            && self.running.is_none()
        {
            self.start_update(ctx);
        }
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
            && let Ok((outcomes, unsigned)) = running.done.try_recv()
        {
            self.results = Some(Results {
                label: running.label,
                took: running.started.elapsed(),
                outcomes,
                unsigned,
                handled: Vec::new(),
            });
            self.running = None;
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

    /// Starts a scan; `programs` (path, name) are the running programs, whose
    /// signatures are checked too when `kind` scans them.
    fn start_scan(
        &mut self,
        ctx: &egui::Context,
        kind: ScanKind,
        label: &'static str,
        programs: Vec<(String, String)>,
    ) {
        let Some(Ok(status)) = self.status.clone() else {
            return;
        };
        let mut excluded = self.settings.excluded.clone();
        excluded.extend(antivirus::defender_excluded_folders());
        // Programs in excluded folders are trusted: neither engine checks them.
        let kind = match kind {
            ScanKind::Files(files) => ScanKind::Files(
                files
                    .into_iter()
                    .filter(|f| !antivirus::is_excluded(f, &excluded))
                    .collect(),
            ),
            kind => kind,
        };
        // Only Defender's file-by-file scan counts its progress.
        let total = match &kind {
            ScanKind::Files(files) if status.defender.is_some() => files.len(),
            _ => 0,
        };
        let language = crate::i18n::Language::current();
        let progress = Arc::new(AtomicUsize::new(0));
        let counted = progress.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let stop = cancel.clone();
        let clamav = status.clamav.clone().filter(|_| self.settings.use_clamav);
        let ctx = ctx.clone();
        // Both engines run side by side; each reports when it is done.
        let spawned = std::thread::Builder::new()
            .name("virus-scan".into())
            .spawn(move || {
                let _language = crate::i18n::scope(language);
                let outcomes = std::thread::scope(|scope| {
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
                });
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
                let _ = tx.send((outcomes, unsigned));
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
                done: rx,
            });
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

    /// `programs`: the file and name of every running program, once each.
    pub fn show(&mut self, ui: &mut Ui, programs: &[(String, String)]) {
        self.poll();
        if let Some(url) = self.open_url.take() {
            ui.ctx().open_url(egui::OpenUrl::new_tab(url));
        }
        if self.status.is_none() && !self.status_task.busy() {
            self.status_task.start(ui.ctx(), || Ok(antivirus::status()));
        }
        if self.running.is_some() || self.updating.busy() || self.action.busy() {
            ui.ctx().request_repaint_after(Duration::from_secs(1));
        }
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
        self.quarantine_card(ui);
        ui.add_space(6.0);
        self.settings_card(ui);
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
                if running.total > 0 {
                    let done = running.progress.load(Ordering::Relaxed).min(running.total);
                    ui.add(
                        egui::ProgressBar::new(done as f32 / running.total as f32).text(
                            crate::i18n::format(
                                "{0} of {1} programs checked",
                                &[done.to_string(), running.total.to_string()],
                            ),
                        ),
                    );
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
                    self.start_scan(ui.ctx(), ScanKind::Quick, "Quick scan", Vec::new());
                }
                if ui
                    .add_enabled(ready, egui::Button::new(crate::i18n::tr("Full scan")))
                    .on_hover_text(crate::i18n::tr(
                        "Every file on every local drive. Can take hours.",
                    ))
                    .clicked()
                {
                    self.start_scan(ui.ctx(), ScanKind::Full, "Full scan", Vec::new());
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
                    let files = programs.iter().map(|(path, _)| path.clone()).collect();
                    self.start_scan(
                        ui.ctx(),
                        ScanKind::Files(files),
                        "Running programs scan",
                        programs.to_vec(),
                    );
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
                "Running programs without a valid signature ({0})",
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
            Action::Reveal => {
                let path = antivirus::on_disk(&d.path);
                if let Err(e) = crate::backend::reveal(std::path::Path::new(path)) {
                    self.message = Some((false, e.to_string()));
                }
            }
            Action::VirusTotal => {
                // A large file takes a while to hash: not on the window's thread.
                let path = antivirus::on_disk(&d.path).to_owned();
                self.lookup.start(ui.ctx(), move || {
                    wtm_sys::filehash::sha256_file(std::path::Path::new(&path))
                        .map(|digest| {
                            crate::backend::virustotal_url(&wtm_sys::filehash::hex(&digest))
                        })
                        .map_err(|e| e.to_string())
                });
            }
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
                ui.strong(crate::i18n::tr("Folders ClamAV skips"));
                ui.weak(crate::i18n::tr(
                    "Defender's own exclusions apply to both scanners. Add folders here that only ClamAV should skip.",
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
    fn the_daily_update_is_off_until_turned_on() {
        assert!(!Settings::default().daily_updates);
        let mut view = View::default();
        view.background(&egui::Context::default());
        assert!(!view.updating.busy());
    }
}
