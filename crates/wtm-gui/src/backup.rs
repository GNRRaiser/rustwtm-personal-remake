//! Settings backup: Kestrel's window settings (layout, columns, virus scan
//! settings and exclusions, alerts…) and, when this window can read it, the
//! service's configuration (limits, rules), in one JSON file the user can
//! keep or carry to another PC.

use std::path::PathBuf;

use eframe::egui::{self, Ui};

use crate::background::Task;
use crate::theme::{BAD, GOOD};

/// Backups larger than this are not Kestrel's.
const MAX_BYTES: u64 = 16 << 20;
const FORMAT: u32 = 1;

/// The file's contents.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Backup {
    /// Marks the file as a Kestrel backup, and its format.
    pub kestrel_backup: u32,
    /// When it was made, local time, for people reading the file.
    #[serde(default)]
    pub saved: String,
    /// The window's settings, as Kestrel saves them.
    pub settings: serde_json::Value,
    /// The service's `config.toml`, when it was readable.
    #[serde(default)]
    pub service_config: Option<String>,
}

impl Backup {
    pub fn new(settings: serde_json::Value, service_config: Option<String>) -> Self {
        Self {
            kestrel_backup: FORMAT,
            saved: chrono::Local::now().format("%Y-%m-%d %H:%M").to_string(),
            settings,
            service_config,
        }
    }

    pub fn to_json(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self).map_err(|e| e.to_string())
    }

    /// Reads a backup, refusing files that are not one.
    pub fn from_json(text: &str) -> Result<Self, String> {
        let backup: Self = serde_json::from_str(text).map_err(|_| not_a_backup())?;
        if backup.kestrel_backup != FORMAT || !backup.settings.is_object() {
            return Err(not_a_backup());
        }
        Ok(backup)
    }
}

fn not_a_backup() -> String {
    crate::i18n::tr("This file is not a Kestrel settings backup.").to_owned()
}

/// What the user chose to restore.
pub struct Restore {
    pub settings: serde_json::Value,
    /// The service's configuration, when the user also chose that.
    pub service_config: Option<String>,
}

fn file_types() -> [wtm_sys::file_dialog::FileType<'static>; 1] {
    [wtm_sys::file_dialog::FileType {
        name: crate::i18n::tr("Kestrel settings backup"),
        pattern: "*.json",
    }]
}

#[derive(Default)]
pub struct View {
    export: Task<Option<PathBuf>>,
    import: Task<Option<Backup>>,
    /// A backup read and waiting for the user's yes, and whether the
    /// service's configuration goes back too.
    confirm: Option<(Backup, bool)>,
    message: Option<(bool, String)>,
}

impl View {
    /// The Backup settings group. `settings` makes the window's settings
    /// when the user exports; `service_config` is the service's text, when
    /// read. `owner`: the window the file dialogs belong to.
    pub fn show(
        &mut self,
        ui: &mut Ui,
        settings: impl FnOnce() -> Result<serde_json::Value, String>,
        service_config: Option<&str>,
        owner: isize,
    ) -> Option<Restore> {
        self.poll();
        crate::theme::option_group(ui, crate::i18n::tr("Backup"));
        ui.weak(crate::i18n::tr(
            "Saves the window's settings (layout, columns, alerts, virus scan settings and trusted folders) and the service's limits and rules to one file, to keep or to use on another PC.",
        ));
        let mut export = false;
        ui.horizontal_wrapped(|ui| {
            let busy = self.export.busy() || self.import.busy();
            export = ui
                .add_enabled(
                    !busy,
                    egui::Button::new(crate::i18n::tr("Export settings…")),
                )
                .clicked();
            if ui
                .add_enabled(
                    !busy,
                    egui::Button::new(crate::i18n::tr("Import settings…")),
                )
                .clicked()
            {
                let language = crate::i18n::Language::current();
                self.import.start(ui.ctx(), move || {
                    let _language = crate::i18n::scope(language);
                    let Some(path) = wtm_sys::file_dialog::open_file(
                        owner,
                        crate::i18n::tr("Import Kestrel settings"),
                        &file_types(),
                    )
                    .map_err(|e| e.to_string())?
                    else {
                        return Ok(None);
                    };
                    let size = std::fs::metadata(&path).map_err(|e| e.to_string())?.len();
                    if size > MAX_BYTES {
                        return Err(not_a_backup());
                    }
                    let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
                    Backup::from_json(&text).map(Some)
                });
            }
        });
        if export {
            match settings()
                .and_then(|s| Backup::new(s, service_config.map(str::to_owned)).to_json())
            {
                Ok(json) => {
                    let language = crate::i18n::Language::current();
                    let name = format!(
                        "Kestrel-settings-{}.json",
                        chrono::Local::now().format("%Y%m%d")
                    );
                    self.export.start(ui.ctx(), move || {
                        let _language = crate::i18n::scope(language);
                        let path = wtm_sys::file_dialog::save_as(
                            owner,
                            crate::i18n::tr("Export Kestrel settings"),
                            &name,
                            "json",
                            &file_types(),
                        )
                        .map_err(|e| e.to_string())?;
                        if let Some(path) = &path {
                            std::fs::write(path, json).map_err(|e| e.to_string())?;
                        }
                        Ok(path)
                    });
                }
                Err(e) => self.message = Some((false, e)),
            }
        }
        if let Some((ok, text)) = &self.message {
            crate::theme::colored(ui, if *ok { GOOD } else { BAD }, text.as_str());
        }
        self.ask(ui)
    }

    /// Shows why a backup could not be used.
    pub fn failed(&mut self, why: String) {
        self.message = Some((false, why));
    }

    fn poll(&mut self) {
        if let Some(result) = self.export.poll() {
            self.message = match result {
                Ok(Some(path)) => Some((
                    true,
                    crate::i18n::format("Saved to {0}", &[path.display().to_string()]),
                )),
                Ok(None) => None,
                Err(e) => Some((false, e)),
            };
        }
        if let Some(result) = self.import.poll() {
            match result {
                Ok(Some(backup)) => {
                    self.message = None;
                    let with_service = backup.service_config.is_some();
                    self.confirm = Some((backup, with_service));
                }
                Ok(None) => {}
                Err(e) => self.message = Some((false, e)),
            }
        }
    }

    /// Asks before anything is replaced.
    fn ask(&mut self, ui: &mut Ui) -> Option<Restore> {
        let (backup, with_service) = self.confirm.as_mut()?;
        let mut answer = None;
        let modal = egui::Modal::new(egui::Id::unique("confirm_restore_backup"))
            .frame(crate::theme::dialog_frame(ui.ctx()))
            .show(ui.ctx(), |ui| {
                ui.heading(crate::i18n::tr("Import settings?"));
                ui.label(crate::i18n::format(
                    "Replaces this window's settings with the backup made on {0}.",
                    std::slice::from_ref(&backup.saved),
                ));
                if backup.service_config.is_some() {
                    ui.checkbox(
                        with_service,
                        crate::i18n::tr(
                            "Also restore the service's limits and rules (needs the service and administrator rights)",
                        ),
                    );
                }
                ui.horizontal(|ui| {
                    if ui.button(crate::i18n::tr("Import")).clicked() {
                        answer = Some(true);
                    }
                    if ui.button(crate::i18n::tr("Cancel")).clicked() {
                        answer = Some(false);
                    }
                });
            });
        if modal.should_close() && answer.is_none() {
            answer = Some(false);
        }
        let yes = answer?;
        let (backup, with_service) = self.confirm.take()?;
        if !yes {
            return None;
        }
        self.message = Some((true, crate::i18n::tr("Settings imported.").to_owned()));
        Some(Restore {
            settings: backup.settings,
            service_config: backup.service_config.filter(|_| with_service),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_backup_reads_back_and_other_files_are_refused() {
        let settings = serde_json::json!({ "tab": "Processes" });
        let backup = Backup::new(settings.clone(), Some("dry_run = true\n".into()));
        let read = Backup::from_json(&backup.to_json().unwrap()).unwrap();
        assert_eq!(read, backup);
        assert_eq!(read.settings, settings);
        for other in [
            "",
            "not json",
            "{}",
            r#"{"kestrel_backup": 2, "settings": {}}"#,
            r#"{"kestrel_backup": 1, "settings": 5}"#,
        ] {
            assert!(Backup::from_json(other).is_err(), "{other}");
        }
        let minimal = Backup::from_json(r#"{"kestrel_backup": 1, "settings": {}}"#).unwrap();
        assert_eq!(minimal.service_config, None);
    }
}
