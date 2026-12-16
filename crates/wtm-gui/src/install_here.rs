//! "Install on this PC": one kestrel.exe that carries the service and the
//! command line program (built in by `build.rs`) puts all of Kestrel in
//! `C:\Program Files\Kestrel`, installs and starts the service and makes
//! Ctrl+Shift+Esc open Kestrel. Run again from a newer copy, it updates
//! that installation.
//!
//! The window starts this program again through the UAC prompt with
//! [`ARG`]; that copy does the work and reports to a file the window reads.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use eframe::egui::{self, Ui};

mod embedded {
    include!(concat!(env!("OUT_DIR"), "/embedded.rs"));
}

/// Starts the administrator copy that installs: `--install-here <report>`.
pub const ARG: &str = "--install-here";
/// `--keep <pid>`: the installed Kestrel that asked for an update, which
/// stays open until the update is in place.
pub const KEEP_ARG: &str = "--keep";
/// Run by the installation from its own folder: Ctrl+Shift+Esc opens it.
pub const REGISTER_ARG: &str = "--register-task-manager";

const SERVICE: &str = "kestrel-service.exe";
const CLI: &str = "kestrel-cli.exe";
const GUI: &str = "kestrel.exe";
/// Longest the whole installation may take, UAC prompt included.
const TIMEOUT: Duration = Duration::from_secs(300);

/// `C:\Program Files\Kestrel`, wherever Program Files is.
pub fn install_dir() -> PathBuf {
    std::env::var_os("ProgramFiles")
        .map_or_else(|| PathBuf::from(r"C:\Program Files"), PathBuf::from)
        .join("Kestrel")
}

/// Whether this program runs from the installation.
pub fn installed_here() -> bool {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_owned))
        .is_some_and(|dir| same_dir(&dir, &install_dir()))
}

fn same_dir(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| {
        p.to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_lowercase()
    };
    norm(a) == norm(b)
}

/// The service and command line programs: built in, or beside this one.
fn companion(name: &str, built_in: Option<&'static [u8]>) -> Result<Vec<u8>, String> {
    if let Some(bytes) = built_in {
        return Ok(bytes.to_vec());
    }
    let beside = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .with_file_name(name);
    std::fs::read(&beside).map_err(|_| {
        crate::i18n::format(
            "{0} is neither built into this program nor beside it.",
            &[name.to_owned()],
        )
    })
}

/// Whether this copy can install: it carries the other programs or has
/// them beside it.
pub fn available() -> bool {
    let beside = |name| {
        std::env::current_exe()
            .map(|exe| exe.with_file_name(name).is_file())
            .unwrap_or(false)
    };
    (embedded::SERVICE.is_some() || beside(SERVICE)) && (embedded::CLI.is_some() || beside(CLI))
}

/// Whether the other programs are built into this one.
pub fn single_file() -> bool {
    embedded::SERVICE.is_some() && embedded::CLI.is_some()
}

/// The administrator copy's work. Writes "ok" or what failed to `report`
/// and returns the process exit code.
pub fn run(report: &Path, keep: Option<u32>) -> i32 {
    let result = install(keep);
    let text = match &result {
        Ok(()) => "ok".to_owned(),
        Err(e) => e.clone(),
    };
    let _ = std::fs::write(report, text);
    i32::from(result.is_err())
}

fn install(keep: Option<u32>) -> Result<(), String> {
    if !wtm_core::launch::is_elevated() {
        return Err(crate::i18n::tr("Installing needs administrator rights.").to_owned());
    }
    let dir = install_dir();
    let files = [
        (
            GUI,
            std::fs::read(std::env::current_exe().map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?,
        ),
        (SERVICE, companion(SERVICE, embedded::SERVICE)?),
        (CLI, companion(CLI, embedded::CLI)?),
    ];
    // Everything that holds the files being replaced stops first.
    stop_service()?;
    close_installed_windows(&dir, keep);
    remove_old_copies(&dir);
    // Only administrators may change what the service (SYSTEM) runs: the
    // service program makes (or secures) the folder, run from outside it
    // since securing may move a folder others could change aside.
    let helper = std::env::temp_dir().join(format!("kestrel-setup-{}.exe", std::process::id()));
    std::fs::write(&helper, &files[1].1).map_err(|e| format!("{}: {e}", helper.display()))?;
    let prepared = command(&helper, &["prepare-install-dir", &dir.to_string_lossy()]);
    let _ = std::fs::remove_file(&helper);
    prepared?;
    for (name, bytes) in &files {
        let target = dir.join(name);
        let temporary = dir.join(format!("{name}.new"));
        std::fs::write(&temporary, bytes).map_err(|e| format!("{}: {e}", temporary.display()))?;
        replace(&temporary, &target).inspect_err(|_| {
            let _ = std::fs::remove_file(&temporary);
        })?;
    }
    let service = dir.join(SERVICE);
    if matches!(
        wtm_sys::services::presence(wtm_ipc::SERVICE_NAME),
        wtm_sys::services::Presence::Missing
    ) {
        command(&service, &["install"])?;
    }
    command(&service, &["start"])?;
    command(&dir.join(GUI), &[REGISTER_ARG])?;
    Ok(())
}

/// Puts `new` in place of `target`. A program still running (the Kestrel
/// that asked for the update) cannot be overwritten, but it can be renamed:
/// it moves aside to `<name>.old` and is removed by the next installation.
fn replace(new: &Path, target: &Path) -> Result<(), String> {
    if std::fs::rename(new, target).is_ok() {
        return Ok(());
    }
    let mut aside = target.as_os_str().to_owned();
    aside.push(format!(".{}.old", std::process::id()));
    let aside = PathBuf::from(aside);
    std::fs::rename(target, &aside).map_err(|e| format!("{}: {e}", target.display()))?;
    std::fs::rename(new, target).map_err(|e| {
        let _ = std::fs::rename(&aside, target);
        format!("{}: {e}", target.display())
    })
}

/// Removes what [`replace`] moved aside earlier, where nothing runs it now.
fn remove_old_copies(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_lowercase();
        if name.starts_with("kestrel") && name.ends_with(".old") {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Stops the service and waits until it has.
fn stop_service() -> Result<(), String> {
    use wtm_sys::services::Presence;
    if !matches!(
        wtm_sys::services::presence(wtm_ipc::SERVICE_NAME),
        Presence::Running(_)
    ) {
        return Ok(());
    }
    wtm_sys::services::stop_service(wtm_ipc::SERVICE_NAME).map_err(|e| e.to_string())?;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(60) {
        if !matches!(
            wtm_sys::services::presence(wtm_ipc::SERVICE_NAME),
            Presence::Running(_)
        ) {
            // Its process may take a moment longer to let go of the file.
            std::thread::sleep(Duration::from_millis(500));
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err(crate::i18n::tr("The Kestrel service did not stop within a minute.").to_owned())
}

/// Closes Kestrel windows started from the installation, which hold its
/// kestrel.exe. Their settings were saved at most 30 seconds ago.
fn close_installed_windows(dir: &Path, keep: Option<u32>) {
    let installed = dir.join(GUI);
    let Ok(snapshot) = wtm_core::Sampler::new().sample() else {
        return;
    };
    let me = std::process::id();
    for p in &snapshot.processes {
        if p.pid == me || Some(p.pid) == keep || !p.name.eq_ignore_ascii_case(GUI) {
            continue;
        }
        let target = wtm_core::control::ProcessRef::from(p);
        let from_installation = wtm_core::control::image_path(&target)
            .is_ok_and(|path| same_dir(Path::new(&path), &installed));
        if from_installation {
            let _ = wtm_core::control::kill(&target);
        }
    }
    std::thread::sleep(Duration::from_millis(500));
}

/// Runs a Kestrel program without a console window; fails with its output
/// when it fails.
fn command(program: &Path, args: &[&str]) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = std::process::Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("{}: {e}", program.display()))?;
    if output.status.success() {
        Ok(())
    } else {
        let text = String::from_utf8_lossy(&output.stderr);
        let text = if text.trim().is_empty() {
            String::from_utf8_lossy(&output.stdout).into_owned()
        } else {
            text.into_owned()
        };
        Err(format!(
            "{} {}: {}",
            program
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned()),
            args.join(" "),
            text.trim()
        ))
    }
}

/// [`REGISTER_ARG`]: Ctrl+Shift+Esc opens this installation.
pub fn register_task_manager() -> i32 {
    i32::from(wtm_core::task_manager::configure(true).is_err())
}

/// The Settings card, shown when this copy is not the installation.
#[derive(Default)]
pub struct View {
    task: crate::background::Task<()>,
    message: Option<String>,
}

impl View {
    /// Returns `true` once installed: the caller opens the installed copy
    /// and closes this one.
    pub fn show(&mut self, ui: &mut Ui) -> bool {
        let mut done = false;
        if let Some(result) = self.task.poll() {
            match result {
                Ok(()) => done = true,
                Err(e) => self.message = Some(e),
            }
        }
        if installed_here() || !available() {
            return false;
        }
        crate::theme::option_group(ui, crate::i18n::tr("Install on this PC"));
        ui.weak(crate::i18n::format(
            "Copies Kestrel to {0}, installs and starts the background service (Monitoring only at first) and makes Ctrl+Shift+Esc open Kestrel. Run it again from a newer copy to update.",
            &[install_dir().display().to_string()],
        ));
        if single_file() {
            ui.weak(crate::i18n::tr(
                "This kestrel.exe carries all of Kestrel: it is the only file another PC needs.",
            ));
        }
        ui.horizontal_wrapped(|ui| {
            let busy = self.task.busy();
            if ui
                .add_enabled(
                    !busy,
                    egui::Button::new(crate::i18n::tr("Install Kestrel on this PC…")),
                )
                .clicked()
            {
                self.message = None;
                let language = crate::i18n::Language::current();
                self.task.start(ui.ctx(), move || {
                    let _language = crate::i18n::scope(language);
                    start_installation()
                });
            }
            if busy {
                ui.spinner();
                ui.weak(crate::i18n::tr("Installing…"));
            }
        });
        if let Some(message) = &self.message {
            crate::theme::colored(ui, crate::theme::BAD, message.as_str());
        }
        done
    }
}

/// Runs the administrator copy and reads its report.
fn start_installation() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    run_installer(&exe, false)
}

/// Updates the installation from `installer` (a downloaded kestrel.exe)
/// while this installed copy stays open.
pub fn install_from(installer: &Path) -> Result<(), String> {
    run_installer(installer, true)
}

fn run_installer(installer: &Path, keep_me: bool) -> Result<(), String> {
    let report = std::env::temp_dir().join(format!("kestrel-install-{}.txt", std::process::id()));
    let _ = std::fs::remove_file(&report);
    let mut args = format!("{ARG} \"{}\"", report.display());
    if keep_me {
        args.push_str(&format!(" {KEEP_ARG} {}", std::process::id()));
    }
    let code =
        wtm_sys::shell::launch_elevated_and_wait(&installer.to_string_lossy(), &args, TIMEOUT)
            .map_err(|e| {
                if e.is_cancelled() {
                    crate::i18n::tr("Cancelled at the administrator prompt").to_owned()
                } else {
                    e.to_string()
                }
            })?;
    let text = std::fs::read_to_string(&report).unwrap_or_default();
    let _ = std::fs::remove_file(&report);
    if code == 0 && text.trim() == "ok" {
        Ok(())
    } else if text.trim().is_empty() {
        Err(crate::i18n::format(
            "Installing failed (exit code {0}).",
            &[code.to_string()],
        ))
    } else {
        Err(text)
    }
}

/// Opens the installed Kestrel, which takes over once this copy has closed.
pub fn open_installed() -> Result<(), String> {
    let exe = install_dir().join(GUI);
    wtm_sys::shell::launch(
        &exe.to_string_lossy(),
        &format!("{} {}", wtm_core::launch::REPLACE_ARG, std::process::id()),
        false,
    )
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folders_compare_without_case_or_trailing_separator() {
        assert!(same_dir(
            Path::new(r"C:\Program Files\Kestrel\"),
            Path::new(r"c:\program files\kestrel")
        ));
        assert!(!same_dir(
            Path::new(r"C:\Program Files\Kestrel2"),
            Path::new(r"C:\Program Files\Kestrel")
        ));
    }

    #[test]
    fn the_installation_is_under_program_files() {
        assert!(install_dir().ends_with("Kestrel"));
    }
}
