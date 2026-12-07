//! Warns when a program starts that has no valid signature, or that looks
//! suspicious: unsigned and started from Temp, Downloads, AppData or another
//! risky folder, a broken signature, or a Windows program's name outside the
//! Windows folder. Off until turned on on the Virus scan page.
//!
//! The backend notes new processes each round; their signatures are checked
//! on a thread of its own, once per file, so sampling never waits for them.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use wtm_core::Signature;
use wtm_core::risk::RiskLevel;
use wtm_ipc::{Event, EventLevel};

use crate::backend::Data;

/// What to warn about, as set on the Virus scan page.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WatchSettings {
    /// Every program without a valid signature.
    pub unsigned: bool,
    /// Programs that look suspicious (see the module's documentation).
    pub suspicious: bool,
    /// Folders whose programs are trusted.
    pub excluded: Vec<String>,
}

impl WatchSettings {
    pub fn on(&self) -> bool {
        self.unsigned || self.suspicious
    }
}

/// A warning about a program that started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramAlert {
    pub unix_ms: u64,
    pub pid: u32,
    pub name: String,
    pub path: String,
    /// Why it was flagged, translated.
    pub why: String,
    pub suspicious: bool,
}

/// Warnings kept for the Virus scan page.
pub const ALERTS_KEPT: usize = 50;
/// At most this many notifications a minute; the rest are only listed.
const NOTIFICATIONS_PER_MINUTE: usize = 3;
/// Rounds to wait for a new process's file path before giving up on it.
const PATH_ROUNDS: u8 = 5;
/// Signatures remembered per file before the memory is cleared.
const SIGNATURES_KEPT: usize = 4096;
/// How often Defender's exclusions are read again.
const EXCLUSIONS_FOR: Duration = Duration::from_secs(10 * 60);

/// Whether a program with this signature is worth a warning, and why.
/// `Some((suspicious, why))`.
pub fn verdict(
    name: &str,
    path: &str,
    signature: &Signature,
    settings: &WatchSettings,
) -> Option<(bool, String)> {
    let (level, _) = wtm_core::risk::assess_process_risk(name, path, Some(signature));
    match level {
        RiskLevel::Suspicious if settings.on() => Some((
            true,
            match signature {
                Signature::Invalid(why) => crate::i18n::format(
                    "Its signature is not valid: {0}",
                    std::slice::from_ref(why),
                ),
                Signature::Unsigned => crate::i18n::tr(
                    "Not signed, and started from Temp, Downloads, AppData or another risky folder",
                )
                .to_owned(),
                Signature::Signed { .. } => {
                    crate::i18n::tr("Uses a Windows program's name outside the Windows folder")
                        .to_owned()
                }
            },
        )),
        RiskLevel::Unsigned if settings.unsigned => {
            Some((false, crate::i18n::tr("Not signed").to_owned()))
        }
        _ => None,
    }
}

/// A new process to check.
struct Job {
    pid: u32,
    name: String,
    path: String,
    settings: WatchSettings,
}

/// The backend's side: notes new processes and hands them to the checker.
#[derive(Default)]
pub struct Watch {
    /// Process instances already handled.
    seen: HashSet<(u32, i64)>,
    /// The processes running when watching started are not new.
    primed: bool,
    /// Rounds spent waiting for a process's file path.
    waiting: HashMap<(u32, i64), u8>,
    checker: Option<Sender<Job>>,
    /// The checker thread could not be started: not tried again.
    failed: bool,
}

impl Watch {
    /// One round, after a new sample.
    pub fn tick(
        &mut self,
        data: &Arc<Mutex<Data>>,
        notify: fn(&Event),
        notifications: &Arc<AtomicBool>,
    ) {
        let (settings, new) = {
            let d = data.lock().unwrap_or_else(PoisonError::into_inner);
            if !d.program_watch.on() {
                drop(d);
                *self = Self {
                    checker: self.checker.take(),
                    failed: self.failed,
                    ..Self::default()
                };
                return;
            }
            let Some(snapshot) = &d.snapshot else {
                return;
            };
            let live: HashSet<(u32, i64)> = snapshot
                .processes
                .iter()
                .map(|p| (p.pid, p.create_time))
                .collect();
            self.seen.retain(|k| live.contains(k));
            self.waiting.retain(|k, _| live.contains(k));
            let new: Vec<(u32, i64, String, Option<String>)> = snapshot
                .processes
                .iter()
                .filter(|p| !self.seen.contains(&(p.pid, p.create_time)))
                .map(|p| {
                    let path = d.image_paths.get(&(p.pid, p.create_time)).cloned();
                    (p.pid, p.create_time, p.name.clone(), path)
                })
                .collect();
            (d.program_watch.clone(), new)
        };
        if !self.primed {
            self.primed = true;
            self.seen
                .extend(new.iter().map(|(pid, created, ..)| (*pid, *created)));
            return;
        }
        for (pid, created, name, path) in new {
            let key = (pid, created);
            let path = match path {
                // Unreadable (a protected process): nothing to check.
                Some(path) if path.is_empty() => {
                    self.seen.insert(key);
                    continue;
                }
                Some(path) => path,
                None => {
                    let rounds = self.waiting.entry(key).or_default();
                    *rounds += 1;
                    if *rounds >= PATH_ROUNDS {
                        self.waiting.remove(&key);
                        self.seen.insert(key);
                    }
                    continue;
                }
            };
            self.seen.insert(key);
            self.waiting.remove(&key);
            let job = Job {
                pid,
                name,
                path,
                settings: settings.clone(),
            };
            if let Some(job) = self.send(job, data, notify, notifications) {
                // The checker is gone: start another next round.
                self.checker = None;
                drop(job);
            }
        }
    }

    /// Hands `job` to the checker, starting it if needed; the job back when
    /// it could not be handed over.
    fn send(
        &mut self,
        job: Job,
        data: &Arc<Mutex<Data>>,
        notify: fn(&Event),
        notifications: &Arc<AtomicBool>,
    ) -> Option<Job> {
        if self.checker.is_none() && !self.failed {
            let (tx, rx) = mpsc::channel();
            let (data, notifications) = (data.clone(), notifications.clone());
            match std::thread::Builder::new()
                .name("program-watch".into())
                .spawn(move || check(&rx, &data, notify, &notifications))
            {
                Ok(_) => self.checker = Some(tx),
                Err(_) => self.failed = true,
            }
        }
        match &self.checker {
            Some(tx) => tx.send(job).err().map(|e| e.0),
            None => Some(job),
        }
    }
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// The checker thread: checks each new program once per file.
fn check(rx: &Receiver<Job>, data: &Mutex<Data>, notify: fn(&Event), notifications: &AtomicBool) {
    let mut signatures: HashMap<String, Signature> = HashMap::new();
    // Each file is reported once while Kestrel runs.
    let mut told: HashSet<String> = HashSet::new();
    let mut shown: VecDeque<Instant> = VecDeque::new();
    let mut defender: Option<(Instant, Vec<String>)> = None;
    while let Ok(job) = rx.recv() {
        let key = job.path.to_lowercase();
        if told.contains(&key) {
            continue;
        }
        let fresh = defender
            .as_ref()
            .is_some_and(|(at, _)| at.elapsed() < EXCLUSIONS_FOR);
        if !fresh {
            defender = Some((
                Instant::now(),
                wtm_core::antivirus::defender_excluded_folders(),
            ));
        }
        let defender_excluded = defender.as_ref().map(|(_, d)| d.as_slice()).unwrap_or(&[]);
        if wtm_core::antivirus::is_excluded(&job.path, &job.settings.excluded)
            || wtm_core::antivirus::is_excluded(&job.path, defender_excluded)
        {
            continue;
        }
        if signatures.len() >= SIGNATURES_KEPT {
            signatures.clear();
        }
        let signature = signatures
            .entry(key.clone())
            .or_insert_with(|| wtm_core::signature(&job.path))
            .clone();
        let Some((suspicious, why)) = verdict(&job.name, &job.path, &signature, &job.settings)
        else {
            continue;
        };
        told.insert(key);
        let unix_ms = unix_ms();
        let event = Event {
            id: 0,
            unix_ms,
            level: if suspicious {
                EventLevel::Warn
            } else {
                EventLevel::Info
            },
            pid: Some(job.pid),
            name: Some(job.name.clone()),
            message: crate::i18n::format("Started: {0} ({1})", &[job.path.clone(), why.clone()]),
            notify: true,
        };
        {
            let mut d = data.lock().unwrap_or_else(PoisonError::into_inner);
            d.program_alerts.push_front(ProgramAlert {
                unix_ms,
                pid: job.pid,
                name: job.name,
                path: job.path,
                why,
                suspicious,
            });
            d.program_alerts.truncate(ALERTS_KEPT);
            crate::backend::add_local_event(&mut d, event.clone());
        }
        let now = Instant::now();
        while shown
            .front()
            .is_some_and(|at| now.duration_since(*at) >= Duration::from_secs(60))
        {
            shown.pop_front();
        }
        if notifications.load(Ordering::Relaxed) && shown.len() < NOTIFICATIONS_PER_MINUTE {
            shown.push_back(now);
            notify(&event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(unsigned: bool, suspicious: bool) -> WatchSettings {
        WatchSettings {
            unsigned,
            suspicious,
            excluded: Vec::new(),
        }
    }

    #[test]
    fn unsigned_programs_are_reported_only_when_asked() {
        let path = r"C:\Tools\tool.exe";
        assert_eq!(
            verdict(
                "tool.exe",
                path,
                &Signature::Unsigned,
                &settings(false, true)
            ),
            None
        );
        assert_eq!(
            verdict(
                "tool.exe",
                path,
                &Signature::Unsigned,
                &settings(true, false)
            ),
            Some((false, "Not signed".to_owned()))
        );
        let signed = Signature::Signed {
            signer: Some("Someone".into()),
            catalog: false,
        };
        assert_eq!(
            verdict("tool.exe", path, &signed, &settings(true, true)),
            None
        );
    }

    #[test]
    fn suspicious_programs_are_reported_with_either_setting() {
        let temp = r"C:\Users\me\AppData\Local\Temp\x\setup.exe";
        for s in [settings(false, true), settings(true, false)] {
            let (suspicious, _) = verdict("setup.exe", temp, &Signature::Unsigned, &s).unwrap();
            assert!(suspicious);
        }
        let broken = Signature::Invalid("The hash does not match".into());
        let (suspicious, why) = verdict(
            "tool.exe",
            r"C:\Tools\tool.exe",
            &broken,
            &settings(false, true),
        )
        .unwrap();
        assert!(suspicious);
        assert!(why.contains("The hash does not match"));
        assert_eq!(
            verdict(
                "setup.exe",
                temp,
                &Signature::Unsigned,
                &settings(false, false)
            ),
            None
        );
    }

    fn sample(pids: &[u32]) -> wtm_core::Snapshot {
        let mut snapshot = crate::ui_tests::snapshot();
        snapshot.processes = pids
            .iter()
            .map(|&pid| crate::ui_tests::proc(pid, 0, &format!("p{pid}.exe"), 0.0))
            .collect();
        snapshot
    }

    fn key(pid: u32) -> (u32, i64) {
        let p = crate::ui_tests::proc(pid, 0, "x", 0.0);
        (p.pid, p.create_time)
    }

    /// What was running when watching started is not new; a process whose
    /// path cannot be read is let go after a few rounds.
    #[test]
    fn only_processes_started_while_watching_are_checked() {
        let data = Arc::new(Mutex::new(Data::default()));
        let quiet = Arc::new(AtomicBool::new(false));
        let mut watch = Watch {
            // No checker thread in this test: jobs come back unsent.
            failed: true,
            ..Watch::default()
        };
        data.lock().unwrap().snapshot = Some(Arc::new(sample(&[1, 2])));
        watch.tick(&data, |_| {}, &quiet);
        assert!(!watch.primed, "off: nothing is watched");
        data.lock().unwrap().program_watch = settings(true, false);
        watch.tick(&data, |_| {}, &quiet);
        assert!(watch.primed);
        assert_eq!(watch.seen.len(), 2);
        data.lock().unwrap().snapshot = Some(Arc::new(sample(&[2, 3])));
        for round in 1..=PATH_ROUNDS {
            watch.tick(&data, |_| {}, &quiet);
            assert_eq!(watch.seen.contains(&key(3)), round == PATH_ROUNDS);
        }
        // Gone processes are forgotten.
        assert!(!watch.seen.contains(&key(1)));
        data.lock().unwrap().program_watch = settings(false, false);
        watch.tick(&data, |_| {}, &quiet);
        assert!(!watch.primed && watch.seen.is_empty());
    }
}
