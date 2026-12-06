//! How long each step of starting Kestrel took, written to
//! `%LOCALAPPDATA%\Kestrel\startup.log` (replaced on every start) once the
//! first frame is drawn, so a slow start can be traced to its step.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Instant;

static START: OnceLock<Instant> = OnceLock::new();
static STEPS: Mutex<Vec<(u128, &'static str)>> = Mutex::new(Vec::new());
static DRAWN: AtomicBool = AtomicBool::new(false);
static WRITTEN: AtomicBool = AtomicBool::new(false);

/// Notes that `step` is done; the first call starts the clock.
pub fn mark(step: &'static str) {
    let start = *START.get_or_init(Instant::now);
    STEPS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push((start.elapsed().as_millis(), step));
}

/// Whether the log is still to be written.
pub fn pending() -> bool {
    !WRITTEN.load(Ordering::Relaxed)
}

/// Called for every frame: marks the first one, and the first with
/// processes to show, then writes the log, once per run.
pub fn frame(has_data: bool) {
    if START.get().is_none() || WRITTEN.load(Ordering::Relaxed) {
        return;
    }
    if !DRAWN.swap(true, Ordering::Relaxed) {
        mark("first frame drawn");
    }
    if !has_data || WRITTEN.swap(true, Ordering::Relaxed) {
        return;
    }
    mark("first sample shown");
    if cfg!(test) {
        return;
    }
    let Some(dir) = std::env::var_os("LOCALAPPDATA") else {
        return;
    };
    let dir = std::path::Path::new(&dir).join("Kestrel");
    let steps = STEPS.lock().unwrap_or_else(PoisonError::into_inner);
    // Best effort: a log that cannot be written changes nothing.
    let _ = std::fs::create_dir_all(&dir)
        .and_then(|()| std::fs::write(dir.join("startup.log"), render(&steps)));
}

/// One line per step: when it ended and how long it took.
fn render(steps: &[(u128, &str)]) -> String {
    let mut out = String::from("Kestrel startup (milliseconds since main started)\n\n");
    let mut previous = 0;
    for &(at, step) in steps {
        out.push_str(&format!("{at:>6} ms  (+{:>5})  {step}\n", at - previous));
        previous = at;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_step_shows_its_time_and_its_own_share() {
        let text = render(&[
            (0, "main started"),
            (40, "window opened"),
            (250, "first frame drawn"),
        ]);
        assert!(
            text.contains("    40 ms  (+   40)  window opened"),
            "{text}"
        );
        assert!(
            text.contains("   250 ms  (+  210)  first frame drawn"),
            "{text}"
        );
    }
}
