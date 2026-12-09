//! "When done": what the computer does once every job has ended (sleep, hibernate or shut down). A minute's
//! countdown comes first, so it can still be called off. The state is kept here, not in the window: the jobs report
//! when they end (`jobs_changed`, from their own threads) and the countdown runs in a thread of its own, so it works
//! while the windows are minimized or hidden in the notification area and draw nothing.

use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum WhenDone {
    #[default]
    Nothing,
    Sleep,
    Hibernate,
    ShutDown,
}

impl WhenDone {
    pub const ALL: [WhenDone; 4] = [WhenDone::Nothing, WhenDone::Sleep, WhenDone::Hibernate, WhenDone::ShutDown];

    pub fn label(self) -> &'static str {
        match self {
            WhenDone::Nothing => "Do nothing",
            WhenDone::Sleep => "Sleep",
            WhenDone::Hibernate => "Hibernate",
            WhenDone::ShutDown => "Shut down",
        }
    }

    /// For "The computer will ... in 40 seconds".
    pub fn verb(self) -> &'static str {
        match self {
            WhenDone::Nothing => "",
            WhenDone::Sleep => "go to sleep",
            WhenDone::Hibernate => "hibernate",
            WhenDone::ShutDown => "shut down",
        }
    }

    /// Do it now.
    pub fn run(self) -> Result<(), String> {
        match self {
            WhenDone::Nothing => Ok(()),
            WhenDone::Sleep => sleep(),
            WhenDone::Hibernate => command(if cfg!(windows) { &["shutdown", "/h"] } else { &["systemctl", "hibernate"] }),
            // (Windows: no /f, so a program with unsaved work can still hold the shutdown)
            WhenDone::ShutDown => command(if cfg!(windows) { &["shutdown", "/s", "/t", "0"] } else { &["systemctl", "poweroff"] }),
        }
    }
}

/// Seconds between the last job ending and the computer going to sleep or shutting down.
pub const COUNTDOWN_SECS: u64 = 60;

struct Plan {
    choice: WhenDone,
    /// A job was waiting or running since the choice was made (the choice is for the jobs it was made with or
    /// before: chosen with none, it waits for the next one).
    armed: bool,
    /// When the countdown ends.
    deadline: Option<Instant>,
}

impl Plan {
    const NONE: Plan = Plan { choice: WhenDone::Nothing, armed: false, deadline: None };

    fn choose(&mut self, w: WhenDone) {
        *self = Plan { choice: w, ..Plan::NONE };
    }

    /// The jobs changed: `active` = one is waiting or running. True when a countdown starts.
    fn jobs_changed(&mut self, active: bool, now: Instant) -> bool {
        if self.choice == WhenDone::Nothing {
            return false;
        }
        if active {
            // (a job started during the countdown: it waits for that one too)
            self.armed = true;
            self.deadline = None;
            return false;
        }
        if !self.armed || self.deadline.is_some() {
            return false;
        }
        self.deadline = Some(now + Duration::from_secs(COUNTDOWN_SECS));
        true
    }

    /// The countdown ended at `now`: what to do (the choice is used up).
    fn due(&mut self, now: Instant) -> Option<WhenDone> {
        let d = self.deadline?;
        if now < d {
            return None;
        }
        let w = self.choice;
        *self = Plan::NONE;
        Some(w)
    }
}

static PLAN: Mutex<Plan> = Mutex::new(Plan::NONE);
static FAILED: Mutex<Option<String>> = Mutex::new(None);

fn plan() -> std::sync::MutexGuard<'static, Plan> {
    PLAN.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn choice() -> WhenDone {
    plan().choice
}

/// Choose what happens when every job is done (`Nothing` calls off a countdown).
pub fn choose(w: WhenDone) {
    plan().choose(w);
}

/// The countdown on screen: what will happen, and in how many seconds.
pub fn countdown() -> Option<(WhenDone, u64)> {
    let p = plan();
    p.deadline.map(|d| (p.choice, d.saturating_duration_since(Instant::now()).as_secs_f64().ceil() as u64))
}

/// End the countdown now ("Shut down now").
pub fn hurry() {
    let mut p = plan();
    if p.deadline.is_some() {
        p.deadline = Some(Instant::now());
    }
}

/// What failed when the countdown ended (shown by the app once).
pub fn take_failure() -> Option<String> {
    FAILED.lock().unwrap_or_else(|e| e.into_inner()).take()
}

/// Called when jobs start or end, with whether one is still waiting or running.
pub fn jobs_changed(active: bool) {
    if plan().jobs_changed(active, Instant::now()) {
        std::thread::spawn(|| {
            loop {
                std::thread::sleep(Duration::from_millis(200));
                let mut p = plan();
                if p.deadline.is_none() {
                    // called off, or a job started: a later end starts a new countdown
                    return;
                }
                if let Some(w) = p.due(Instant::now()) {
                    drop(p);
                    if let Err(e) = w.run() {
                        *FAILED.lock().unwrap_or_else(|e| e.into_inner()) = Some(format!("{}: {e}", w.label()));
                    }
                    return;
                }
            }
        });
    }
}

fn command(argv: &[&str]) -> Result<(), String> {
    let mut c = std::process::Command::new(argv[0]);
    c.args(&argv[1..]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // no console window
    }
    let o = c.output().map_err(|e| format!("{}: {e}", argv[0]))?;
    if o.status.success() {
        return Ok(());
    }
    let why = String::from_utf8_lossy(&o.stderr).trim().to_string();
    let why = if why.is_empty() { String::from_utf8_lossy(&o.stdout).trim().to_string() } else { why };
    Err(if why.is_empty() { format!("{} stopped with {}", argv.join(" "), o.status) } else { why })
}

#[cfg(windows)]
#[allow(unsafe_code)] // one call into Windows
fn sleep() -> Result<(), String> {
    #[link(name = "powrprof")]
    unsafe extern "system" {
        fn SetSuspendState(hibernate: u8, force: u8, wake_events_off: u8) -> u8;
    }
    // (returns once the computer wakes up again)
    if unsafe { SetSuspendState(0, 0, 0) } != 0 { Ok(()) } else { Err(format!("the computer did not go to sleep: {}", std::io::Error::last_os_error())) }
}

#[cfg(not(windows))]
fn sleep() -> Result<(), String> {
    command(&["systemctl", "suspend"])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_choice_has_words() {
        for w in WhenDone::ALL {
            assert!(!w.label().is_empty());
            assert_eq!(w.verb().is_empty(), w == WhenDone::Nothing);
        }
        assert_eq!(WhenDone::default(), WhenDone::Nothing);
        // doing nothing does nothing
        assert!(WhenDone::Nothing.run().is_ok());
    }

    #[test]
    fn counts_down_once_the_jobs_it_was_chosen_for_end() {
        let t = Instant::now();
        let secs = |s: u64| t + Duration::from_secs(s);
        let mut p = Plan::NONE;
        // nothing chosen: nothing happens
        assert!(!p.jobs_changed(false, t) && p.due(secs(999)).is_none());
        // chosen with no job: it waits for one to run and end
        p.choose(WhenDone::ShutDown);
        assert!(!p.jobs_changed(false, t));
        assert!(!p.jobs_changed(true, t));
        assert!(p.jobs_changed(false, secs(1)));
        assert!(!p.jobs_changed(false, secs(2)), "one countdown at a time");
        assert_eq!(p.due(secs(1 + COUNTDOWN_SECS - 1)), None);
        // a job started during the countdown stops it; its end starts a new one
        assert!(!p.jobs_changed(true, secs(30)));
        assert_eq!(p.deadline, None);
        assert!(p.jobs_changed(false, secs(100)));
        assert_eq!(p.due(secs(100 + COUNTDOWN_SECS)), Some(WhenDone::ShutDown));
        // used up
        assert_eq!(p.choice, WhenDone::Nothing);
        assert!(!p.jobs_changed(true, secs(200)) && !p.jobs_changed(false, secs(201)));
        // called off
        p.choose(WhenDone::Sleep);
        p.jobs_changed(true, t);
        p.jobs_changed(false, t);
        p.choose(WhenDone::Nothing);
        assert_eq!(p.due(secs(999)), None);
    }
}
