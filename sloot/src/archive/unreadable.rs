//! Files that cannot be read while an archive is made: locked by another program, no permission, gone since the
//! folder was listed. `--unreadable=ask|retry|skip|fail` says what to do. The default asks: at the terminal, or the
//! app through `SLOOT_ASK` (below), and stops where nobody can be asked (a script), as it always did.
//!
//! The app has no terminal. With `SLOOT_ASK=<file>` set, a question is written to `<file>`: four lines, `v1`, the
//! number of the question (1, 2, ...: the app tells a new question from one it answered), the file's name, and why it
//! could not be read. The file appears whole, by a rename. sloot then waits for `<file>.answer`: one line, `retry`,
//! `skip`, `retryall`, `skipall` or `cancel`. Both files are removed once read.

use std::io::IsTerminal;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

/// What `--unreadable` says.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Policy {
    /// Ask, where there is someone to ask; otherwise stop.
    #[default]
    Ask,
    /// Try again a few times, then ask.
    Retry,
    /// Leave the file out and go on.
    Skip,
    /// Stop at the first one.
    Fail,
}

impl Policy {
    pub fn parse(s: &str) -> Option<Policy> {
        Some(match s {
            "ask" => Policy::Ask,
            "retry" => Policy::Retry,
            "skip" => Policy::Skip,
            "fail" => Policy::Fail,
            _ => return None,
        })
    }
}

/// What to do with one file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Choice {
    Retry,
    Skip,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Answer {
    Retry,
    Skip,
    RetryAll,
    SkipAll,
    Cancel,
}

/// Tries one file gets by itself under "retry" (or "retry all") before the person is asked again, and the wait
/// between them.
const TRIES: u32 = 5;
const WAIT: Duration = Duration::from_secs(2);
/// The longest sloot waits for the app's answer (the app may have been closed; a question is never left for ever).
const MAX_WAIT: Duration = Duration::from_secs(6 * 3600);

struct State {
    /// "for all of them" answered once: applies to every file after, and to those waiting for the question
    all: Option<Choice>,
    /// files left out since `take_left_out`
    left: Vec<String>,
}

static STATE: Mutex<State> = Mutex::new(State { all: None, left: Vec::new() });
/// Questions put to the app so far.
static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
/// One question at a time: the files are read by 8 workers, and several can meet a locked file together.
static ASKING: Mutex<()> = Mutex::new(());

fn state() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

/// A new command starts with no earlier "for all" and nothing left out.
pub fn begin() {
    let mut s = state();
    s.all = None;
    s.left.clear();
}

/// The files left out since the last call, as the names they were shown by.
pub fn take_left_out() -> Vec<String> {
    std::mem::take(&mut state().left)
}

/// What the policy and an earlier "for all" make of the next file: Fail, Skip, Retry (by itself, a few times) or Ask.
fn mode(policy: Policy) -> Policy {
    let s = state();
    match (policy, s.all) {
        (Policy::Fail, _) => Policy::Fail,
        (Policy::Skip, _) | (_, Some(Choice::Skip)) => Policy::Skip,
        (Policy::Retry, _) | (_, Some(Choice::Retry)) => Policy::Retry,
        (Policy::Ask, None) => Policy::Ask,
    }
}

fn leave_out(label: &str, reason: &str) {
    state().left.push(label.to_string());
    // (the app reads this line)
    eprintln!("sloot: left out {label}: {reason}");
}

/// A file could not be read (`label`: its name as shown, `reason`: why). `attempt`: how many times it was tried
/// again so far. Retry: the caller reads it again. Skip: leave it out (it is noted here). Err: stop; the message
/// says why and nothing is written.
pub fn decide(policy: Policy, label: &str, reason: &str, attempt: u32) -> Result<Choice, String> {
    match mode(policy) {
        Policy::Fail => return Err(format!("{label}: {reason}")),
        Policy::Skip => {
            leave_out(label, reason);
            return Ok(Choice::Skip);
        }
        Policy::Retry if attempt < TRIES => {
            std::thread::sleep(WAIT);
            return Ok(Choice::Retry);
        }
        _ => {}
    }
    let _one = ASKING.lock().unwrap_or_else(|e| e.into_inner());
    // someone else's answer, while this one waited for its turn, may settle it
    match mode(policy) {
        Policy::Skip => {
            leave_out(label, reason);
            return Ok(Choice::Skip);
        }
        Policy::Retry if attempt < TRIES => return Ok(Choice::Retry),
        Policy::Fail => return Err(format!("{label}: {reason}")),
        _ => {}
    }
    let answer = match ask(label, reason) {
        Some(a) => a?,
        None => {
            return Err(format!("{label}: {reason} (to go on without files that cannot be read, use --unreadable=skip; --unreadable=retry waits for them)"));
        }
    };
    Ok(match answer {
        Answer::Retry => Choice::Retry,
        Answer::Skip => {
            leave_out(label, reason);
            Choice::Skip
        }
        Answer::RetryAll => {
            state().all = Some(Choice::Retry);
            Choice::Retry
        }
        Answer::SkipAll => {
            state().all = Some(Choice::Skip);
            leave_out(label, reason);
            Choice::Skip
        }
        Answer::Cancel => return Err("cancelled: no archive was written".into()),
    })
}

/// Put the question where someone can answer it: None when there is nobody (no terminal, no app).
fn ask(label: &str, reason: &str) -> Option<Result<Answer, String>> {
    if let Some(p) = std::env::var_os("SLOOT_ASK").filter(|v| !v.is_empty()) {
        return Some(ask_app(&PathBuf::from(p), label, reason));
    }
    if std::io::stdin().is_terminal() {
        return Some(crate::progress::hold(|| ask_terminal(label, reason)));
    }
    None
}

fn ask_terminal(label: &str, reason: &str) -> Result<Answer, String> {
    eprintln!("sloot: {label} could not be read: {reason}");
    loop {
        eprint!("r = retry, s = skip, ra = retry all, sa = skip all, c = cancel: ");
        let mut s = String::new();
        if std::io::stdin().read_line(&mut s).map_err(|e| e.to_string())? == 0 {
            return Err("cancelled: no archive was written".into());
        }
        if let Some(a) = parse_answer(match s.trim().to_ascii_lowercase().as_str() {
            "r" | "retry" => "retry",
            "s" | "skip" => "skip",
            "ra" | "retry all" => "retryall",
            "sa" | "skip all" => "skipall",
            "c" | "cancel" | "q" => "cancel",
            _ => "",
        }) {
            return Ok(a);
        }
    }
}

fn parse_answer(s: &str) -> Option<Answer> {
    Some(match s.trim() {
        "retry" => Answer::Retry,
        "skip" => Answer::Skip,
        "retryall" => Answer::RetryAll,
        "skipall" => Answer::SkipAll,
        "cancel" => Answer::Cancel,
        _ => return None,
    })
}

/// The app's way (see the top of this file).
fn ask_app(q: &std::path::Path, label: &str, reason: &str) -> Result<Answer, String> {
    let name = |ext: &str| {
        let mut n = q.as_os_str().to_os_string();
        n.push(ext);
        PathBuf::from(n)
    };
    let (answer, tmp) = (name(".answer"), name(".tmp"));
    let _ = std::fs::remove_file(&answer);
    // the one-line forms: a name or a reason never holds a line break the app could mistake for the next field
    let one = |s: &str| s.replace(['\r', '\n'], " ");
    let put = || {
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        std::fs::write(&tmp, format!("v1\n{seq}\n{}\n{}\n", one(label), one(reason))).and_then(|_| std::fs::rename(&tmp, q))
    };
    put().map_err(|e| format!("{}: {e}", q.display()))?;
    let t0 = std::time::Instant::now();
    loop {
        if let Ok(s) = std::fs::read_to_string(&answer) {
            let _ = std::fs::remove_file(&answer);
            let _ = std::fs::remove_file(q);
            // (an answer written half is not read: the app writes it whole by a rename, and a stray word is asked again)
            if let Some(a) = parse_answer(&s) {
                return Ok(a);
            }
            let _ = put();
        }
        if t0.elapsed() > MAX_WAIT {
            let _ = std::fs::remove_file(q);
            return Err(format!("{label}: {reason} (no answer from the app)"));
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The process-wide settings are shared by the tests of this file: one at a time.
    static ONE: Mutex<()> = Mutex::new(());

    #[test]
    fn policies() {
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(Policy::parse("skip"), Some(Policy::Skip));
        assert_eq!(Policy::parse("ask"), Some(Policy::Ask));
        assert_eq!(Policy::parse("always"), None);
        begin();
        assert!(decide(Policy::Fail, "a.txt", "in use", 0).unwrap_err().starts_with("a.txt: in use"));
        assert_eq!(decide(Policy::Skip, "a.txt", "in use", 0), Ok(Choice::Skip));
        assert_eq!(decide(Policy::Skip, "b.txt", "gone", 0), Ok(Choice::Skip));
        assert_eq!(take_left_out(), ["a.txt", "b.txt"]);
        assert!(take_left_out().is_empty());
    }

    /// With the app's files: a question appears, the answer is read, "for all" settles the files after it.
    #[test]
    fn the_app_answers() {
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("sloot-ask-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let q = dir.join("ask");
        let mut answer = q.as_os_str().to_os_string();
        answer.push(".answer");
        let answer = PathBuf::from(answer);
        // a thread plays the app: it reads each question (a new one has a new number) and answers as the list says
        let (q2, a2) = (q.clone(), answer.clone());
        let app = std::thread::spawn(move || {
            let mut seen: Vec<String> = Vec::new();
            for reply in ["retry", "skipall"] {
                let text = loop {
                    if let Ok(t) = std::fs::read_to_string(&q2) {
                        if seen.last() != Some(&t) {
                            break t;
                        }
                    }
                    std::thread::sleep(Duration::from_millis(20));
                };
                seen.push(text);
                std::fs::write(&a2, reply).unwrap();
            }
            seen
        });
        let got = ask_app(&q, "C:\\x\\one.db", "in use").unwrap();
        assert_eq!(got, Answer::Retry);
        let got = ask_app(&q, "C:\\x\\two.db", "in use\nsecond line").unwrap();
        assert_eq!(got, Answer::SkipAll);
        let seen = app.join().unwrap();
        // (numbered in this process: other tests do not ask the app)
        let body = |t: &String| t.splitn(3, '\n').nth(2).unwrap().to_string();
        assert_eq!(body(&seen[0]), "C:\\x\\one.db\nin use\n");
        assert_eq!(body(&seen[1]), "C:\\x\\two.db\nin use second line\n");
        let num = |t: &String| t.lines().nth(1).unwrap().parse::<u32>().unwrap();
        assert_eq!(num(&seen[1]), num(&seen[0]) + 1);
        assert!(seen[0].starts_with("v1\n"));
        // "skip all" given once: the next file is left out without a question
        begin();
        state().all = Some(Choice::Skip);
        assert_eq!(decide(Policy::Ask, "three.db", "in use", 0), Ok(Choice::Skip));
        assert_eq!(take_left_out(), ["three.db"]);
        begin();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn answers_parse() {
        assert_eq!(parse_answer("retryall\n"), Some(Answer::RetryAll));
        assert_eq!(parse_answer(" cancel "), Some(Answer::Cancel));
        assert_eq!(parse_answer("maybe"), None);
    }
}
