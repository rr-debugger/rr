//! Integration tests for the rr-dialogue binary. They record
//! tests/fixtures/spin.c with rr once per test run, then drive replay sessions
//! of that recording. They need a C compiler (`cc`), and an rr (from
//! $RR_DIALOGUE_RR, else `rr` on $PATH) that can record on this machine and
//! includes the fix for rr's gdb extension commands under MI.
//!
//! The recording has four threads, then a ~5 s busy loop (`spin`) with no
//! system calls. Replaying through that loop is the slow command used to test
//! interrupts. rr only acts on an interrupt at the next trace event, which is
//! usually after the loop, but a recording can have an event inside it (e.g.
//! if recording was preempted), so tests mustn't rely on the loop's length.
//!
//! Every test uses its own session directory, so they can run in parallel.
//! Replays use `--bind-to-cpu=any` so that they spread across CPUs instead of
//! all sharing the one the trace was recorded on.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal};

const BIN: &str = env!("CARGO_BIN_EXE_rr-dialogue");
const SPIN_ITERS: &str = "5000000000";
/// rr replay option letting concurrent replays run on different CPUs.
const BIND_ANY: &str = "--bind-to-cpu=any";
/// gdb's report of a stop with no signal. gdb starts it with "Program" while
/// it has seen only one thread, otherwise with the thread ("Thread 1"). It
/// can have seen a worker thread: to describe new extended jump patches
/// through the JIT interface, rr's gdb server stops a continue at
/// __jit_debug_register_code in the thread that is running, which gdb then
/// resumes by itself.
const STOPPED: &str = " stopped.\n";
/// gdb's report of the SIGKILL at the end of the replay, after "Program" or
/// the thread, as for `STOPPED`.
const SIGKILLED: &str = " received signal SIGKILL";

// --------------------------------------------------------------------------
// Fixture

fn rr() -> String {
    std::env::var("RR_DIALOGUE_RR").unwrap_or_else(|_| "rr".to_string())
}

fn alive(pid: i32) -> bool {
    match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .is_some_and(|state| state != "Z" && state != "X"),
        Err(_) => false,
    }
}

/// A fresh directory for this test process, removing ones left by earlier
/// runs that are no longer running.
fn run_dir() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("rr-dialogue-tests");
        fs::create_dir_all(&base).unwrap();
        for entry in fs::read_dir(&base).unwrap().flatten() {
            let stale = entry
                .file_name()
                .to_str()
                .and_then(|n| n.parse::<i32>().ok())
                .is_some_and(|p| !alive(p));
            if stale {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
        let dir = base.join(std::process::id().to_string());
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    })
}

/// The recording of tests/fixtures/spin.c, made once per test run.
fn trace() -> &'static str {
    static TRACE: OnceLock<String> = OnceLock::new();
    TRACE.get_or_init(|| {
        let dir = run_dir().join("fixture");
        fs::create_dir_all(&dir).unwrap();
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/spin.c");
        let exe = dir.join("spin");
        let cc = Command::new("cc")
            .args(["-g", "-O0", "-pthread"])
            .arg(&src)
            .arg("-o")
            .arg(&exe)
            .output()
            .expect("failed to run cc");
        assert!(
            cc.status.success(),
            "cc failed: {}",
            String::from_utf8_lossy(&cc.stderr)
        );
        let trace = dir.join("trace");
        let rec = Command::new(rr())
            .arg("record")
            .arg("-o")
            .arg(&trace)
            .arg(&exe)
            .arg(SPIN_ITERS)
            .stdout(Stdio::null())
            .output()
            .unwrap_or_else(|e| panic!("failed to run {}: {e}", rr()));
        assert!(
            rec.status.success(),
            "rr record failed: {}",
            String::from_utf8_lossy(&rec.stderr)
        );
        trace.to_string_lossy().into_owned()
    })
}

// --------------------------------------------------------------------------
// Helpers

#[derive(Debug)]
struct Out {
    code: i32,
    out: String,
    err: String,
}

impl Out {
    fn from(o: std::process::Output) -> Out {
        Out {
            code: o.status.code().unwrap_or(-1),
            out: String::from_utf8_lossy(&o.stdout).into_owned(),
            err: String::from_utf8_lossy(&o.stderr).into_owned(),
        }
    }

    #[track_caller]
    /// Check the exit status, and that the needles appear in the output in
    /// order, without overlapping.
    fn expect(&self, code: i32, needles: &[&str]) -> &Self {
        assert_eq!(self.code, code, "unexpected exit status: {self:#?}");
        assert_in_order(&self.out, needles, self);
        self
    }
}

/// Check that the needles appear in `text` in order, without overlapping;
/// `context` is shown on failure.
#[track_caller]
fn assert_in_order(text: &str, needles: &[&str], context: &dyn std::fmt::Debug) {
    let mut rest = text;
    for n in needles {
        let Some(i) = rest.find(n) else {
            if text.contains(n) {
                panic!("output has {n:?}, but not after the needles before it: {context:#?}");
            }
            panic!("output lacks {n:?}: {context:#?}");
        };
        rest = &rest[i + n.len()..];
    }
}

fn wait_until(what: &str, timeout: Duration, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(50));
    }
}

fn signal(child: &Child, sig: Signal) {
    kill(child.id() as i32, sig);
}

fn kill(pid: i32, sig: Signal) {
    let _ = rustix::process::kill_process(Pid::from_raw(pid).unwrap(), sig);
}

fn finish(child: Child) -> Out {
    Out::from(child.wait_with_output().unwrap())
}

/// A test's session directory ($RR_DIALOGUE_DIR). Dropping it stops every
/// session in it.
struct Sessions {
    dir: PathBuf,
}

impl Sessions {
    fn new(name: &str) -> Sessions {
        let dir = run_dir().join(name);
        fs::create_dir_all(&dir).unwrap();
        Sessions { dir }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(BIN);
        c.args(args)
            .env("RR_DIALOGUE_DIR", &self.dir)
            .env_remove("RR_DIALOGUE_SESSION");
        c
    }

    fn run(&self, args: &[&str]) -> Out {
        Out::from(self.command(args).stdin(Stdio::null()).output().unwrap())
    }

    fn spawn(&self, args: &[&str]) -> Child {
        self.command(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    /// Start the default session and put it at the top of the busy loop, so
    /// that `continue` takes a few seconds.
    fn start_at_spin(&self) {
        self.run(&["start", BIND_ANY, trace()]).expect(0, &["ready"]);
        self.run(&["cmd", "break spin", "continue", "delete"])
            .expect(0, &["Breakpoint 1, spin"]);
    }

    fn status(&self, session: &str) -> Option<serde_json::Value> {
        let o = self.run(&["-S", session, "status"]);
        (o.code == 0).then(|| serde_json::from_str(&o.out).expect("status is not JSON"))
    }

    fn wait_running(&self) {
        wait_until("the target to run", Duration::from_secs(20), || {
            self.status("default")
                .is_some_and(|s| s["target_running"] == true)
        });
    }

    /// gdb's pid and its children (rr's replay server) for `session`.
    fn pids(&self, session: &str) -> Vec<i32> {
        let gdb = self.status(session).expect("no session")["gdb_pid"]
            .as_i64()
            .unwrap() as i32;
        let mut pids = vec![gdb];
        for task in fs::read_dir(format!("/proc/{gdb}/task")).unwrap().flatten() {
            let children = fs::read_to_string(task.path().join("children")).unwrap_or_default();
            pids.extend(
                children
                    .split_whitespace()
                    .map(|p| p.parse::<i32>().unwrap()),
            );
        }
        pids
    }

    #[track_caller]
    fn assert_gone(&self, pids: &[i32]) {
        wait_until("gdb and rr to exit", Duration::from_secs(10), || {
            !pids.iter().any(|&p| alive(p))
        });
    }
}

impl Drop for Sessions {
    fn drop(&mut self) {
        if let Ok(entries) = fs::read_dir(&self.dir) {
            for e in entries.flatten() {
                if e.path().join("sock").exists() {
                    let _ = self.run(&["-S", &e.file_name().to_string_lossy(), "stop"]);
                }
            }
        }
        if thread::panicking() {
            self.dump_logs();
        }
    }
}

impl Sessions {
    /// Print each session's transcript, rr stderr and gdb MI log, to diagnose
    /// a failure. Called after stopping the sessions, so the logs are complete.
    fn dump_logs(&self) {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return;
        };
        for e in entries.flatten() {
            for name in ["transcript.txt", "rr-stderr.txt", "gdb-mi.log"] {
                let path = e.path().join(name);
                if let Ok(text) = fs::read_to_string(&path) {
                    eprintln!("===== {} =====\n{text}", path.display());
                }
            }
        }
    }
}

// --------------------------------------------------------------------------
// Tests

#[test]
fn usage_errors() {
    let s = Sessions::new("usage_errors");
    let o = s.run(&["bogus"]);
    assert_eq!(o.code, 4, "{o:#?}");
    assert!(o.err.contains("unrecognized subcommand"), "{o:#?}");
    let o = s.run(&["cmd"]);
    assert_eq!(o.code, 4, "{o:#?}");
    assert!(o.err.contains("no gdb command given"), "{o:#?}");
    s.run(&["--help"]).expect(0, &["Usage:", "Exit status"]);
    s.run(&["cmd", "bt"]).expect(3, &["no session running"]);
}

#[test]
fn basic_commands() {
    let s = Sessions::new("basic_commands");
    s.run(&["start", BIND_ANY, trace()])
        .expect(0, &["rr event", "ready", "replay-output.txt"]);
    s.run(&[
        "cmd",
        "break spin",
        "continue",
        "bt",
        "when",
        "when-ticks",
        "info threads",
    ])
    .expect(
        0,
        &[
            "Breakpoint 1, spin",
            "[rr-dialogue: rr event ",
            "#1 ",
            "in main",
            "Completed event:",
            "Current tick:",
        ],
    );
    // Reverse execution and a watchpoint.
    s.run(&["cmd", "delete", "watch -l shared", "reverse-continue"])
        .expect(
            0,
            &["Hardware watchpoint 2", "Old value = 10000", "worker (p="],
        );
    // rr's checkpoints.
    s.run(&[
        "cmd",
        "checkpoint",
        "reverse-stepi",
        "restart 1",
        "info checkpoints",
    ])
    .expect(0, &["Checkpoint 1"]);
}

#[test]
fn replay_output_goes_to_file() {
    let s = Sessions::new("replay_output");
    s.run(&["start", BIND_ANY, trace()]).expect(0, &[]);
    let o = s.run(&["cmd", "continue"]);
    o.expect(0, &[SIGKILLED]); // the end of the replay
    assert!(
        !o.out.contains("done counter="),
        "program output leaked into gdb's: {o:#?}"
    );
    let out = fs::read_to_string(s.dir.join("default/replay-output.txt")).unwrap();
    assert!(
        out.contains(&format!("done counter={SPIN_ITERS}")),
        "replay-output.txt: {out:?}"
    );
}

#[test]
fn sigterm_interrupts() {
    let s = Sessions::new("sigterm_interrupts");
    s.start_at_spin();
    let child = s.spawn(&["cmd", "continue", "print 1"]);
    s.wait_running();
    signal(&child, Signal::TERM);
    finish(child).expect(
        130,
        &[
            "Continuing.",
            "[rr-dialogue: interrupting]",
            STOPPED,
            "rr event ",
            "not run: print 1",
        ],
    );
    // The replay stopped where it was interrupted and is still usable. That
    // may be inside the busy loop if the recording has a trace event there,
    // so don't check counter's value.
    s.run(&["cmd", "print counter"]).expect(0, &["$1 = "]);
}

#[test]
fn sigint_interrupts() {
    let s = Sessions::new("sigint_interrupts");
    s.start_at_spin();
    let child = s.spawn(&["cmd", "continue"]);
    s.wait_running();
    signal(&child, Signal::INT);
    finish(child).expect(130, &["[rr-dialogue: interrupting]", STOPPED]);
}

#[test]
fn piped_output_survives_interrupt() {
    // `timeout --foreground` signals only rr-dialogue, so the rest of the
    // pipeline sees the whole interrupt report.
    let s = Sessions::new("piped_interrupt");
    s.start_at_spin();
    let script = format!(
        "timeout --foreground 1 '{BIN}' cmd continue | cat; echo \"pipestatus=${{PIPESTATUS[*]}}\""
    );
    let o = Out::from(
        Command::new("bash")
            .arg("-c")
            .arg(script)
            .env("RR_DIALOGUE_DIR", &s.dir)
            .env_remove("RR_DIALOGUE_SESSION")
            .output()
            .unwrap(),
    );
    o.expect(
        0,
        &[
            "[rr-dialogue: interrupting]",
            STOPPED,
            "pipestatus=124 0",
        ],
    );
}

#[test]
fn killed_client_still_interrupts() {
    let s = Sessions::new("killed_client");
    s.start_at_spin();
    let mut child = s.spawn(&["cmd", "continue"]);
    s.wait_running();
    child.kill().unwrap(); // SIGKILL: no chance to send an interrupt
    child.wait().unwrap();
    // This waits for the interrupted `continue` if it hasn't stopped yet. It
    // may already have: if the recording has a trace event inside the busy
    // loop, rr stops there at once.
    s.run(&["cmd", "when"]).expect(0, &["Completed event:"]);
    let transcript = fs::read_to_string(s.dir.join("default/transcript.txt")).unwrap();
    assert_in_order(
        &transcript,
        &["[rr-dialogue: interrupting]", STOPPED],
        &transcript,
    );
}

#[test]
fn second_command_is_refused_while_busy() {
    let s = Sessions::new("busy");
    s.start_at_spin();
    let child = s.spawn(&["cmd", "continue"]);
    s.wait_running();
    s.run(&["cmd", "bt"])
        .expect(5, &["another command is running: `continue`"]);
    let st = s.status("default").unwrap();
    assert_eq!(st["busy"], "continue", "{st}");
    assert_eq!(st["busy_pid"], child.id(), "{st}");
    finish(child).expect(0, &["rr event "]);
}

#[test]
fn interrupts_gdb_side_command() {
    let s = Sessions::new("gdb_side_interrupt");
    s.run(&["start", BIND_ANY, trace()]).expect(0, &[]);
    let started = Instant::now();
    let child = s.spawn(&["cmd", "python import time; time.sleep(10)", "print 5"]);
    wait_until("the command to start", Duration::from_secs(10), || {
        s.status("default").is_some_and(|st| st["busy"].is_string())
    });
    thread::sleep(Duration::from_millis(200));
    signal(&child, Signal::TERM);
    finish(child).expect(
        130,
        &["[rr-dialogue: interrupting]", "Quit", "not run: print 5"],
    );
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "the interrupt did not cut the sleep short"
    );
    s.run(&["cmd", "print 6"]).expect(0, &["= 6"]);
}

#[test]
fn error_stops_command_list() {
    let s = Sessions::new("error_stops");
    s.run(&["start", BIND_ANY, trace()]).expect(0, &[]);
    let o = s.run(&["cmd", "print nosuch", "print 12345"]);
    o.expect(1, &["No symbol \"nosuch\"", "not run: print 12345"]);
    assert!(!o.out.contains("= 12345"), "{o:#?}");
}

#[test]
fn stdin_and_hyphenated_commands() {
    let s = Sessions::new("stdin");
    s.run(&["start", BIND_ANY, trace()]).expect(0, &[]);
    let mut child = s
        .command(&["cmd", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"print 2\n\nprint 3\n")
        .unwrap();
    finish(child).expect(0, &["= 2", "= 3"]);
    s.run(&["cmd", "print -1"]).expect(0, &["= -1"]);
}

#[test]
fn closed_stdout_lets_command_finish() {
    let s = Sessions::new("closed_stdout");
    s.start_at_spin();
    let mut child = s.spawn(&["cmd", "continue"]);
    let mut first = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut first)
        .unwrap(); // then close the pipe
    assert_eq!(first, "Continuing.\n");
    assert_eq!(child.wait().unwrap().code(), Some(0));
    s.run(&["cmd", "when"]).expect(0, &["Completed event:"]);
}

#[test]
fn multiple_sessions_and_session_selection() {
    let s = Sessions::new("multi");
    s.run(&["start", BIND_ANY, trace()])
        .expect(0, &["session \"default\" ready"]);
    s.run(&["-S", "b", "start", "--", "-e", BIND_ANY, trace()])
        .expect(0, &["session \"b\" ready"]);
    let at_end = s.run(&["cmd", "-S", "b", "when"]);
    at_end.expect(0, &["Completed event:"]);
    let at_start = s.run(&["cmd", "when"]);
    at_start.expect(0, &["Completed event:"]);
    assert_ne!(
        at_end.out, at_start.out,
        "-S b should select the session started with -e"
    );
    let o = Out::from(
        s.command(&["cmd", "when"])
            .env("RR_DIALOGUE_SESSION", "b")
            .output()
            .unwrap(),
    );
    assert_eq!(
        o.out, at_end.out,
        "RR_DIALOGUE_SESSION should select session b"
    );
}

#[test]
fn rr_replay_options_pass_through() {
    let s = Sessions::new("passthrough");
    s.run(&["start", "--idle", "600", "-g", "200", BIND_ANY, trace()])
        .expect(0, &["ready"]);
    let o = s.run(&["cmd", "when"]);
    let event: u64 = o.out.trim().rsplit(' ').next().unwrap().parse().unwrap();
    assert!(
        event >= 200,
        "-g 200 should start at event 200 or later: {o:#?}"
    );
}

#[test]
fn stop_interrupts_running_command() {
    let s = Sessions::new("stop_while_running");
    s.start_at_spin();
    let pids = s.pids("default");
    let child = s.spawn(&["cmd", "continue"]);
    s.wait_running();
    s.run(&["stop"]).expect(0, &["session stopped"]);
    finish(child).expect(
        130,
        &["interrupted by `rr-dialogue stop`", STOPPED],
    );
    s.assert_gone(&pids);
    s.run(&["cmd", "bt"]).expect(3, &["no session running"]);
}

#[test]
fn killed_start_keeps_starting() {
    let s = Sessions::new("killed_start");
    // -e replays the whole recording, busy loop included, before gdb starts.
    let child = s.spawn(&["start", "-e", BIND_ANY, trace()]);
    thread::sleep(Duration::from_millis(500));
    signal(&child, Signal::TERM);
    finish(child).expect(130, &["keeps starting in the background"]);
    s.run(&["cmd", "when"]).expect(0, &["Completed event:"]);
}

#[test]
fn start_twice_is_refused() {
    let s = Sessions::new("start_twice");
    s.run(&["start", BIND_ANY, trace()]).expect(0, &[]);
    s.run(&["start", BIND_ANY, trace()]).expect(4, &["already running"]);
}

#[test]
fn rr_death_is_reported() {
    let s = Sessions::new("rr_death");
    s.run(&["start", BIND_ANY, trace()]).expect(0, &[]);
    let pids = s.pids("default");
    assert!(
        pids.len() >= 2,
        "expected rr's replay server under gdb: {pids:?}"
    );
    for &rr in &pids[1..] {
        kill(rr, Signal::KILL);
    }
    s.run(&["cmd", "bt"])
        .expect(3, &["the rr replay server has exited"]);
    s.run(&["stop"]).expect(0, &[]);
    s.assert_gone(&pids);
}

#[test]
fn gdb_exit_status_is_reported() {
    let s = Sessions::new("gdb_exit");
    s.run(&["start", BIND_ANY, trace()]).expect(0, &[]);
    let pids = s.pids("default");
    s.run(&["cmd", "quit 7"])
        .expect(3, &["gdb exited with status 7"]);
    s.run(&["stop"]).expect(0, &[]);
    s.assert_gone(&pids);
}

#[test]
fn idle_session_exits() {
    let s = Sessions::new("idle");
    s.run(&["start", "--idle", "1", BIND_ANY, trace()]).expect(0, &[]);
    let pids = s.pids("default");
    // Watch the daemon's pid: any request, `status` included, counts as activity.
    let daemon: i32 = fs::read_to_string(s.dir.join("default/daemon.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    wait_until("the idle session to exit", Duration::from_secs(15), || {
        !alive(daemon)
    });
    s.assert_gone(&pids);
    s.run(&["status"]).expect(3, &["no session running"]);
}

#[test]
fn long_session_dir_path() {
    // Unix socket paths are limited to ~108 bytes; longer ones go through /proc.
    let s = Sessions::new(&"long-session-directory-name-".repeat(5));
    assert!(s.dir.join("default/sock").as_os_str().len() > 108);
    s.run(&["start", BIND_ANY, trace()]).expect(0, &["ready"]);
    s.run(&["cmd", "print 7"]).expect(0, &["= 7"]);
}

#[test]
fn stop_leaves_nothing_running() {
    let s = Sessions::new("stop_cleanup");
    s.run(&["start", BIND_ANY, trace()]).expect(0, &[]);
    let pids = s.pids("default");
    s.run(&["stop"]).expect(0, &["session stopped"]);
    s.assert_gone(&pids);
    assert!(!s.dir.join("default/sock").exists());
}
