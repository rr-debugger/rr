//! rr-dialogue: drive one long-lived `rr replay` + gdb session from short shell
//! commands suitable for AI agents.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::IntoRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use regex::Regex;
use rustix::process::{Pid, Signal};
use serde::{Deserialize, Serialize};
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::Signals;

const NAME: &str = "rr-dialogue";

const DOC: &str = "\
Use `rr-dialogue start` to start a persistent replay session, then use `rr-dialogue cmd`
to send gdb commands to it and print their output, and finally use `rr-dialogue stop`
to terminate the session.

Exit statuses:
  0: ok
  1: gdb error
  3: no session or session died
  4: usage error
  5: another command is running
  130: interrupted";

const DEFAULT_IDLE: f64 = 3600.0;
const STARTUP: &str = "(startup)";

const SOCKET_LISTENER_POLL_INTERVAL: Duration = Duration::from_millis(100);

const EXIT_OK: i32 = 0;
const EXIT_ERROR: i32 = 1;
const EXIT_NOSESSION: i32 = 3;
const EXIT_USAGE: i32 = 4;
const EXIT_BUSY: i32 = 5;
const EXIT_INTERRUPTED: i32 = 130;

const GDB_SETUP: &[&str] = &[
    "set confirm off",
    "set pagination off",
    "set height 0",
    "set width 0",
    "set style enabled off",
];

static RESULT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(\d*)\^(done|running|connected|error|exit)(?:,(.*))?$").unwrap()
});
static ERRMSG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"msg="((?:[^"\\]|\\.)*)""#).unwrap());
static REASON_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"reason="([^"]*)""#).unwrap());
static EVENT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"event:\s*(\d+)").unwrap());

// --------------------------------------------------------------------------
// Command line

#[derive(Parser)]
#[command(name = NAME, about = "Drive one long-lived `rr replay` + gdb session from short shell commands",
          after_help = DOC)]
struct Cli {
    /// Session name
    #[arg(
        short = 'S',
        long,
        env = "RR_DIALOGUE_SESSION",
        default_value = "default",
        global = true
    )]
    session: String,

    #[command(subcommand)]
    op: Op,
}

#[derive(Subcommand)]
enum Op {
    /// Start a replay session and wait until it is ready
    ///
    /// Launches `rr replay -i=mi` (rr starts gdb in MI mode) under a background
    /// daemon and waits until the replay is ready. If `start` is killed before
    /// then, the replay keeps starting in the background and the next `cmd`
    /// waits for it. Put rr options that clash with rr-dialogue's own (such as
    /// -h) after `--`.
    ///
    /// Session files live in $RR_DIALOGUE_DIR or -/tmp/rr-dialogue-$UID/NAME/:
    /// * The replayed program's stdout/stderr goes to replay-output.txt
    /// * transcript.txt has the full session
    ///
    /// The daemon exits after --idle seconds (default 3600) without requests.
    /// $RR_DIALOGUE_RR overrides the rr binary (default: rr on $PATH).
    Start {
        /// Exit after this many seconds without requests
        #[arg(long, value_name = "SECONDS", default_value_t = DEFAULT_IDLE)]
        idle: f64,
        /// Options and trace directory for `rr replay`, e.g. `-e trace-dir`
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "RR_REPLAY_ARG"
        )]
        rr_args: Vec<String>,
    },
    /// Run gdb commands one after another, streaming their output; SIGINT/SIGTERM interrupts them
    ///
    /// Runs ordinary gdb commands one after another and streams their output.
    /// It runs until they finish, however long that takes. To stop early, send
    /// rr-dialogue SIGINT or SIGTERM (e.g. `timeout --foreground 60 rr-dialogue
    /// cmd continue`; without --foreground, `timeout` also kills the rest of a
    /// pipeline): it interrupts gdb, prints where the target stopped and exits
    /// with status 130. If rr-dialogue is killed outright, the session is
    /// interrupted anyway. rr only notices an interrupt at the next trace event,
    /// so a target spinning without system calls can take a while to stop. The
    /// replay stays where it stopped; rerunning `continue` or `reverse-continue`
    /// carries on from there. After any command that ran the target,
    /// rr-dialogue prints rr's current event number. Commands after a failing or
    /// interrupted one are not run.
    ///
    /// Only one `cmd` runs at a time; a second one fails at once with status 5.
    Cmd {
        /// A gdb command; `-` reads one command per line from stdin
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "GDB_COMMAND"
        )]
        cmds: Vec<String>,
    },
    /// Show the session's state
    Status,
    /// Stop the session, interrupting any running command
    Stop,
    #[command(name = "_daemon", hide = true)]
    Daemon {
        #[arg(long)]
        sdir: PathBuf,
        #[arg(long)]
        idle: f64,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        rr_args: Vec<String>,
    },
}

// --------------------------------------------------------------------------
// Protocol

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Debug)]
#[serde(rename_all = "lowercase")]
enum Status {
    Ok,
    Error,
    Exited,
    Busy,
    Interrupted,
}

impl Status {
    fn exit_code(self) -> i32 {
        match self {
            Status::Ok => EXIT_OK,
            Status::Error => EXIT_ERROR,
            Status::Exited => EXIT_NOSESSION,
            Status::Busy => EXIT_BUSY,
            Status::Interrupted => EXIT_INTERRUPTED,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Request {
    op: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    cmds: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pid: Option<u32>,
}

impl Request {
    fn new(op: &str) -> Self {
        Request {
            op: op.to_string(),
            cmds: Vec::new(),
            pid: None,
        }
    }
}

#[derive(Serialize, Deserialize, Default)]
struct Msg {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    out: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    done: Option<Status>,
}

// --------------------------------------------------------------------------
// Helpers

fn session_dir(name: &str) -> PathBuf {
    let base = std::env::var("RR_DIALOGUE_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("/tmp/rr-dialogue-{}", rustix::process::getuid().as_raw()));
    Path::new(&base).join(name)
}

/// Unix socket paths are limited to ~108 bytes; go through /proc if needed.
fn sock_addr(sdir: &Path) -> PathBuf {
    let path = sdir.join("sock");
    if path.as_os_str().len() < 100 {
        return path;
    }
    match File::open(sdir) {
        // The directory fd stays open for the life of the process.
        Ok(f) => PathBuf::from(format!("/proc/self/fd/{}/sock", f.into_raw_fd())),
        Err(_) => path,
    }
}

/// Decode the body of an MI C string (without the surrounding quotes).
fn mi_cstring(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'\\' && i + 1 < b.len() {
            let d = b[i + 1];
            if (b'0'..=b'7').contains(&d) {
                let mut j = i + 1;
                let mut v: u32 = 0;
                while j < b.len() && j < i + 4 && (b'0'..=b'7').contains(&b[j]) {
                    v = v * 8 + (b[j] - b'0') as u32;
                    j += 1;
                }
                out.push((v & 0xff) as u8);
                i = j;
                continue;
            }
            out.push(match d {
                b'n' => b'\n',
                b't' => b'\t',
                b'r' => b'\r',
                b'e' => 0x1b,
                b'a' => 0x07,
                b'b' => 0x08,
                b'f' => 0x0c,
                b'v' => 0x0b,
                other => other,
            });
            i += 2;
            continue;
        }
        out.push(c);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn mi_quote(s: &str) -> String {
    format!(
        "\"{}\"",
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
    )
}

fn kill(pid: i32, sig: Signal) {
    if let Some(pid) = Pid::from_raw(pid) {
        let _ = rustix::process::kill_process(pid, sig);
    }
}

fn process_exists(pid: i32) -> bool {
    Pid::from_raw(pid).is_some_and(|pid| rustix::process::test_kill_process(pid).is_ok())
}

/// rr's replay server is gdb's child; gdb outlives it if it dies.
fn has_live_child(pid: i32) -> bool {
    let Ok(tasks) = fs::read_dir(format!("/proc/{pid}/task")) else {
        return false;
    };
    for task in tasks.flatten() {
        let Ok(children) = fs::read_to_string(task.path().join("children")) else {
            continue;
        };
        for child in children.split_whitespace() {
            let Ok(stat) = fs::read_to_string(format!("/proc/{child}/stat")) else {
                continue;
            };
            if let Some((_, rest)) = stat.rsplit_once(')')
                && let Some(state) = rest.split_whitespace().next()
                && state != "Z"
                && state != "X"
            {
                return true;
            }
        }
    }
    false
}

fn now_plus(secs: f64) -> Instant {
    Instant::now() + Duration::from_secs_f64(secs)
}

// --------------------------------------------------------------------------
// Daemon

/// One connected client process.
struct Client {
    stream: Mutex<UnixStream>,
    gone: AtomicBool,
}

impl Client {
    fn send(&self, msg: &Msg) {
        if self.gone() {
            return;
        }
        let mut line = serde_json::to_string(msg).unwrap();
        line.push('\n');
        if self
            .stream
            .lock()
            .unwrap()
            .write_all(line.as_bytes())
            .is_err()
        {
            self.gone.store(true, Ordering::SeqCst);
        }
    }

    fn send_out(&self, text: String) {
        self.send(&Msg {
            out: Some(text),
            done: None,
        });
    }

    fn gone(&self) -> bool {
        self.gone.load(Ordering::SeqCst)
    }
}

/// The gdb command in progress.
struct Inflight {
    /// The MI token of the command, whose result record arrives in
    /// `State::results`. None for gdb's startup, which we didn't send.
    token: Option<u64>,
    /// `State::runs` when the command was sent; if it has gone up when the
    /// command finishes, the target ran and we report the current event.
    runs0: u64,
    /// `State::stops` when the command was sent; a command whose result is
    /// `^running` is done only once a later `*stopped` has arrived.
    stops0: u64,
    /// True while waiting for gdb to start up, which is done at gdb's first
    /// prompt with the target stopped.
    startup: bool,
}

/// The client request in progress.
struct Busy {
    cmd: String,
    start: Instant,
    pid: Option<u32>,
}

/// A pending interrupt.
struct Intr {
    since: Instant,
    sent: bool,
}

struct State {
    gdb_pid: i32,
    out: Vec<String>, // output not yet sent to a client
    results: HashMap<u64, (String, String)>,
    running: bool, // target running, per *running / *stopped
    runs: u64,     // count of *running records
    stops: u64,    // count of *stopped records
    prompts: u64,
    exited: bool,
    exit_status: Option<ExitStatus>, // gdb's, if reaped by the time it closed stdout
    next_token: u64,
    inflight: Option<Inflight>,
    busy: Option<Busy>,
    client: Option<Arc<Client>>, // the client that owns `busy`
    intr: Option<Intr>,
    startup_output: String,
    transcript: File,
    mi_log: File,
    stdin: ChildStdin,
}

type Guard<'a> = MutexGuard<'a, State>;

impl State {
    fn emit(&mut self, text: &str) {
        let _ = self.transcript.write_all(text.as_bytes());
        self.out.push(text.to_string());
    }

    /// Emit a note on its own line.
    fn note(&mut self, msg: &str) {
        if self.out.last().is_some_and(|o| !o.ends_with('\n')) {
            self.emit("\n");
        }
        self.emit(&format!("[{NAME}: {msg}]\n"));
    }

    fn take_output(&mut self) -> String {
        std::mem::take(&mut self.out).concat()
    }

    fn parse(&mut self, line: &str) {
        let trimmed = line.trim();
        if trimmed == "(gdb)" || trimmed == "(rr)" {
            self.prompts += 1;
            return;
        }
        if line.is_empty() {
            return;
        }
        let bytes = line.as_bytes();
        let c = bytes[0];
        if matches!(c, b'~' | b'@' | b'&')
            && line.len() >= 3
            && bytes[1] == b'"'
            && line.ends_with('"')
        {
            let text = mi_cstring(&line[2..line.len() - 1]);
            self.emit(&text);
            return;
        }
        if let Some(m) = RESULT_RE.captures(line) {
            let tok = m.get(1).and_then(|t| t.as_str().parse::<u64>().ok());
            let cls = &m[2];
            let rest = m.get(3).map_or("", |r| r.as_str());
            if cls == "error" {
                let msg = ERRMSG_RE
                    .captures(rest)
                    .map_or_else(|| rest.to_string(), |e| mi_cstring(&e[1]));
                // The same message usually also arrived on the & stream.
                if !self.out.iter().rev().take(3).any(|o| o.contains(&msg)) {
                    self.emit(&format!("{msg}\n"));
                }
            }
            if let Some(tok) = tok {
                self.results
                    .insert(tok, (cls.to_string(), rest.to_string()));
            }
            return;
        }
        if line.starts_with("*running") {
            self.running = true;
            self.runs += 1;
            if self.intr.as_ref().is_some_and(|i| !i.sent) {
                self.send_sigint();
            }
            return;
        }
        if line.starts_with("*stopped") {
            self.running = false;
            self.stops += 1;
            if let Some(r) = REASON_RE.captures(line)
                && matches!(&r[1], "exited" | "exited-normally" | "exited-signalled")
            {
                let msg = format!("target {}", &r[1]);
                self.note(&msg);
            }
            return;
        }
        if matches!(c, b'=' | b'*' | b'+') {
            return; // async notifications
        }
        self.emit(&format!("{line}\n")); // stray non-MI output
    }

    fn send(&mut self, mi: &str) -> u64 {
        let tok = self.next_token;
        self.next_token += 1;
        let data = format!("{tok}{mi}\n");
        let _ = self.mi_log.write_all(data.as_bytes());
        // If gdb is gone, the reader thread notices.
        let _ = self
            .stdin
            .write_all(data.as_bytes())
            .and_then(|_| self.stdin.flush());
        tok
    }

    fn start_cmd(&mut self, cmd: &str) {
        let _ = writeln!(self.transcript, "({NAME}) {cmd}");
        let token = self.send(&format!("-interpreter-exec console {}", mi_quote(cmd)));
        self.inflight = Some(Inflight {
            token: Some(token),
            runs0: self.runs,
            stops0: self.stops,
            startup: false,
        });
    }

    fn inflight_done(&self) -> bool {
        let Some(f) = &self.inflight else { return true };
        if self.exited {
            return true;
        }
        if f.startup {
            return self.prompts >= 1 && !self.running;
        }
        match f.token.and_then(|t| self.results.get(&t)) {
            None => false,
            Some((cls, _)) if cls == "running" => self.stops > f.stops0 && !self.running,
            Some(_) => !self.running,
        }
    }

    fn send_sigint(&mut self) {
        if let Some(i) = &mut self.intr {
            i.sent = true;
        }
        self.note("interrupting");
        kill(self.gdb_pid, Signal::INT); // gdb forwards it to rr
    }

    /// `client` asked to stop or disconnected.
    fn request_interrupt(&mut self, client: &Arc<Client>) {
        if self.busy.is_none() || !self.client.as_ref().is_some_and(|c| Arc::ptr_eq(c, client)) {
            return;
        }
        if self.intr.is_none() {
            self.intr = Some(Intr {
                since: Instant::now(),
                sent: false,
            });
            // If the target isn't running yet, the *running handler sends it;
            // if gdb is busy with a non-running command, handle_cmd sends it.
            if self.running {
                self.send_sigint();
            }
        }
    }

    /// Should a new command wait for the current request: the startup, or a
    /// command being interrupted or whose client is gone?
    fn winding_down(&self) -> bool {
        match &self.busy {
            None => false,
            Some(b) => {
                b.cmd == STARTUP
                    || self.intr.is_some()
                    || self.client.as_ref().is_some_and(|c| c.gone())
            }
        }
    }
}

struct Session {
    st: Mutex<State>,
    cv: Condvar,
    sdir: PathBuf,
    gdb_pid: i32,
    child: Mutex<Child>,
}

impl Session {
    fn new(sdir: &Path, rr_args: &[String]) -> io::Result<Arc<Session>> {
        let new_session_file = |name: &str| {
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(sdir.join(name))
        };
        let mut transcript = new_session_file("transcript.txt")?;
        let mi_log = new_session_file("gdb-mi.log")?;
        let rr = std::env::var("RR_DIALOGUE_RR").unwrap_or_else(|_| "rr".to_string());
        let mut argv: Vec<String> = vec![
            "replay".into(),
            "-i=mi".into(),
            "--tty".into(),
            sdir.join("replay-output.txt")
                .to_string_lossy()
                .into_owned(),
            "-o".into(),
            "-q".into(),
            "-o".into(),
            "-iex=set debuginfod enabled off".into(),
            "-o".into(),
            "-iex=set style enabled off".into(),
        ];
        argv.extend(rr_args.iter().cloned());
        writeln!(transcript, "### {NAME} start: {rr} {}", argv.join(" "))?;
        // rr runs gdb in the parent process and forks the replay server as a
        // child, so the child we spawn is gdb.
        let mut child = Command::new(&rr)
            .args(&argv)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(new_session_file("rr-stderr.txt")?)
            .process_group(0)
            .spawn()?;
        let gdb_pid = child.id() as i32;
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let state = State {
            gdb_pid,
            out: Vec::new(),
            results: HashMap::new(),
            running: false,
            runs: 0,
            stops: 0,
            prompts: 0,
            exited: false,
            exit_status: None,
            next_token: 1,
            inflight: None,
            busy: Some(Busy {
                cmd: STARTUP.into(),
                start: Instant::now(),
                pid: None,
            }),
            client: None,
            intr: None,
            startup_output: String::new(),
            transcript,
            mi_log,
            stdin,
        };
        let sess = Arc::new(Session {
            st: Mutex::new(state),
            cv: Condvar::new(),
            sdir: sdir.to_path_buf(),
            gdb_pid,
            child: Mutex::new(child),
        });
        let s = sess.clone();
        thread::spawn(move || s.reader(stdout));
        let s = sess.clone();
        thread::spawn(move || s.startup());
        Ok(sess)
    }

    fn lock(&self) -> Guard<'_> {
        self.st.lock().unwrap()
    }

    fn reader(&self, stdout: ChildStdout) {
        let mut r = BufReader::new(stdout);
        let mut buf = Vec::new();
        loop {
            buf.clear();
            match r.read_until(b'\n', &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            let mut g = self.lock();
            let _ = g.mi_log.write_all(&buf);
            let line = String::from_utf8_lossy(&buf);
            g.parse(line.trim_end_matches(['\r', '\n']));
            drop(g);
            self.cv.notify_all();
        }
        let status = self.reap_gdb(Duration::from_secs(5));
        let mut g = self.lock();
        g.exited = true;
        g.exit_status = status;
        drop(g);
        self.cv.notify_all();
    }

    /// Wait up to `timeout` for gdb to exit, without holding the child lock
    /// for long, so `shutdown` can still poll it.
    fn reap_gdb(&self, timeout: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Ok(Some(status)) = self.child.lock().unwrap().try_wait() {
                return Some(status);
            }
            if Instant::now() >= deadline {
                return None;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn wait_inflight<'a>(&self, g: Guard<'a>, deadline: Instant) -> (Guard<'a>, bool) {
        let timeout = deadline.saturating_duration_since(Instant::now());
        let (g, r) = self.cv.wait_timeout_while(g, timeout, |g| !g.inflight_done()).unwrap();
        (g, !r.timed_out())
    }

    /// Run a helper command and return its output instead of reporting it.
    fn run_quiet<'a>(&self, mut g: Guard<'a>, cmd: &str) -> (Guard<'a>, String) {
        let saved = std::mem::take(&mut g.out);
        g.start_cmd(cmd);
        let (mut g, _) = self.wait_inflight(g, now_plus(30.0));
        if let Some(t) = g.inflight.as_ref().and_then(|f| f.token) {
            g.results.remove(&t);
        }
        let text = std::mem::replace(&mut g.out, saved).concat();
        g.inflight = None;
        (g, text)
    }

    fn event_line<'a>(&self, g: Guard<'a>) -> Guard<'a> {
        let (mut g, text) = self.run_quiet(g, "when");
        let text = text.trim();
        let msg = match EVENT_RE.captures(text) {
            Some(m) => format!("rr event {}", &m[1]),
            None => format!("rr event {text}"),
        };
        g.note(&msg);
        g
    }

    /// The in-flight command has completed: report its status, and the
    /// current event if the target ran.
    fn finish<'a>(&self, mut g: Guard<'a>) -> (Guard<'a>, Status) {
        let f = g.inflight.take();
        if g.exited {
            let msg = match g.exit_status {
                Some(s) => match (s.code(), s.signal()) {
                    (Some(code), _) => format!("gdb exited with status {code}"),
                    (_, Some(sig)) => format!("gdb exited on signal {sig}"),
                    _ => format!("gdb exited ({s})"),
                },
                None => "gdb exited".to_string(),
            };
            g.note(&msg);
            return (g, Status::Exited);
        }
        let Some(f) = f else { return (g, Status::Ok) };
        let cls = f.token.and_then(|t| g.results.remove(&t)).map(|r| r.0);
        if g.runs > f.runs0 {
            g = self.event_line(g);
        }
        (
            g,
            if cls.as_deref() == Some("error") {
                Status::Error
            } else {
                Status::Ok
            },
        )
    }

    fn startup(&self) {
        let mut g = self.lock();
        g.inflight = Some(Inflight {
            token: None,
            runs0: 0,
            stops0: 0,
            startup: true,
        });
        g = self.cv.wait_while(g, |g| !g.inflight_done()).unwrap();
        g.inflight = None;
        if !g.exited {
            for c in GDB_SETUP {
                g = self.run_quiet(g, c).0;
            }
            g = self.event_line(g);
        }
        g.startup_output = g.take_output();
        g.busy = None;
        drop(g);
        self.cv.notify_all();
    }

    fn wait_for_startup<'a>(&self, mut g: Guard<'a>, client: &Client) -> Guard<'a> {
        let waiting = |g: &mut State| g.winding_down() && !client.gone() && !g.exited;
        if !waiting(&mut g) {
            return g;
        }
        if let Some(b) = g.busy.as_ref().filter(|b| b.cmd != STARTUP) {
            client.send_out(format!(
                "[{NAME}: waiting for the interrupted `{}` to stop]\n",
                b.cmd
            ));
        }
        self.cv.wait_while(g, waiting).unwrap()
    }

    // ---- request handlers (each runs on its connection's thread)

    fn handle_ready(&self, client: &Client) -> (String, Status) {
        let g = self.lock();
        let mut g = self.wait_for_startup(g, client);
        if g.exited {
            let out = g.startup_output.clone() + &g.take_output();
            return (out, Status::Exited);
        }
        (g.startup_output.clone(), Status::Ok)
    }

    fn handle_cmd(&self, req: &Request, client: &Arc<Client>) -> (String, Status) {
        let cmds = &req.cmds;
        {
            let g = self.lock();
            let mut g = self.wait_for_startup(g, client);
            if client.gone() {
                return (String::new(), Status::Exited);
            }
            if g.exited {
                return (
                    format!("[{NAME}: gdb has exited; `{NAME} stop`, then `{NAME} start` again]\n"),
                    Status::Exited,
                );
            }
            if !has_live_child(self.gdb_pid) {
                return (
                    format!(
                        "[{NAME}: the rr replay server has exited; see rr-stderr.txt, \
                         then `{NAME} stop` and `{NAME} start` again]\n"
                    ),
                    Status::Exited,
                );
            }
            if let Some(b) = &g.busy {
                let pid = b.pid.map_or("?".to_string(), |p| p.to_string());
                return (
                    format!(
                        "[{NAME}: another command is running: `{}` (for {}s, {NAME} pid {pid}); \
                         kill that {NAME} process to interrupt it]\n",
                        b.cmd,
                        b.start.elapsed().as_secs()
                    ),
                    Status::Busy,
                );
            }
            g.busy = Some(Busy {
                cmd: cmds.join("; "),
                start: Instant::now(),
                pid: req.pid,
            });
            g.client = Some(client.clone());
            g.intr = None;
            g.out.clear(); // stale output; it is already in the transcript
        }

        let mut status = Status::Ok;
        let mut ran = 0;
        for cmd in cmds {
            {
                let mut g = self.lock();
                if g.intr.is_some() || g.exited {
                    break;
                }
                g.start_cmd(cmd);
                ran += 1;
            }
            let mut done = false;
            while !done {
                let g = self.lock();
                let (mut g, d) = self.wait_inflight(g, now_plus(0.25));
                done = d;
                if !done
                    && !g.running
                    && g.intr
                        .as_ref()
                        .is_some_and(|i| !i.sent && i.since.elapsed() > Duration::from_millis(500))
                {
                    g.send_sigint(); // a long gdb-side command
                }
                if done {
                    let (g2, s) = self.finish(g);
                    g = g2;
                    status = s;
                }
                let chunk = g.take_output();
                drop(g);
                if !chunk.is_empty() {
                    client.send_out(chunk);
                }
            }
            if status != Status::Ok {
                break;
            }
        }

        let mut g = self.lock();
        // An interrupted gdb-side command reports an error ("Quit").
        if g.intr.is_some() && matches!(status, Status::Ok | Status::Error) {
            status = Status::Interrupted;
        }
        if ran < cmds.len() {
            let msg = format!("not run: {}", cmds[ran..].join("; "));
            g.note(&msg);
        }
        let out = g.take_output();
        g.busy = None;
        g.client = None;
        g.intr = None;
        drop(g);
        self.cv.notify_all();
        (out, status)
    }

    fn handle_status(&self) -> (String, Status) {
        #[derive(Serialize)]
        struct St {
            session_dir: String,
            gdb_pid: i32,
            gdb_exited: bool,
            rr_alive: bool,
            target_running: bool,
            #[serde(skip_serializing_if = "Option::is_none")]
            busy: Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            busy_seconds: Option<u64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            busy_pid: Option<u32>,
        }
        let g = self.lock();
        let st = St {
            session_dir: self.sdir.to_string_lossy().into_owned(),
            gdb_pid: self.gdb_pid,
            gdb_exited: g.exited,
            rr_alive: has_live_child(self.gdb_pid),
            target_running: g.running,
            busy: g.busy.as_ref().map(|b| b.cmd.clone()),
            busy_seconds: g.busy.as_ref().map(|b| b.start.elapsed().as_secs()),
            busy_pid: g.busy.as_ref().and_then(|b| b.pid),
        };
        (
            serde_json::to_string_pretty(&st).unwrap() + "\n",
            Status::Ok,
        )
    }

    fn shutdown(&self) {
        {
            let mut g = self.lock();
            // Interrupt a running command (not the startup) and let it
            // finish, so its client gets the usual report.
            if g.busy.as_ref().is_some_and(|b| b.cmd != STARTUP) {
                if g.intr.is_none() {
                    g.note(&format!("interrupted by `{NAME} stop`"));
                    g.intr = Some(Intr {
                        since: Instant::now(),
                        sent: false,
                    });
                    // As in request_interrupt: handle_cmd sends it for a
                    // gdb-side command.
                    if g.running {
                        g.send_sigint();
                    }
                }
                g = self
                    .cv
                    .wait_timeout_while(g, Duration::from_secs(15), |g| g.busy.is_some() && !g.exited)
                    .unwrap()
                    .0;
            }
            if !g.exited {
                // Never interrupt twice: gdb answers a second SIGINT by
                // giving up on the target. If an interrupt hasn't landed
                // within the grace period above, just exit.
                if g.running && g.intr.is_none() {
                    kill(self.gdb_pid, Signal::INT);
                    g = self
                        .cv
                        .wait_timeout_while(g, Duration::from_secs(10), |g| g.running && !g.exited)
                        .unwrap()
                        .0;
                }
                g.send("-gdb-exit");
            }
        }
        self.reap_gdb(Duration::from_secs(10));
        if let Some(pgid) = Pid::from_raw(self.gdb_pid) {
            let _ = rustix::process::kill_process_group(pgid, Signal::KILL);
        }
        let _ = self.child.lock().unwrap().try_wait();
    }
}

/// Further lines from a `cmd`/`ready` client are interrupt requests; EOF means
/// the client went away, which also interrupts.
fn watch(sess: Arc<Session>, client: Arc<Client>, mut reader: BufReader<UnixStream>) {
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        if line.contains("interrupt") {
            sess.lock().request_interrupt(&client);
            sess.cv.notify_all();
        }
    }
    client.gone.store(true, Ordering::SeqCst);
    sess.lock().request_interrupt(&client);
    sess.cv.notify_all();
}

fn serve(sess: Arc<Session>, conn: UnixStream, stop: Arc<AtomicBool>) {
    let Ok(writer) = conn.try_clone() else { return };
    let client = Arc::new(Client {
        stream: Mutex::new(writer),
        gone: AtomicBool::new(false),
    });
    let mut reader = BufReader::new(conn);
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return;
    }
    let Ok(req) = serde_json::from_str::<Request>(&line) else {
        return;
    };
    if req.op == "cmd" || req.op == "ready" {
        let (s, c) = (sess.clone(), client.clone());
        thread::spawn(move || watch(s, c, reader));
    }
    let (out, status) = match req.op.as_str() {
        "stop" => {
            stop.store(true, Ordering::SeqCst);
            (format!("[{NAME}: session stopped]\n"), Status::Ok)
        }
        "cmd" => sess.handle_cmd(&req, &client),
        "ready" => sess.handle_ready(&client),
        "status" => sess.handle_status(),
        _ => (format!("[{NAME}: bad request]\n"), Status::Error),
    };
    if !out.is_empty() {
        client.send_out(out);
    }
    client.send(&Msg {
        out: None,
        done: Some(status),
    });
}

fn daemon_main(sdir: &Path, rr_args: &[String], idle: f64) -> io::Result<()> {
    let _ = fs::remove_file(sdir.join("sock"));
    let listener = UnixListener::bind(sock_addr(sdir))?;
    listener.set_nonblocking(true)?;
    fs::write(sdir.join("daemon.pid"), format!("{}\n", std::process::id()))?;
    let sess = Session::new(sdir, rr_args)?;
    let stop = Arc::new(AtomicBool::new(false));
    let last = Arc::new(Mutex::new(Instant::now()));
    let active = Arc::new(AtomicUsize::new(0)); // connections being served
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((conn, _)) => {
                *last.lock().unwrap() = Instant::now();
                let _ = conn.set_nonblocking(false);
                let (s, st, l, a) = (sess.clone(), stop.clone(), last.clone(), active.clone());
                a.fetch_add(1, Ordering::SeqCst);
                thread::spawn(move || {
                    serve(s, conn, st);
                    *l.lock().unwrap() = Instant::now();
                    a.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(SOCKET_LISTENER_POLL_INTERVAL);
                let (busy, exited) = {
                    let g = sess.lock();
                    (g.busy.is_some(), g.exited)
                };
                let mut last = last.lock().unwrap();
                let quiet = last.elapsed().as_secs_f64();
                if busy {
                    *last = Instant::now();
                } else if quiet > idle {
                    let _ = writeln!(
                        sess.lock().transcript,
                        "### {NAME}: idle for {idle}s, exiting"
                    );
                    break;
                } else if exited && quiet > 60.0 {
                    break;
                }
            }
            Err(_) => thread::sleep(Duration::from_millis(100)),
        }
    }
    drop(listener);
    let _ = fs::remove_file(sdir.join("sock"));
    sess.shutdown();
    // Let every client get its final message before the process exits.
    let deadline = now_plus(5.0);
    while active.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

// --------------------------------------------------------------------------
// Client

/// Writes output as it arrives, ending with a newline. If stdout goes away
/// (e.g. a closed pipe), keeps consuming output so the request still finishes.
struct Printer {
    last: u8,
    broken: bool,
}

impl Printer {
    fn new() -> Self {
        Printer {
            last: b'\n',
            broken: false,
        }
    }

    fn out(&mut self, text: &str) {
        if self.broken {
            return;
        }
        let mut so = io::stdout().lock();
        if so
            .write_all(text.as_bytes())
            .and_then(|_| so.flush())
            .is_err()
        {
            self.broken = true;
        }
    }

    fn write(&mut self, text: &str) {
        if let Some(&b) = text.as_bytes().last() {
            self.out(text);
            self.last = b;
        }
    }

    fn finish(&mut self) {
        if self.last != b'\n' {
            self.out("\n");
        }
    }
}

fn connect(sdir: &Path) -> Option<UnixStream> {
    UnixStream::connect(sock_addr(sdir)).ok()
}

/// Send a request and stream its output. `on_signal(stream, count)` runs on
/// SIGINT/SIGTERM/SIGHUP. Returns the final status, or None if there is no
/// session.
fn run_request<F>(sdir: &Path, req: &Request, on_signal: F) -> Option<Status>
where
    F: Fn(&UnixStream, u32) + Send + 'static,
{
    let mut stream = connect(sdir)?;
    let sig_stream = stream.try_clone().ok()?;
    let mut signals =
        Signals::new([SIGINT, SIGTERM, SIGHUP]).expect("cannot install signal handlers");
    thread::spawn(move || {
        let mut count = 0;
        for _ in signals.forever() {
            count += 1;
            on_signal(&sig_stream, count);
        }
    });
    let mut line = serde_json::to_string(req).unwrap();
    line.push('\n');
    stream.write_all(line.as_bytes()).ok()?;
    let mut printer = Printer::new();
    let mut status = None;
    for line in BufReader::new(&stream).lines() {
        let Ok(line) = line else { break };
        let Ok(msg) = serde_json::from_str::<Msg>(&line) else {
            continue;
        };
        if let Some(out) = msg.out {
            printer.write(&out);
        }
        if let Some(done) = msg.done {
            status = Some(done);
            break;
        }
    }
    let status = status.unwrap_or_else(|| {
        printer.write(&format!("[{NAME}: the session daemon went away]\n"));
        Status::Exited
    });
    printer.finish();
    Some(status)
}

fn interrupt_on_signal(mut stream: &UnixStream, count: u32) {
    if count > 1 || stream.write_all(b"{\"op\": \"interrupt\"}\n").is_err() {
        std::process::exit(EXIT_INTERRUPTED);
    }
}

fn no_session() -> i32 {
    println!("[{NAME}: no session running; use `{NAME} start`]");
    EXIT_NOSESSION
}

fn start(session: &str, sdir: &Path, idle: f64, rr_args: &[String]) -> io::Result<i32> {
    fs::create_dir_all(sdir)?;
    if connect(sdir).is_some() {
        println!("[{NAME}: session {session:?} is already running; `{NAME} stop` it first]");
        return Ok(EXIT_USAGE);
    }
    for f in [
        "transcript.txt",
        "gdb-mi.log",
        "replay-output.txt",
        "rr-stderr.txt",
        "sock",
    ] {
        let _ = fs::remove_file(sdir.join(f));
    }
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .open(sdir.join("daemon.log"))?;
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.arg("_daemon")
        .arg("--sdir")
        .arg(sdir)
        .arg("--idle")
        .arg(idle.to_string())
        .arg("--")
        .args(rr_args)
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    // Detach the daemon from our session and terminal.
    unsafe {
        cmd.pre_exec(|| {
            let _ = rustix::process::setsid();
            Ok(())
        });
    }
    cmd.spawn()?;
    for _ in 0..300 {
        if sdir.join("sock").exists() {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    let status = run_request(sdir, &Request::new("ready"), |_, _| {
        println!(
            "\n[{NAME}: the replay keeps starting in the background; the next `{NAME} cmd` will wait for it]"
        );
        std::process::exit(EXIT_INTERRUPTED);
    });
    let Some(status) = status else {
        println!(
            "[{NAME}: the session daemon failed to start; see {}]",
            sdir.join("daemon.log").display()
        );
        return Ok(EXIT_NOSESSION);
    };
    if status == Status::Ok {
        println!(
            "[{NAME}: session {session:?} ready; replay output goes to {}]",
            sdir.join("replay-output.txt").display()
        );
    } else if let Ok(err) = fs::read_to_string(sdir.join("rr-stderr.txt")) {
        let mut from = err.len().saturating_sub(4000);
        while !err.is_char_boundary(from) {
            from += 1;
        }
        print!("{}", &err[from..]);
    }
    Ok(status.exit_code())
}

fn stop(sdir: &Path) -> i32 {
    if run_request(sdir, &Request::new("stop"), |_, _| {}).is_none() {
        return no_session();
    }
    // Wait for the daemon (and with it rr and gdb) to go away.
    if let Ok(pid) = fs::read_to_string(sdir.join("daemon.pid"))
        && let Ok(pid) = pid.trim().parse::<i32>()
    {
        for _ in 0..300 {
            if !process_exists(pid) {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
    EXIT_OK
}

fn real_main() -> io::Result<i32> {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            let _ = e.print();
            return Ok(if e.use_stderr() { EXIT_USAGE } else { EXIT_OK });
        }
    };
    let sdir = session_dir(&cli.session);
    match cli.op {
        Op::Daemon {
            sdir,
            idle,
            rr_args,
        } => {
            daemon_main(&sdir, &rr_args, idle)?;
            Ok(EXIT_OK)
        }
        Op::Start { idle, rr_args } => start(&cli.session, &sdir, idle, &rr_args),
        Op::Cmd { cmds } => {
            let cmds = if cmds == ["-"] {
                io::stdin()
                    .lines()
                    .map_while(Result::ok)
                    .filter(|l| !l.trim().is_empty())
                    .collect()
            } else {
                cmds
            };
            if cmds.is_empty() {
                eprintln!("{NAME} cmd: error: no gdb command given");
                return Ok(EXIT_USAGE);
            }
            let req = Request {
                op: "cmd".into(),
                cmds,
                pid: Some(std::process::id()),
            };
            Ok(run_request(&sdir, &req, interrupt_on_signal)
                .map_or_else(no_session, Status::exit_code))
        }
        Op::Status => Ok(run_request(&sdir, &Request::new("status"), |_, _| {
            std::process::exit(EXIT_INTERRUPTED)
        })
        .map_or_else(no_session, Status::exit_code)),
        Op::Stop => Ok(stop(&sdir)),
    }
}

fn main() {
    let code = real_main().unwrap_or_else(|e| {
        eprintln!("{NAME}: {e}");
        1
    });
    std::process::exit(code);
}
