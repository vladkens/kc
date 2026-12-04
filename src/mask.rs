// Copyright (c) vladkens | MIT License | https://github.com/vladkens/kc
//! A command's output with the values kc gave it masked, as `op run` masks them.

use std::cell::Cell;
use std::cmp::Reverse;
use std::fs::File;
use std::io::{self, IsTerminal, PipeReader, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, IntoRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Duration;
use std::{mem, ptr, thread};

/// Values shorter than this stay as they are: masking them would garble the output.
const MIN: usize = 4;

/// Milliseconds of quiet after which a prompt's last letters, held back as a value's start, go out.
const IDLE: i32 = 100;

static CHILD: AtomicI32 = AtomicI32::new(0);
static TTY: AtomicI32 = AtomicI32::new(-1);
const SIGNALS: [i32; 7] = [
  libc::SIGINT,
  libc::SIGQUIT,
  libc::SIGTERM,
  libc::SIGHUP,
  libc::SIGUSR1,
  libc::SIGUSR2,
  libc::SIGALRM,
];

/// Runs `command` with each value in its stdout and stderr, those not a terminal, as `<kc:NAME>`.
pub fn run(mut command: Command, values: Vec<(String, Vec<u8>)>) -> io::Result<ExitStatus> {
  let pipe = |tty: bool| if tty { Stdio::inherit() } else { Stdio::piped() };
  command.stdout(pipe(io::stdout().is_terminal())).stderr(pipe(io::stderr().is_terminal()));

  // Under 2>&1 one pipe takes both streams, so their lines keep the command's order.
  let mut shared = None;
  if one_file() {
    let (reader, writer) = io::pipe()?;
    command.stdout(writer.try_clone()?).stderr(writer);
    shared = Some(reader);
  }

  // kc's ends of the pipes close with the command, so the pipes end when the command does.
  let mut child = command.spawn()?;
  drop(command);

  // Ctrl+C reaches the command from the terminal; kc stays to pass on the rest of its output.
  let pid = child.id() as i32;
  CHILD.store(pid, Ordering::Relaxed);
  if let Ok(x) = File::open("/dev/tty") {
    TTY.store(x.into_raw_fd(), Ordering::Relaxed);
  }

  // SAFETY: set after the spawn, so the command keeps the default handlers; forward only kills.
  unsafe {
    let mut act: libc::sigaction = mem::zeroed();
    act.sa_sigaction = forward as extern "C" fn(i32, *mut libc::siginfo_t, *mut libc::c_void) as _;
    act.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
    for x in SIGNALS {
      libc::sigaction(x, &act, ptr::null_mut());
    }
  }

  let out = child.stdout.take().map(|x| PipeReader::from(OwnedFd::from(x))).or(shared);
  let err = child.stderr.take().map(|x| PipeReader::from(OwnedFd::from(x)));
  let out = out.map(|x| Stream::new(x, 1));
  let err = err.map(|x| Stream::new(x, 2));
  let mut streams: Vec<Stream> = out.into_iter().chain(err).collect();
  let mask = Mask::new(values);

  // Ended with its pipes held by what it left running: kc exits, a fork of it passes the rest on.
  if pump(&mask, &mut streams, Some(pid)) {
    // SAFETY: the copy only reads, writes and exits, with no lock of Security's threads it
    // needs (libSystem's fork handlers reset malloc); it ignores the signals the group gets.
    let fork = unsafe { libc::fork() };
    if fork < 0 {
      pump(&mask, &mut streams, None);
    } else if fork == 0 {
      for x in SIGNALS {
        unsafe { libc::signal(x, libc::SIG_IGN) };
      }

      // It keeps only the outputs it writes, so no one waits on it for the others or for stdin.
      if let Ok(null) = File::options().read(true).write(true).open("/dev/null") {
        for fd in [0, 1, 2].into_iter().filter(|x| !streams.iter().any(|s| s.fd == *x)) {
          unsafe { libc::dup2(null.as_raw_fd(), fd) };
        }
      }

      unsafe { libc::close(TTY.load(Ordering::Relaxed)) };
      pump(&mask, &mut streams, None);
      unsafe { libc::_exit(0) };
    }
  }

  drop(streams);
  if mask.hit.get() {
    let _ =
      writeln!(io::stderr(), "kc: a key in the output shows as <kc:NAME>; --no-mask keeps it");
  }

  // Waited for unreaped, so its ID can't go to another process while forward may still use it.
  while !exited(pid, true) {
    thread::sleep(Duration::from_millis(IDLE as u64));
  }

  // SAFETY: the command has ended, so no signal is passed on any more.
  for x in SIGNALS {
    unsafe { libc::signal(x, libc::SIG_DFL) };
  }

  child.wait()
}

/// Passes a signal on to the command, but Ctrl+C or Ctrl+\ when the terminal sent it to both.
extern "C" fn forward(signal: i32, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
  let keys = matches!(signal, libc::SIGINT | libc::SIGQUIT);
  // SAFETY: info is the kernel's; the calls take plain integers and only ask the kernel.
  unsafe {
    // A terminal's key comes from its side, another session (checked: si_pid, si_code 0 as kill),
    // which is still there: a sender that has exited was a kill.
    let foreground = libc::tcgetpgrp(TTY.load(Ordering::Relaxed)) == libc::getpgrp();
    let session = libc::getsid((*info).si_pid);
    let terminal = keys && foreground && session != -1 && session != libc::getsid(0);
    if !terminal {
      libc::kill(CHILD.load(Ordering::Relaxed), signal);
    }
  }
}

/// Whether stdout and stderr are one file, as under `2>&1`.
fn one_file() -> bool {
  let id = |x: BorrowedFd| -> Option<(u64, u64)> {
    let x = File::from(x.try_clone_to_owned().ok()?).metadata().ok()?;
    Some((x.dev(), x.ino()))
  };

  let out = id(io::stdout().as_fd());
  out.is_some() && out == id(io::stderr().as_fd())
}

/// Whether the command `pid` has exited, left unreaped; waits for it to change if `block`.
fn exited(pid: i32, block: bool) -> bool {
  let flags = libc::WEXITED | libc::WNOWAIT | if block { 0 } else { libc::WNOHANG };
  // SAFETY: waitid only writes to info.
  let info = unsafe {
    let mut info: libc::siginfo_t = mem::zeroed();
    let done = libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, flags) == 0;
    if !done || info.si_pid != pid {
      return false;
    }

    info
  };

  // macOS's waitid answers WEXITED for a stopped command too (seen here, go#19314).
  matches!(info.si_code, libc::CLD_EXITED | libc::CLD_KILLED | libc::CLD_DUMPED)
}

/// Passes the streams on till they close; true once the command `pid` exited, with them drained.
fn pump(mask: &Mask, streams: &mut Vec<Stream>, pid: Option<i32>) -> bool {
  let mut chunk = [0; 8192];
  while !streams.is_empty() {
    let ended = pid.is_some_and(|x| exited(x, false));
    let held = streams.iter().any(Stream::short);
    let wait = match (pid, ended) {
      (_, true) => 0,
      (None, _) if !held => -1,
      _ => IDLE,
    };

    let fd = |x: &Stream| libc::pollfd { fd: x.from.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    let mut fds: Vec<_> = streams.iter().map(fd).collect();
    // SAFETY: poll writes only to the fds.len() entries of fds.
    let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, wait) };
    if n == 0 {
      streams.retain_mut(|x| !x.short() || x.release());
    }

    if ended && n == 0 {
      return true;
    }

    for (i, x) in fds.iter().enumerate().rev() {
      if x.revents != 0 && !streams[i].pass(mask, &mut chunk) {
        streams.remove(i);
      }
    }
  }

  false
}

/// A pipe from the command and where its output goes: kc's stdout or stderr.
struct Stream {
  from: PipeReader,
  fd: i32,
  to: Box<dyn Write>,
  /// What's held back as it may begin a value cut by a read.
  held: Vec<u8>,
  /// The bytes of `held` a pause let out, kept so the rest of a value they begin is masked.
  sent: usize,
}

impl Stream {
  fn new(from: PipeReader, fd: i32) -> Stream {
    let to: Box<dyn Write> = if fd == 1 { Box::new(io::stdout()) } else { Box::new(io::stderr()) };
    Stream { from, fd, to, held: vec![], sent: 0 }
  }

  /// Whether what's held back and not let out is too short to tell a key from a prompt's end.
  fn short(&self) -> bool {
    self.sent < self.held.len() && self.held.len() < MIN
  }

  /// Lets out what's held back after a pause: a prompt's end more likely than a key's start.
  fn release(&mut self) -> bool {
    let done = self.to.write_all(&self.held[self.sent..]).and_then(|()| self.to.flush());
    self.sent = self.held.len();
    written(done)
  }

  /// Reads what's there and passes it on masked; false once the pipe or the output is closed.
  fn pass(&mut self, mask: &Mask, chunk: &mut [u8]) -> bool {
    let n = match self.from.read(chunk) {
      Ok(n) => n,
      Err(e) if e.kind() == io::ErrorKind::Interrupted => return true,
      Err(_) => 0,
    };

    self.write(mask, &chunk[..n]) && n > 0
  }

  /// Writes `chunk` masked, or all that's held back if it's empty; false if the output is closed.
  fn write(&mut self, mask: &Mask, chunk: &[u8]) -> bool {
    written(mask.feed(&mut self.held, &mut self.sent, chunk, &mut self.to))
  }
}

/// Whether a write went out; an error but a closed pipe is reported.
fn written(done: io::Result<()>) -> bool {
  match done {
    Ok(()) => true,
    // A closed pipe, as `| head` closes it, ends the command by SIGPIPE, as it would without kc.
    Err(e) if e.kind() == io::ErrorKind::BrokenPipe => false,
    Err(e) => {
      let _ = writeln!(io::stderr(), "kc: cannot pass on the output: {e}");
      false
    }
  }
}

/// The values to mask with what replaces each, the longest first, and if one was replaced.
struct Mask {
  values: Vec<(Vec<u8>, Vec<u8>)>,
  hit: Cell<bool>,
}

impl Mask {
  fn new(values: Vec<(String, Vec<u8>)>) -> Mask {
    let values = values.into_iter().filter(|(_, x)| x.len() >= MIN);
    let mut values: Vec<_> = values.map(|(k, x)| (x, format!("<kc:{k}>").into_bytes())).collect();
    values.sort_by_key(|(x, _)| Reverse(x.len()));
    Mask { values, hit: Cell::new(false) }
  }

  /// Writes `held` past its `sent` bytes and `chunk` masked, keeping back a value's start.
  fn feed(
    &self,
    held: &mut Vec<u8>,
    sent: &mut usize,
    chunk: &[u8],
    to: &mut impl Write,
  ) -> io::Result<()> {
    held.extend_from_slice(chunk);
    let (out, n) = self.replace(held, *sent, chunk.is_empty());
    to.write_all(&out)?;
    to.flush()?;
    let cut = held.len() - n;
    held.drain(..cut);
    *sent = sent.saturating_sub(cut);
    Ok(())
  }

  /// `x` past its `sent` bytes with the values replaced, and the length held back unless `end`.
  fn replace(&self, x: &[u8], sent: usize, end: bool) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(x.len());
    let mut i = 0;
    while i < x.len() {
      // Held back before a value is replaced, as it may be the start of a longer one.
      let rest = &x[i..];
      if !end && self.values.iter().any(|(x, _)| x.len() > rest.len() && x.starts_with(rest)) {
        return (out, rest.len());
      }

      if let Some((value, name)) = self.values.iter().find(|(x, _)| rest.starts_with(x)) {
        self.hit.set(true);
        out.extend_from_slice(name);
        i += value.len();
        continue;
      }

      if i >= sent {
        out.push(x[i]);
      }

      i += 1;
    }

    (out, 0)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// `chunks` passed through the mask one read each, then the end.
  fn masked(values: &[(&str, &str)], chunks: &[&str]) -> String {
    let values = values.iter().map(|(k, x)| (k.to_string(), x.as_bytes().to_vec())).collect();
    let mask = Mask::new(values);
    let (mut held, mut sent, mut out) = (Vec::new(), 0, Vec::new());
    for x in chunks.iter().chain([&""]) {
      mask.feed(&mut held, &mut sent, x.as_bytes(), &mut out).unwrap();
    }

    String::from_utf8(out).unwrap()
  }

  #[test]
  fn masks_values() {
    let values = [("A", "hf_secret"), ("B", "pass word")];
    assert_eq!(masked(&values, &["token=hf_secret\n"]), "token=<kc:A>\n");
    assert_eq!(masked(&values, &["hf_secrethf_secret pass word"]), "<kc:A><kc:A> <kc:B>");
    assert_eq!(masked(&values, &["nothing here\n"]), "nothing here\n");
  }

  #[test]
  fn a_value_cut_by_reads_is_masked() {
    let values = [("A", "hf_secret")];
    assert_eq!(masked(&values, &["x hf_", "sec", "ret y"]), "x <kc:A> y");
    assert_eq!(masked(&values, &["x hf_", "sex"]), "x hf_sex");
    assert_eq!(masked(&values, &["x hf_sec"]), "x hf_sec");
  }

  #[test]
  fn the_longest_value_wins_and_short_ones_stay() {
    let values = [("A", "abcd"), ("B", "abcdef"), ("C", "abc")];
    assert_eq!(masked(&values, &["abcdef abcd abc"]), "<kc:B> <kc:A> abc");
  }

  #[test]
  fn a_value_that_begins_a_longer_one_waits_for_it() {
    let values = [("A", "abcd"), ("B", "abcdefgh")];
    assert_eq!(masked(&values, &["abcdef", "gh"]), "<kc:B>");
    assert_eq!(masked(&values, &["ab", "cd", "efgh"]), "<kc:B>");
    assert_eq!(masked(&values, &["abcdef", "xx"]), "<kc:A>efxx");
    assert_eq!(masked(&values, &["abcd"]), "<kc:A>");
  }

  #[test]
  fn what_isnt_a_value_goes_on_at_once() {
    let mask = Mask::new(vec![("A".into(), b"hf_secret".to_vec())]);
    assert_eq!(mask.replace(b"line\n", 0, false), (b"line\n".to_vec(), 0));
    assert_eq!(mask.replace(b"x hf", 0, false), (b"x ".to_vec(), 2));
  }

  #[test]
  fn a_key_let_out_by_a_pause_has_its_rest_masked() {
    let mask = Mask::new(vec![("A".into(), b"hf_secret".to_vec())]);
    for (rest, want) in [("_secret y", "x hf<kc:A> y"), ("x", "x hfx")] {
      let (mut held, mut sent, mut out) = (Vec::new(), 0, Vec::new());
      mask.feed(&mut held, &mut sent, b"x hf", &mut out).unwrap();
      out.extend_from_slice(&held);
      sent = held.len();
      mask.feed(&mut held, &mut sent, rest.as_bytes(), &mut out).unwrap();
      mask.feed(&mut held, &mut sent, b"", &mut out).unwrap();
      assert_eq!(String::from_utf8(out).unwrap(), want);
    }
  }
}
