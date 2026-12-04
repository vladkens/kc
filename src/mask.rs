// Copyright (c) vladkens | MIT License | https://github.com/vladkens/kc
//! A command run with the values kc gave it masked in its output, as `op run` masks them: a
//! command that prints a key doesn't put it in an agent's chat or a log.

use std::cmp::Reverse;
use std::fs::File;
use std::io::{self, IsTerminal, PipeReader, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, IntoRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::{mem, thread};

/// Values shorter than this stay as they are: masking them would garble the output.
const MIN: usize = 4;

static CHILD: AtomicI32 = AtomicI32::new(0);
static TTY: AtomicI32 = AtomicI32::new(-1);
const SIGNALS: [i32; 4] = [libc::SIGINT, libc::SIGQUIT, libc::SIGTERM, libc::SIGHUP];

/// Runs `command` with its stdout and stderr, those that aren't a terminal, passed on through kc
/// with each value replaced by `<kc:NAME>`.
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

  let mut child = command.spawn()?;
  drop(command);

  // Ctrl+C reaches the command from the terminal; kc stays to pass on the rest of its output.
  CHILD.store(child.id() as i32, Ordering::Relaxed);
  if let Ok(x) = File::open("/dev/tty") {
    TTY.store(x.into_raw_fd(), Ordering::Relaxed);
  }

  let forward = forward as extern "C" fn(i32) as libc::sighandler_t;
  // SAFETY: set after the spawn, so the command keeps the default handlers; forward only kills.
  for x in SIGNALS {
    unsafe { libc::signal(x, forward) };
  }

  let out = child.stdout.take().map(|x| PipeReader::from(OwnedFd::from(x))).or(shared);
  let err = child.stderr.take().map(|x| PipeReader::from(OwnedFd::from(x)));
  let mask = Mask::new(values);
  let copied = thread::scope(|s| {
    let out = out.map(|x| s.spawn(|| mask.copy(x, io::stdout())));
    let err = err.map(|x| s.spawn(|| mask.copy(x, io::stderr())));
    [out, err].into_iter().flatten().map(|x| x.join().expect("copy panicked")).collect::<Vec<_>>()
  });

  // A closed pipe, as `| head` closes it, ends the command by SIGPIPE, as it would without kc.
  for e in copied.into_iter().filter_map(Result::err) {
    if e.kind() != io::ErrorKind::BrokenPipe {
      let _ = writeln!(io::stderr(), "kc: cannot pass on the output: {e}");
    }
  }

  // Waited for unreaped, so its ID can't go to another process while forward may still use it.
  // SAFETY: waitid only writes to info; the default handlers are restored once it has ended.
  unsafe {
    let mut info = mem::zeroed();
    libc::waitid(libc::P_PID, child.id(), &mut info, libc::WEXITED | libc::WNOWAIT);
    for x in SIGNALS {
      libc::signal(x, libc::SIG_DFL);
    }
  }

  child.wait()
}

/// Passes a signal on to the command, but Ctrl+C or Ctrl+\ when the terminal sent it to both.
extern "C" fn forward(signal: i32) {
  let keys = matches!(signal, libc::SIGINT | libc::SIGQUIT);
  // SAFETY: kill, tcgetpgrp and getpgrp take plain integers and are async-signal-safe.
  unsafe {
    if !keys || libc::tcgetpgrp(TTY.load(Ordering::Relaxed)) != libc::getpgrp() {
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

/// The values to mask with what replaces each, the longest first, so it wins over one inside it.
struct Mask(Vec<(Vec<u8>, Vec<u8>)>);

impl Mask {
  fn new(values: Vec<(String, Vec<u8>)>) -> Mask {
    let values = values.into_iter().filter(|(_, x)| x.len() >= MIN);
    let mut values: Vec<_> = values.map(|(k, x)| (x, format!("<kc:{k}>").into_bytes())).collect();
    values.sort_by_key(|(x, _)| Reverse(x.len()));
    Mask(values)
  }

  /// Copies `from` to `to` as it comes, holding back only what may begin a value cut by a read.
  fn copy(&self, mut from: impl Read, mut to: impl Write) -> io::Result<()> {
    let mut buf = Vec::new();
    let mut chunk = [0; 8192];
    loop {
      let n = match from.read(&mut chunk) {
        Ok(0) => break,
        Ok(n) => n,
        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
        Err(e) => return Err(e),
      };

      buf.extend_from_slice(&chunk[..n]);
      let (out, held) = self.replace(&buf, false);
      to.write_all(&out)?;
      to.flush()?;
      buf.drain(..buf.len() - held);
    }

    to.write_all(&self.replace(&buf, true).0)?;
    to.flush()
  }

  /// `x` with the values replaced, and the length of its end held back unless `end`.
  fn replace(&self, x: &[u8], end: bool) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(x.len());
    let mut i = 0;
    while i < x.len() {
      // Held back before a value is replaced, as it may be the start of a longer one.
      let rest = &x[i..];
      if !end && self.0.iter().any(|(x, _)| x.len() > rest.len() && x.starts_with(rest)) {
        return (out, rest.len());
      }

      if let Some((value, name)) = self.0.iter().find(|(x, _)| rest.starts_with(x)) {
        out.extend_from_slice(name);
        i += value.len();
        continue;
      }

      out.push(x[i]);
      i += 1;
    }

    (out, 0)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// A reader that gives one chunk a read, as a pipe may.
  struct Chunks(Vec<&'static str>);

  impl Read for Chunks {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
      if self.0.is_empty() {
        return Ok(0);
      }

      let x = self.0.remove(0).as_bytes();
      buf[..x.len()].copy_from_slice(x);
      Ok(x.len())
    }
  }

  fn masked(values: &[(&str, &str)], chunks: &[&'static str]) -> String {
    let values = values.iter().map(|(k, x)| (k.to_string(), x.as_bytes().to_vec())).collect();
    let mut out = Vec::new();
    Mask::new(values).copy(Chunks(chunks.to_vec()), &mut out).unwrap();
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
    assert_eq!(mask.replace(b"line\n", false), (b"line\n".to_vec(), 0));
    assert_eq!(mask.replace(b"x hf", false), (b"x ".to_vec(), 2));
  }
}
