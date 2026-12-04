// Copyright (c) vladkens | MIT License | https://github.com/vladkens/kc
//! A command run with the values kc gave it masked in its output, as `op run` masks them: a
//! command that prints a key doesn't put it in an agent's chat or a log.

use std::cmp::Reverse;
use std::io::{self, IsTerminal, Read, Write};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::thread;

/// Values shorter than this stay as they are: masking them would garble the output.
const MIN: usize = 4;

static CHILD: AtomicI32 = AtomicI32::new(0);

/// Runs `command` with its stdout and stderr, those that aren't a terminal, passed on through kc
/// with each value replaced by `<kc:NAME>`.
pub fn run(command: &mut Command, values: Vec<(String, Vec<u8>)>) -> io::Result<ExitStatus> {
  let pipe = |tty: bool| if tty { Stdio::inherit() } else { Stdio::piped() };
  command.stdout(pipe(io::stdout().is_terminal())).stderr(pipe(io::stderr().is_terminal()));
  let mut child = command.spawn()?;

  // Ctrl+C reaches the command from the terminal; kc stays to pass on the rest of its output.
  CHILD.store(child.id() as i32, Ordering::Relaxed);
  let forward = forward as extern "C" fn(i32) as libc::sighandler_t;
  // SAFETY: set after the spawn, so the command keeps the default handlers; forward only kills.
  unsafe {
    libc::signal(libc::SIGINT, libc::SIG_IGN);
    libc::signal(libc::SIGQUIT, libc::SIG_IGN);
    libc::signal(libc::SIGTERM, forward);
    libc::signal(libc::SIGHUP, forward);
  }

  let mask = Mask::new(values);
  thread::scope(|s| {
    if let Some(x) = child.stdout.take() {
      s.spawn(|| mask.copy(x, io::stdout()));
    }

    if let Some(x) = child.stderr.take() {
      s.spawn(|| mask.copy(x, io::stderr()));
    }
  });

  child.wait()
}

extern "C" fn forward(signal: i32) {
  // SAFETY: kill takes plain integers and is async-signal-safe.
  unsafe { libc::kill(CHILD.load(Ordering::Relaxed), signal) };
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
      let rest = &x[i..];
      if let Some((value, name)) = self.0.iter().find(|(x, _)| rest.starts_with(x)) {
        out.extend_from_slice(name);
        i += value.len();
        continue;
      }

      if !end && self.0.iter().any(|(x, _)| x.len() > rest.len() && x.starts_with(rest)) {
        return (out, rest.len());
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
  fn what_isnt_a_value_goes_on_at_once() {
    let mask = Mask::new(vec![("A".into(), b"hf_secret".to_vec())]);
    assert_eq!(mask.replace(b"line\n", false), (b"line\n".to_vec(), 0));
    assert_eq!(mask.replace(b"x hf", false), (b"x ".to_vec(), 2));
  }
}
