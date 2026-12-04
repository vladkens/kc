// Copyright (c) vladkens | MIT License | https://github.com/vladkens/kc
//! The prompt for a secret: read from the terminal key by key, with echo off, and shown as stars.
//! The terminal's own line editing is off too: it takes at most 1024 bytes a line (`MAX_CANON`),
//! less than a pasted certificate.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;

use crate::bad;

/// The stars shown at most; a longer value has its length after them.
const STARS: usize = 32;

/// Reads a value from the terminal after `prompt`; `None` when cancelled.
pub fn secret(prompt: &str) -> io::Result<Option<Vec<u8>>> {
  let tty = OpenOptions::new().read(true).write(true).open("/dev/tty");
  let mut tty = Raw::new(tty.map_err(|_| bad("no terminal to read the value from"))?)?;
  let cols = tty.columns();
  let col = prompt.chars().count() % cols;
  // The stars stay on the prompt's line, so each redraw starts from its column.
  let room = cols - col - 1;
  let start = if col > 0 { format!("\r\x1b[{col}C") } else { "\r".into() };
  // Bracketed paste: a pasted line break is part of the value, not Enter.
  write!(tty.file, "{prompt}\x1b[?2004h")?;

  let mut input = Input::default();
  let mut buf = [0; 4096];
  let step = loop {
    let n = match tty.file.read(&mut buf) {
      Ok(0) => break Step::Cancel,
      Ok(n) => n,
      Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
      Err(e) => return Err(e),
    };

    let step = buf[..n].iter().map(|&x| input.feed(x)).find(|x| *x != Step::More);
    write!(tty.file, "{start}{}\x1b[K", mask(input.chars(), room))?;
    if let Some(step) = step {
      break step;
    }
  };

  writeln!(tty.file)?;
  Ok((step == Step::Done).then_some(input.value))
}

/// The terminal with echo, line editing and signal keys off, as it was again when dropped.
struct Raw {
  file: File,
  saved: libc::termios,
}

impl Raw {
  fn new(file: File) -> io::Result<Raw> {
    // SAFETY: termios is plain integers, valid all zero.
    let mut saved: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: the file is open and tcgetattr fills the termios it is given.
    if unsafe { libc::tcgetattr(file.as_raw_fd(), &mut saved) } != 0 {
      return Err(io::Error::last_os_error());
    }

    let mut raw = saved;
    raw.c_lflag &= !(libc::ECHO | libc::ICANON | libc::ISIG | libc::IEXTEN);
    raw.c_cc[libc::VMIN] = 1;
    raw.c_cc[libc::VTIME] = 0;
    // SAFETY: the file is open and the termios is a valid copy of its own.
    if unsafe { libc::tcsetattr(file.as_raw_fd(), libc::TCSANOW, &raw) } != 0 {
      return Err(io::Error::last_os_error());
    }

    Ok(Raw { file, saved })
  }

  fn columns(&self) -> usize {
    // SAFETY: winsize is plain integers, valid all zero.
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: the file is open and TIOCGWINSZ fills the winsize it is given; it stays zero if not.
    unsafe { libc::ioctl(self.file.as_raw_fd(), libc::TIOCGWINSZ, &mut size) };
    if size.ws_col > 1 { size.ws_col as usize } else { 80 }
  }
}

impl Drop for Raw {
  fn drop(&mut self) {
    let _ = self.file.write_all(b"\x1b[?2004l");
    // TCSAFLUSH drops what was typed or pasted but not read, so it doesn't reach the shell.
    // SAFETY: the file is open and the termios is the one tcgetattr gave.
    unsafe { libc::tcsetattr(self.file.as_raw_fd(), libc::TCSAFLUSH, &self.saved) };
  }
}

#[derive(Debug, PartialEq)]
enum Step {
  More,
  Done,
  Cancel,
}

/// The value so far, fed a byte at a time.
#[derive(Default)]
struct Input {
  value: Vec<u8>,
  /// Inside a bracketed paste.
  paste: bool,
  /// An escape sequence being read, from its `ESC`.
  esc: Option<Vec<u8>>,
  /// The last pasted byte was a CR, so an LF after it is the same line break.
  cr: bool,
}

impl Input {
  fn feed(&mut self, x: u8) -> Step {
    if let Some(seq) = &mut self.esc {
      seq.push(x);
      // CSI ends with a byte in @..~, SS3 (ESC O) after one more, the rest after one.
      let done = match seq.as_slice() {
        [b'['] | [b'O'] => false,
        [b'[', .., end] => (0x40..=0x7e).contains(end),
        _ => true,
      };

      if done {
        match seq.as_slice() {
          b"[200~" => self.paste = true,
          b"[201~" => self.paste = false,
          _ => {}
        }

        self.esc = None;
      }

      return Step::More;
    }

    let cr = std::mem::take(&mut self.cr);
    match x {
      0x1b => self.esc = Some(Vec::new()),
      b'\n' if self.paste && cr => {}
      b'\r' | b'\n' if self.paste => {
        self.value.push(b'\n');
        self.cr = x == b'\r';
      }
      b'\r' | b'\n' => {
        // A copied line often brings its line break, which the value doesn't have.
        while self.value.last() == Some(&b'\n') {
          self.value.pop();
        }

        return Step::Done;
      }
      0x03 => return Step::Cancel,
      0x04 if self.value.is_empty() => return Step::Cancel,
      0x7f | 0x08 => {
        while let Some(x) = self.value.pop() {
          if x & 0xc0 != 0x80 {
            break;
          }
        }
      }
      0x15 => self.value.clear(),
      b'\t' if self.paste => self.value.push(x),
      0..0x20 => {}
      _ => self.value.push(x),
    }

    Step::More
  }

  fn chars(&self) -> usize {
    self.value.iter().filter(|&&x| x & 0xc0 != 0x80).count()
  }
}

/// A star a character in at most `room` columns; past `STARS`, the length after them.
fn mask(chars: usize, room: usize) -> String {
  let count = format!(" ({chars} chars)");
  if chars <= STARS.min(room) {
    return "*".repeat(chars);
  }

  if room < count.len() {
    return "*".repeat(room);
  }

  "*".repeat(STARS.min(room - count.len())) + &count
}

#[cfg(test)]
mod tests {
  use super::*;

  fn feed(keys: &[u8]) -> (Vec<u8>, Step) {
    let mut input = Input::default();
    let step = keys.iter().map(|&x| input.feed(x)).find(|x| *x != Step::More);
    (input.value, step.unwrap_or(Step::More))
  }

  #[test]
  fn keys() {
    assert_eq!(feed(b"abc\r"), (b"abc".to_vec(), Step::Done));
    assert_eq!(feed(b"abc\n"), (b"abc".to_vec(), Step::Done));
    assert_eq!(feed(b"abc\x7fd\r"), (b"abd".to_vec(), Step::Done));
    assert_eq!(feed("ад\x7f\r".as_bytes()), ("а".as_bytes().to_vec(), Step::Done));
    assert_eq!(feed(b"\x7f\x7fa\r"), (b"a".to_vec(), Step::Done));
    assert_eq!(feed(b"abc\x15d\r"), (b"d".to_vec(), Step::Done));
    assert_eq!(feed(b"ab\x03c"), (b"ab".to_vec(), Step::Cancel));
    assert_eq!(feed(b"\x04"), (vec![], Step::Cancel));
    assert_eq!(feed(b"a\x04\tb\r"), (b"ab".to_vec(), Step::Done));
  }

  #[test]
  fn escape_sequences_are_dropped() {
    assert_eq!(feed(b"a\x1b[Db\x1b[1;5Cc\x1bOAd\x1bxe\r"), (b"abcde".to_vec(), Step::Done));
  }

  #[test]
  fn a_paste_keeps_its_line_breaks() {
    let keys = b"\x1b[200~a\r\nb\rc\nd\te\x1b[201~\r";
    assert_eq!(feed(keys), (b"a\nb\nc\nd\te".to_vec(), Step::Done));
    assert_eq!(feed(b"\x1b[200~ab"), (b"ab".to_vec(), Step::More));
    assert_eq!(feed(b"\x1b[200~ab\r\n\x1b[201~\r"), (b"ab".to_vec(), Step::Done));
  }

  #[test]
  fn masks() {
    assert_eq!(mask(0, 40), "");
    assert_eq!(mask(5, 40), "*****");
    assert_eq!(mask(32, 40), "*".repeat(32));
    assert_eq!(mask(4412, 60), "*".repeat(32) + " (4412 chars)");
    assert_eq!(mask(4412, 20), "*".repeat(7) + " (4412 chars)");
    assert_eq!(mask(20, 5), "*****");
  }
}
