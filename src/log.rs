// Copyright (c) vladkens | MIT License | https://github.com/vladkens/kc
//! The log of reads and changes, never of values: a line per command in `~/Library/Logs/kc.log`
//! with the time, the command, the keys and the processes that started kc. Any program of the
//! person's can rewrite it: it shows what happened, it doesn't prove it.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

use crate::bad;

/// The size at which the log moves to `kc.old.log`, in place of an older one.
const MAX: u64 = 1 << 20;

/// The processes above kc at most, nearest first.
const DEPTH: usize = 8;

/// Adds a line for `action` on `keys`, names and scopes; a log that can't be written is reported.
pub fn note(action: &str, keys: &[(&str, &str)]) {
  let keys: Vec<String> =
    keys.iter().map(|(name, scope)| crate::keychain::label(name, scope)).collect();
  if let Err(e) = write(&line(&now(), action, &keys, &callers())) {
    eprintln!("kc: cannot write the log: {e}");
  }
}

fn write(line: &str) -> io::Result<()> {
  let dir = env::home_dir().ok_or_else(|| bad("no home folder"))?.join("Library/Logs");
  let path = dir.join("kc.log");
  let open = || OpenOptions::new().create(true).append(true).mode(0o600).open(&path);
  // Locked while it may move, so two kc at once don't both move it, the second the new one.
  let mut file = loop {
    let file = open()?;
    file.lock()?;
    // Another kc may have moved it while this one waited: then the file at the path is new.
    match fs::metadata(&path) {
      Ok(x) if x.ino() == file.metadata()?.ino() => break file,
      _ => continue,
    }
  };

  if file.metadata()?.len() > MAX {
    fs::rename(&path, dir.join("kc.old.log"))?;
    file = open()?;
  }

  // One write, so lines of two kc at once don't mix.
  file.write_all(format!("{line}\n").as_bytes())
}

fn line(time: &str, action: &str, keys: &[String], callers: &[String]) -> String {
  format!("{time} {action}: {}; by {}", keys.join(", "), callers.join(" < "))
}

/// The local time, as `2026-12-06 09:15:02`.
fn now() -> String {
  let mut buf = [0u8; 32];
  // SAFETY: tm is plain integers and a pointer, valid all zero; localtime_r fills it from the
  // time, strftime writes at most the buffer's length and gives the bytes it wrote.
  let n = unsafe {
    let time = libc::time(std::ptr::null_mut());
    let mut tm: libc::tm = std::mem::zeroed();
    libc::localtime_r(&time, &mut tm);
    libc::strftime(buf.as_mut_ptr().cast(), buf.len(), c"%Y-%m-%d %H:%M:%S".as_ptr(), &tm)
  };
  String::from_utf8_lossy(&buf[..n]).into()
}

/// The names of kc's parent and its parents up to launchd, as `zsh < claude < Terminal`.
fn callers() -> Vec<String> {
  // SAFETY: getppid takes nothing and can't fail.
  let mut pid = unsafe { libc::getppid() };
  let mut names = Vec::new();
  while pid > 1 && names.len() < DEPTH {
    // SAFETY: proc_bsdinfo is plain integers and arrays, valid all zero.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = size_of::<libc::proc_bsdinfo>() as i32;
    let ptr = (&raw mut info).cast();
    // SAFETY: PROC_PIDTBSDINFO fills at most `size` bytes of `info` and gives the bytes filled.
    if unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, ptr, size) } != size {
      break;
    }

    let name = if info.pbi_name[0] != 0 { &info.pbi_name[..] } else { &info.pbi_comm[..] };
    let name: Vec<u8> = name.iter().map(|&x| x as u8).take_while(|&x| x != 0).collect();
    names.push(String::from_utf8_lossy(&name).into_owned());
    pid = info.pbi_ppid as i32;
  }

  names
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn lines() {
    let keys = ["kc:A (~/x)".to_string(), "kc:B (global)".to_string()];
    let callers = ["zsh".to_string(), "claude".to_string()];
    let x = line("2026-12-06 09:15:02", "run gh", &keys, &callers);
    assert_eq!(x, "2026-12-06 09:15:02 run gh: kc:A (~/x), kc:B (global); by zsh < claude");
  }

  #[test]
  fn times() {
    let x = now();
    assert_eq!(x.len(), 19, "{x}");
    assert!(x.starts_with("20") && &x[10..11] == " ", "{x}");
  }

  #[test]
  fn callers_of_tests() {
    let x = callers();
    assert!(!x.is_empty() && x.iter().all(|x| !x.is_empty()), "{x:?}");
  }
}
