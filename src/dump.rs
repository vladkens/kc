// Copyright (c) vladkens | MIT License | https://github.com/vladkens/kc
//! The stream `kc dump` writes and `kc load` reads: a line per key, `NAME SCOPE VALUE`, the scope
//! and the value in hex, so a line break or any other byte in them fits.

use std::io;

use crate::{bad, is_name, scope};

const HEX: &[u8; 16] = b"0123456789abcdef";

/// A key: its name, scope and value.
pub type Key = (String, String, Vec<u8>);

pub fn line(name: &str, scope: &str, value: &[u8]) -> String {
  format!("{name} {} {}\n", hex(scope.as_bytes()), hex(value))
}

/// The keys in `kc dump`'s output; an error names the first line that isn't one.
pub fn parse(text: &[u8]) -> io::Result<Vec<Key>> {
  let text = std::str::from_utf8(text).map_err(|_| bad("not kc dump's output"))?;
  let key = |line: &str| -> Option<Key> {
    let [name, scope, value] = line.split(' ').collect::<Vec<_>>()[..] else { return None };
    let scope = String::from_utf8(unhex(scope)?).ok().filter(|x| is_scope(x))?;
    is_name(name).then_some((name.to_string(), scope, unhex(value)?))
  };

  let keys = text.lines().enumerate().map(|(i, x)| key(x).ok_or(i + 1));
  let keys: Vec<Key> =
    keys.collect::<Result<_, _>>().map_err(|i| bad(format!("line {i}: not kc dump's output")))?;
  // A dump cut off on the way, as when ssh drops, can end in a line that parses, its value short.
  if !text.is_empty() && !text.ends_with('\n') {
    return Err(bad(format!("line {}: cut off", keys.len())));
  }

  Ok(keys)
}

/// A scope as kc writes one: `global`, a folder in the home folder (`~/…`) or another (`/…`).
fn is_scope(x: &str) -> bool {
  x == scope::GLOBAL || x == "~" || x.starts_with("~/") || x.starts_with('/')
}

fn hex(x: &[u8]) -> String {
  x.iter()
    .flat_map(|x| [HEX[usize::from(x >> 4)], HEX[usize::from(x & 15)]])
    .map(char::from)
    .collect()
}

fn unhex(x: &str) -> Option<Vec<u8>> {
  if !x.len().is_multiple_of(2) || !x.bytes().all(|x| x.is_ascii_hexdigit()) {
    return None;
  }

  x.as_bytes()
    .chunks(2)
    .map(|x| u8::from_str_radix(std::str::from_utf8(x).ok()?, 16).ok())
    .collect()
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn lines_both_ways() {
    let every: Vec<u8> = (0..=255).collect();
    let keys: Vec<Key> = vec![
      ("HF_TOKEN".into(), "global".into(), b"hf_abc".to_vec()),
      ("SSH_KEY".into(), "~/my code/д".into(), b"-----BEGIN-----\nabc\r\n-----END-----\n".to_vec()),
      ("BYTES".into(), "/private/tmp/x y".into(), every),
      ("_X".into(), "~".into(), vec![]),
    ];

    let text: String = keys.iter().map(|(a, b, c)| line(a, b, c)).collect();
    assert_eq!(text.lines().count(), keys.len());
    assert!(text.starts_with("HF_TOKEN 676c6f62616c 68665f616263\n"));
    assert_eq!(parse(text.as_bytes()).unwrap(), keys);
    assert_eq!(parse(b"").unwrap(), vec![]);
  }

  #[test]
  fn malformed_lines() {
    let ok = "A 676c6f62616c 6162";
    for (text, at) in [
      ("A 676c6f62616c", 1),
      ("A 676c6f62616c 6162 6162", 1),
      ("A  676c6f62616c 6162", 1),
      ("1A 676c6f62616c 6162", 1),
      ("A 676c6f62616c 616", 1),
      ("A 676c6f62616c 61zz", 1),
      ("A 676c6f62616c +f", 1),
      ("A 78 6162", 1),
      ("A ff 6162", 1),
      (&format!("{ok}\n\n{ok}"), 2),
      (&format!("{ok}\n{ok} x"), 2),
    ] {
      let e = parse(text.as_bytes()).unwrap_err().to_string();
      assert_eq!(e, format!("line {at}: not kc dump's output"), "{text}");
    }

    assert_eq!(parse(b"\xff").unwrap_err().to_string(), "not kc dump's output");
    assert_eq!(parse(format!("{ok}\r\n").as_bytes()).unwrap().len(), 1);
    assert_eq!(parse(format!("{ok}\n{ok}").as_bytes()).unwrap_err().to_string(), "line 2: cut off");
  }
}
