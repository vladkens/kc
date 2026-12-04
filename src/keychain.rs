// Copyright (c) vladkens | MIT License | https://github.com/vladkens/kc
//! The keys in the login Keychain, through `/usr/bin/security`: an item it creates trusts it, so
//! reading one asks nothing, whatever kc's own signature. A key is a generic password with the
//! service `kc:<name>` and the account its scope.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::process::{Command, Stdio};

use crate::{bad, is_name};

const SECURITY: &str = "/usr/bin/security";
// errSecItemNotFound, as security's exit code.
const NOT_FOUND: i32 = 44;
// security -i reads a command of at most 4095 bytes, its newline included; the rest of a longer
// line would run as the next command.
const LINE_MAX: usize = 4095;

pub type Index = BTreeSet<(String, String)>;

pub fn label(name: &str, scope: &str) -> String {
  format!("kc:{name} ({scope})")
}

/// Every key in the keychains as (name, scope); `dump-keychain` reads no values, so asks nothing.
pub fn index() -> io::Result<Index> {
  let out = Command::new(SECURITY).arg("dump-keychain").stderr(Stdio::null()).output()?;
  if !out.status.success() {
    return Err(bad("cannot read the keychain"));
  }

  Ok(parse_dump(&out.stdout))
}

/// The first of `scopes` that has `name`.
pub fn find<'a>(name: &str, scopes: &'a [String], index: &Index) -> Option<&'a str> {
  let key = |x: &String| (name.to_string(), x.clone());
  scopes.iter().find(|x| index.contains(&key(x))).map(String::as_str)
}

pub fn read(name: &str, scope: &str) -> io::Result<Vec<u8>> {
  let service = format!("kc:{name}");
  let args = ["find-generic-password", "-a", scope, "-s", &service, "-g"];
  let out = Command::new(SECURITY).args(args).output()?;
  if out.status.code() == Some(NOT_FOUND) {
    return Err(bad(format!("no {}", label(name, scope))));
  }

  // -g writes the value to stderr, quoted or in hex: `password: "abc"`, `password: 0x616263
  // "abc"`.
  let line = out.stderr.split(|x| *x == b'\n').find_map(|x| x.strip_prefix(b"password: "));
  let value = line.filter(|_| out.status.success()).and_then(blob);
  value.ok_or_else(|| bad(format!("cannot read {}", label(name, scope))))
}

/// Saves `value` in place of one there. It goes in on security's stdin when it fits a line, else
/// as an argument, which `ps` shows while security runs.
pub fn store(name: &str, scope: &str, value: &[u8]) -> io::Result<()> {
  let (service, label) = (format!("kc:{name}"), label(name, scope));
  let args = ["add-generic-password", "-U", "-a", scope, "-s", &service, "-l", &label, "-w"];
  let mut line = args.iter().map(|x| quote(x.as_bytes())).collect::<Vec<_>>().join(&b' ');
  line.push(b' ');
  line.extend(quote(value));
  line.push(b'\n');

  let ok = if value.contains(&0) {
    false
  } else if !value.contains(&b'\n') && line.len() <= LINE_MAX {
    let mut command = Command::new(SECURITY);
    command.arg("-i").stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null());
    let mut child = command.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
      stdin.write_all(&line)?;
    }

    child.wait()?.success()
  } else {
    let mut command = Command::new(SECURITY);
    command.args(args).arg(OsStr::from_bytes(value));
    command.stdout(Stdio::null()).stderr(Stdio::null()).status()?.success()
  };

  if !ok {
    return Err(bad(format!("{label} not saved")));
  }

  Ok(())
}

pub fn delete(name: &str, scope: &str) -> io::Result<()> {
  let service = format!("kc:{name}");
  let args = ["delete-generic-password", "-a", scope, "-s", &service];
  match Command::new(SECURITY).args(args).output()?.status.code() {
    Some(0) => Ok(()),
    Some(NOT_FOUND) => Err(bad(format!("no {}", label(name, scope)))),
    _ => Err(bad(format!("cannot delete {}", label(name, scope)))),
  }
}

/// An argument of a `security -i` line, in double quotes.
fn quote(x: &[u8]) -> Vec<u8> {
  let mut quoted = vec![b'"'];
  for &x in x {
    if x == b'\\' || x == b'"' {
      quoted.push(b'\\');
    }

    quoted.push(x);
  }

  quoted.push(b'"');
  quoted
}

/// The kc keys in `security dump-keychain`'s output: a block per item, starting `keychain: `.
fn parse_dump(dump: &[u8]) -> Index {
  let lines: Vec<&[u8]> = dump.split(|x| *x == b'\n').collect();
  let mut found = Index::new();
  for block in lines.split(|x| x.starts_with(b"keychain: ")) {
    if !block.iter().any(|x| x.starts_with(b"class: \"genp\"")) {
      continue;
    }

    let attr = |name: &str| {
      let key = format!("\"{name}\"<blob>=");
      let x = block.iter().find_map(|x| x.trim_ascii_start().strip_prefix(key.as_bytes()));
      x.and_then(blob).map(|x| String::from_utf8_lossy(&x).into_owned()).unwrap_or_default()
    };

    let (service, scope) = (attr("svce"), attr("acct"));
    if let Some(name) = service.strip_prefix("kc:")
      && is_name(name)
      && !scope.is_empty()
    {
      found.insert((name.to_string(), scope));
    }
  }

  found
}

/// A value as security prints it: `"text"`, `0x<hex>  "text"` when not printable, `<NULL>`.
fn blob(x: &[u8]) -> Option<Vec<u8>> {
  if let Some(hex) = x.strip_prefix(b"0x") {
    let hex = hex.split(|x| *x == b' ').next()?;
    if hex.len() % 2 != 0 {
      return None;
    }

    let digit = |x: &[u8]| u8::from_str_radix(std::str::from_utf8(x).ok()?, 16).ok();
    return hex.chunks(2).map(digit).collect();
  }

  if let [b'"', inner @ .., b'"'] = x {
    return Some(inner.to_vec());
  }

  x.trim_ascii().is_empty().then(Vec::new)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn blobs() {
    assert_eq!(blob(b"\"abc\""), Some(b"abc".to_vec()));
    assert_eq!(blob(b"\"a\"b\""), Some(b"a\"b".to_vec()));
    assert_eq!(blob(b"0x0A6162  \"\\012ab\""), Some(b"\nab".to_vec()));
    assert_eq!(blob(b"0xD0B4"), Some("д".as_bytes().to_vec()));
    assert_eq!(blob(b""), Some(vec![]));
    assert_eq!(blob(b"<NULL>"), None);
    assert_eq!(blob(b"0xABC"), None);
  }

  #[test]
  fn quotes() {
    assert_eq!(quote(br#"a"b\c d"#), br#""a\"b\\c d""#.to_vec());
  }

  #[test]
  fn dump() {
    let dump = br#"keychain: "/Users/a/Library/Keychains/login.keychain-db"
version: 512
class: "genp"
attributes:
    0x00000007 <blob>="kc:HF_TOKEN (global)"
    "acct"<blob>="global"
    "svce"<blob>="kc:HF_TOKEN"
keychain: "/Users/a/Library/Keychains/login.keychain-db"
version: 512
class: "genp"
attributes:
    "acct"<blob>=0x7E2FD0B4  "~/\320\264"
    "svce"<blob>="kc:API_KEY"
keychain: "/Users/a/Library/Keychains/login.keychain-db"
version: 512
class: "genp"
attributes:
    "acct"<blob>="a"
    "svce"<blob>="Safari"
keychain: "/Users/a/Library/Keychains/login.keychain-db"
version: 512
class: "inet"
attributes:
    "acct"<blob>="a"
    "svce"<blob>="kc:WEB"
keychain: "/Users/a/Library/Keychains/login.keychain-db"
version: 512
class: "genp"
attributes:
    "acct"<blob>=<NULL>
    "svce"<blob>="kc:NO_SCOPE"
"#;
    let want = [("API_KEY", "~/д"), ("HF_TOKEN", "global")];
    let want: Index = want.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
    assert_eq!(parse_dump(dump), want);
  }

  #[test]
  fn finds_the_first_scope() {
    let index: Index = [("A", "~/x"), ("A", "global"), ("B", "global")]
      .iter()
      .map(|(a, b)| (a.to_string(), b.to_string()))
      .collect();
    let scopes = ["~/x/y", "~/x", "global"].map(String::from);
    assert_eq!(find("A", &scopes, &index), Some("~/x"));
    assert_eq!(find("B", &scopes, &index), Some("global"));
    assert_eq!(find("C", &scopes, &index), None);
  }
}
