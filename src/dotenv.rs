// Copyright (c) vladkens | MIT License | https://github.com/vladkens/kc
//! `.env` files: their `KEY=value` lines, read as python-dotenv and Docker Compose read them, and
//! their rewrite in place. A value they would change (escapes, `$` expansion) is not taken.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::ops::Range;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use crate::{bad, is_name};

#[derive(Debug, PartialEq)]
pub struct Entry {
  pub line: usize,
  pub key: String,
  /// `None` for a value kc can't take as it is: multi-line, with escapes or `$`, an open quote.
  pub value: Option<String>,
  /// Where the value is in its line, its quotes included.
  pub span: Range<usize>,
}

pub fn load(path: &Path) -> io::Result<Vec<String>> {
  let text =
    fs::read_to_string(path).map_err(|_| bad(format!("cannot read {}", path.display())))?;
  Ok(text.split('\n').map(String::from).collect())
}

/// Writes `lines` in place of `path` at once, with its permissions.
pub fn save(path: &Path, lines: &[String]) -> io::Result<()> {
  let name = path.file_name().unwrap_or_default().to_string_lossy();
  let tmp = path.with_file_name(format!(".{name}.kc-{}", std::process::id()));
  let write = || {
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    file.write_all(lines.join("\n").as_bytes())?;
    fs::set_permissions(&tmp, fs::metadata(path)?.permissions())?;
    fs::rename(&tmp, path)
  };

  write().inspect_err(|_| _ = fs::remove_file(&tmp))
}

pub fn entries(lines: &[String]) -> Vec<Entry> {
  let mut found = Vec::new();
  let mut next = 0;
  for (i, line) in lines.iter().enumerate() {
    if i < next {
      continue;
    }

    let Some((key, eq)) = assignment(line) else { continue };
    let (key, rest) = (key.to_string(), &line[eq..]);
    let raw = rest.trim_start();
    let start = line.len() - raw.len();
    let Some(quote) = raw.chars().next().filter(|x| *x == '"' || *x == '\'') else {
      let value = rest[..comment(rest)].trim();
      let span = start..start + value.len();
      let value = Some(value).filter(|x| !x.contains('$')).map(String::from);
      found.push(Entry { line: i, key, value, span });
      continue;
    };

    let Some(close) = raw[1..].find(quote).map(|x| x + 1) else {
      // A multi-line value ends at the next line with its quote; with none, only this line is bad.
      let end = lines[i + 1..].iter().position(|x| x.contains(quote));
      next = end.map_or(i + 1, |x| i + x + 2);
      found.push(Entry { line: i, key, value: None, span: start..start });
      continue;
    };

    let (value, tail) = (&raw[1..close], &raw[close + 1..]);
    let after = tail.trim_start();
    let clean = !value.contains('\\')
      && (quote == '\'' || !value.contains('$'))
      && (after.is_empty() || (after.starts_with('#') && after.len() < tail.len()));
    let value = clean.then(|| value.to_string());
    found.push(Entry { line: i, key, value, span: start..start + close + 1 });
  }

  found
}

/// The key of a `KEY=` or `export KEY=` line and where its `=` ends.
fn assignment(line: &str) -> Option<(&str, usize)> {
  let x = line.trim_start();
  let export = x.strip_prefix("export").filter(|x| x.starts_with(char::is_whitespace));
  let (key, rest) = export.and_then(|x| key(x.trim_start())).or_else(|| key(x))?;
  Some((key, line.len() - rest.len()))
}

/// The name `x` starts with when `=` follows it, and what is after the `=`.
fn key(x: &str) -> Option<(&str, &str)> {
  let end = x.find(|x: char| x != '_' && !x.is_ascii_alphanumeric()).unwrap_or(x.len());
  let rest = x[end..].trim_start().strip_prefix('=')?;
  is_name(&x[..end]).then_some((&x[..end], rest))
}

/// Where an unquoted value's comment starts: at a space before `#`.
fn comment(x: &str) -> usize {
  let at = |(i, c): &(usize, char)| c.is_whitespace() && x[i + c.len_utf8()..].starts_with('#');
  x.char_indices().find(at).map_or(x.len(), |(i, _)| i)
}

#[cfg(test)]
mod tests {
  use std::os::unix::fs::PermissionsExt;

  use super::*;

  fn values(text: &str) -> Vec<(String, Option<String>, String)> {
    let lines: Vec<String> = text.split('\n').map(String::from).collect();
    let found = entries(&lines);
    let span = |x: &Entry| lines[x.line][x.span.clone()].to_string();
    found.iter().map(|x| (x.key.clone(), x.value.clone(), span(x))).collect()
  }

  fn entry(key: &str, value: Option<&str>, span: &str) -> (String, Option<String>, String) {
    (key.into(), value.map(String::from), span.into())
  }

  #[test]
  fn reads_values() {
    let text =
      "A=1\n  export B = two words  # note\nC='x y' # c\nD=\"q\"\nE=\nF=a#b\n# G=no\nH=kc://H";
    assert_eq!(
      values(text),
      [
        entry("A", Some("1"), "1"),
        entry("B", Some("two words"), "two words"),
        entry("C", Some("x y"), "'x y'"),
        entry("D", Some("q"), "\"q\""),
        entry("E", Some(""), ""),
        entry("F", Some("a#b"), "a#b"),
        entry("H", Some("kc://H"), "kc://H"),
      ]
    );
  }

  #[test]
  fn skips_what_it_cant_take() {
    let text = "A=\"multi\nline\"\nB='x'y\nC=\"a\\nb\"\nexport=1\nexport D=2\nE='ok' \r";
    assert_eq!(
      values(text),
      [
        entry("A", None, ""),
        entry("B", None, "'x'"),
        entry("C", None, "\"a\\nb\""),
        entry("export", Some("1"), "1"),
        entry("D", Some("2"), "2"),
        entry("E", Some("ok"), "'ok'"),
      ]
    );
  }

  #[test]
  fn an_open_quote_spoils_only_its_line() {
    let want = [entry("A", None, ""), entry("B", Some("1"), "1"), entry("C", None, "")];
    assert_eq!(values("A='abc\nB=1\nC=\"x"), want);
  }

  #[test]
  fn values_that_expand_are_not_taken() {
    assert_eq!(
      values("A=${HOST}/x\nB=\"$HOME\"\nC='$5ecret'"),
      [
        entry("A", None, "${HOST}/x"),
        entry("B", None, "\"$HOME\""),
        entry("C", Some("$5ecret"), "'$5ecret'"),
      ]
    );
  }

  #[test]
  fn saves_in_place() {
    let dir = std::env::temp_dir().join(format!("kc-test-{}", std::process::id()));
    let path = dir.join(".env");
    fs::create_dir_all(&dir).unwrap();
    fs::write(&path, "A=1\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    save(&path, &["A=kc://A".into(), "".into()]).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), "A=kc://A\n");
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o640);
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    fs::remove_dir_all(dir).unwrap();
  }
}
