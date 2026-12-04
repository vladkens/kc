// Copyright (c) vladkens | MIT License | https://github.com/vladkens/kc
//! kc: secrets in the macOS Keychain per project folder, run into commands as environment
//! variables. The Keychain is reached through Security.framework (`keychain.rs`), a key's scope
//! is a folder or global (`scope.rs`), `.env` files hold `kc://` references (`dotenv.rs`),
//! `set` reads a value masked (`prompt.rs`) or from stdin, a key set with `--touch-id` asks the
//! person before it is read (`touchid.rs`), and `dump` and `load` move keys between Macs
//! (`dump.rs`).

mod args;
mod dotenv;
mod dump;
mod keychain;
mod log;
mod mask;
mod prompt;
mod scope;
mod touchid;

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::{self, IsTerminal, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::{env, fs};

use args::Cmd;

/// A key's reference in `.env` or the environment: `kc://NAME`, `kc://` for the variable's name.
const REF: &str = "kc://";

const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// The longest value `set` reads from a pipe: macOS's `ARG_MAX`, which a command's arguments and
/// environment share, so a longer value can't be run.
const VALUE_MAX: usize = 1 << 20;

fn main() -> ExitCode {
  let cmd = match args::parse(env::args().skip(1)) {
    Ok(x) => x,
    Err(e) => {
      eprintln!("kc: {e}");
      return ExitCode::from(2);
    }
  };

  match start(cmd) {
    Ok(code) => code,
    Err(e) => {
      eprintln!("kc: {e}");
      ExitCode::FAILURE
    }
  }
}

fn start(cmd: Cmd) -> io::Result<ExitCode> {
  match cmd {
    Cmd::Help(cmd) => print!("{}", args::help(cmd.as_deref())),
    Cmd::Version => println!("kc {}", env!("CARGO_PKG_VERSION")),
    Cmd::Set { name, global, touch_id } => set(&name, global, touch_id)?,
    Cmd::Gen { name, length, global } => generate(&name, length, global)?,
    Cmd::Get { name, global } => get(&name, global)?,
    Cmd::Copy { name, global } => copy(&name, global)?,
    Cmd::Rm { name, global } => rm(&name, global)?,
    Cmd::Ls { all } => ls(all)?,
    Cmd::Run { names, env_file, mask, cmd } => return run(&names, env_file.as_deref(), mask, &cmd),
    Cmd::Import { file } => return import(&file),
    Cmd::Dump { names } => dump(&names)?,
    Cmd::Load => return load(),
  }

  Ok(ExitCode::SUCCESS)
}

pub fn bad(msg: impl Into<String>) -> io::Error {
  io::Error::other(msg.into())
}

/// A key's name, as an environment variable's: letters, digits and `_`, not starting with a digit.
pub fn is_name(x: &str) -> bool {
  let mut chars = x.chars();
  chars.next().is_some_and(|x| x == '_' || x.is_ascii_alphabetic())
    && chars.all(|x| x == '_' || x.is_ascii_alphanumeric())
}

fn set(name: &str, global: bool, touch_id: bool) -> io::Result<()> {
  let scope = scope::here(global)?;
  let label = keychain::label(name, &scope);
  // A key no one could read: on a Mac with no login password, LocalAuthentication can't ask.
  if touch_id {
    touchid::check().map_err(|e| bad(format!("{label} not saved: {e}")))?;
  }

  // A pipe or a file holds the value; a terminal, /dev/null (xargs, launchers) or none: the prompt.
  let data = fs::metadata("/dev/stdin").is_ok_and(|x| !x.file_type().is_char_device());
  let value = match data {
    true => Some(piped(io::stdin().lock()).map_err(|e| bad(format!("{label} not saved: {e}")))?),
    false => prompt::secret(&format!("{label}: "))?,
  };

  let Some(value) = value.filter(|x| !x.is_empty()) else {
    return Err(bad(format!("{label} not saved")));
  };

  let value = if touch_id { touchid::mark(&value) } else { value };
  keychain::store(name, &scope, &value)?;
  log::note("set", &[(name, &scope)]);
  println!("{label} saved{}", if touch_id { ", read with Touch ID" } else { "" });
  Ok(())
}

/// A value from a pipe or a file, as it is but for a one-line value's newline, as `echo` ends it.
fn piped(input: impl Read) -> io::Result<Vec<u8>> {
  let mut value = Vec::new();
  input.take(VALUE_MAX as u64 + 1).read_to_end(&mut value)?;
  if value.len() > VALUE_MAX {
    return Err(bad(format!("longer than {VALUE_MAX} bytes")));
  }

  // A variable's value ends at a NUL byte, so a command would get part of it.
  if value.contains(&0) {
    return Err(bad("binary, base64 it (base64 -i <file> | kc set <name>)"));
  }

  if let Some(x) = value.strip_suffix(b"\n")
    && !x.contains(&b'\n')
  {
    let x = x.strip_suffix(b"\r").unwrap_or(x);
    value.truncate(x.len());
  }

  Ok(value)
}

fn generate(name: &str, length: usize, global: bool) -> io::Result<()> {
  let scope = scope::here(global)?;
  let label = keychain::label(name, &scope);
  if keychain::index()?.contains(&(name.to_string(), scope.clone())) {
    return Err(bad(format!("{label} exists, kc rm it first")));
  }

  // SAFETY: arc4random_uniform takes and returns plain integers.
  let random = || unsafe { libc::arc4random_uniform(ALPHABET.len() as u32) } as usize;
  let value: Vec<u8> = (0..length).map(|_| ALPHABET[random()]).collect();
  keychain::store(name, &scope, &value)?;
  log::note("gen", &[(name, &scope)]);
  pbcopy(&value)?;
  println!("{label} saved and copied");
  Ok(())
}

/// The value of `name` from the nearest scope that has it, and that scope, for `program`.
fn lookup(name: &str, global: bool, program: &str) -> io::Result<(String, Vec<u8>)> {
  let scopes = scope::cascade(global)?;
  let index = keychain::index()?;
  let scope = keychain::find(name, &scopes, &index).ok_or_else(|| bad(format!("no kc:{name}")))?;
  let mut values = keychain::read(&[(name.to_string(), scope.to_string(), true)], program)?;
  Ok((scope.to_string(), values.remove(0).unwrap_or_default()))
}

fn get(name: &str, global: bool) -> io::Result<()> {
  if io::stdout().is_terminal() {
    let hint = format!("kc copy {name}{}", if global { " -g" } else { "" });
    return Err(bad(format!("not printing a secret to the terminal, use {hint}")));
  }

  let (scope, value) = lookup(name, global, "kc get")?;
  log::note("get", &[(name, &scope)]);
  let mut out = io::stdout().lock();
  out.write_all(&value)?;
  out.flush()
}

fn copy(name: &str, global: bool) -> io::Result<()> {
  let (scope, value) = lookup(name, global, "kc copy")?;
  log::note("copy", &[(name, &scope)]);
  pbcopy(&value)?;
  println!("{} copied", keychain::label(name, &scope));
  Ok(())
}

fn rm(name: &str, global: bool) -> io::Result<()> {
  let scope = scope::here(global)?;
  keychain::delete(name, &scope)?;
  log::note("rm", &[(name, &scope)]);
  println!("{} deleted", keychain::label(name, &scope));
  Ok(())
}

fn ls(all: bool) -> io::Result<()> {
  let mut rows = keychain::index()?;
  if !all {
    let scopes = scope::cascade(false)?;
    rows.retain(|(_, x)| scopes.contains(x));
  }

  let width = rows.iter().map(|(x, _)| x.len()).max().unwrap_or(0);
  for (name, scope) in rows {
    println!("{name:<width$}  {scope}");
  }

  Ok(())
}

/// Runs `cmd` with the keys set: execs it, or in a pipe runs it masked and exits with its code.
fn run(
  names: &[String],
  env_file: Option<&str>,
  mask: bool,
  cmd: &[String],
) -> io::Result<ExitCode> {
  let scopes = scope::cascade(false)?;
  let dirs = &scopes[..scopes.len() - 1];
  let index = keychain::index()?;

  let mut refs: BTreeMap<String, String> = env::vars_os()
    .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
    .filter(|(_, v)| v.starts_with(REF))
    .collect();
  let path = Path::new(env_file.unwrap_or(".env"));
  if env_file.is_some() || path.exists() {
    for x in dotenv::entries(&dotenv::load(path)?) {
      if let Some(value) = x.value.filter(|x| x.starts_with(REF)) {
        refs.insert(x.key, value);
      }
    }
  }

  // Each variable to set: the key's name, the scopes to find it in and whether it was named or
  // referenced, which a Touch ID key must be; later ones win.
  let mut want: BTreeMap<String, (String, &[String], bool)> = BTreeMap::new();
  for (name, scope) in &index {
    if dirs.contains(scope) && env::var_os(name).is_none() {
      want.insert(name.clone(), (name.clone(), dirs, false));
    }
  }

  for name in names {
    want.insert(name.clone(), (name.clone(), &scopes, true));
  }

  for (key, value) in refs {
    let name = value.strip_prefix(REF).filter(|x| !x.is_empty()).unwrap_or(&key).to_string();
    want.insert(key, (name, &scopes, true));
  }

  let mut found = Vec::new();
  let mut keys: BTreeMap<(String, String), bool> = BTreeMap::new();
  for (key, (name, scopes, named)) in want {
    let scope = keychain::find(&name, scopes, &index).filter(|_| is_name(&name));
    let Some(scope) = scope else { return Err(bad(format!("{key}: no {REF}{name}"))) };
    *keys.entry((name.clone(), scope.to_string())).or_default() |= named;
    found.push((key, (name, scope.to_string())));
  }

  let list: Vec<(String, String, bool)> =
    keys.iter().map(|((name, scope), named)| (name.clone(), scope.clone(), *named)).collect();
  let values = keychain::read(&list, &cmd[0])?.into_iter();
  let values: BTreeMap<&(String, String), Vec<u8>> =
    keys.keys().zip(values).filter_map(|(x, value)| Some((x, value?))).collect();
  // A Touch ID key of this folder's that wasn't named stays out.
  found.retain(|(_, x)| values.contains_key(x));

  if !values.is_empty() {
    let program = Path::new(&cmd[0]).file_name().unwrap_or(cmd[0].as_ref()).to_string_lossy();
    let keys: Vec<(&str, &str)> = values.keys().map(|x| (x.0.as_str(), x.1.as_str())).collect();
    log::note(&format!("run {program}"), &keys);
  }

  let mut command = Command::new(&cmd[0]);
  command.args(&cmd[1..]);
  for (key, x) in &found {
    command.env(key, OsStr::from_bytes(&values[x]));
  }

  // A terminal is the person's to see; output to a pipe or a file, an agent's, gets masked.
  if !mask || io::stdout().is_terminal() && io::stderr().is_terminal() {
    return Ok(cannot_run(&cmd[0], command.exec()));
  }

  let values = found.iter().map(|(key, x)| (key.clone(), values[x].clone())).collect();
  let status = match mask::run(command, values) {
    Ok(x) => x,
    Err(e) => return Ok(cannot_run(&cmd[0], e)),
  };

  // Not a signal that dumps core: it would leave a crash report or a core file of kc, keys in it.
  use libc::{SIGABRT, SIGBUS, SIGEMT, SIGFPE, SIGILL, SIGQUIT, SIGSEGV, SIGSYS, SIGTRAP};
  let core = [SIGQUIT, SIGILL, SIGTRAP, SIGABRT, SIGEMT, SIGFPE, SIGBUS, SIGSEGV, SIGSYS];
  // A command ended by a signal ends kc by it too, as with exec, so a shell loop stops on Ctrl+C.
  if let Some(x) = status.signal().filter(|x| !core.contains(x)) {
    // SAFETY: the signal's default action, which ends kc; 128 + the signal if it doesn't.
    unsafe {
      libc::signal(x, libc::SIG_DFL);
      libc::raise(x);
    }
  }

  let code = status.code().or(status.signal().map(|x| 128 + x)).unwrap_or(1);
  Ok(ExitCode::from(code.clamp(0, 255) as u8))
}

/// Reports a command kc can't run, with a shell's codes: 127 if it isn't found, else 126.
fn cannot_run(cmd: &str, e: io::Error) -> ExitCode {
  if e.kind() == io::ErrorKind::NotFound {
    eprintln!("kc: {cmd}: command not found");
    return ExitCode::from(127);
  }

  eprintln!("kc: cannot run {cmd}: {e}");
  ExitCode::from(126)
}

/// Saves a file's values in this folder's scope and puts `kc://KEY` in their place.
fn import(file: &str) -> io::Result<ExitCode> {
  let scope = scope::here(false)?;
  let path = fs::canonicalize(file).map_err(|_| bad(format!("cannot read {file}")))?;
  let mut lines = dotenv::load(&path)?;
  let mut have = keychain::index()?;

  let (mut imported, mut skipped) = (Vec::new(), Vec::new());
  for x in dotenv::entries(&lines) {
    // A key already in this scope, or met earlier in the file, isn't replaced.
    let key = (x.key.clone(), scope.clone());
    match &x.value {
      Some(value) if value.is_empty() || value.starts_with(REF) => {}
      Some(value)
        if !have.contains(&key) && keychain::store(&x.key, &scope, value.as_bytes()).is_ok() =>
      {
        let line = &lines[x.line];
        lines[x.line] = format!("{}{REF}{}{}", &line[..x.span.start], x.key, &line[x.span.end..]);
        have.insert(key);
        imported.push(x.key);
      }
      _ => skipped.push(x.key),
    }
  }

  if !imported.is_empty() {
    let keys: Vec<(&str, &str)> = imported.iter().map(|x| (x.as_str(), scope.as_str())).collect();
    log::note("import", &keys);
    dotenv::save(&path, &lines)?;
    println!("imported into {scope}: {}", imported.join(", "));
  }

  if !skipped.is_empty() {
    println!("skipped: {}", skipped.join(", "));
    return Ok(ExitCode::FAILURE);
  }

  Ok(ExitCode::SUCCESS)
}

/// Writes keys for `kc load`: every key, or each of `names` in every scope it is in.
fn dump(names: &[String]) -> io::Result<()> {
  if io::stdout().is_terminal() {
    return Err(bad(
      "not printing secrets to the terminal, pipe them: kc dump | ssh <host> kc load",
    ));
  }

  let mut keys = keychain::index()?;
  if let Some(x) = names.iter().find(|x| !keys.iter().any(|(name, _)| name == *x)) {
    return Err(bad(format!("no kc:{x}")));
  }

  if !names.is_empty() {
    keys.retain(|(name, _)| names.contains(name));
  }

  // Every value first: a key kc can't read stops the dump before kc load gets a part of it.
  let keys: Vec<(String, String)> = keys.into_iter().collect();
  let data = keychain::read_as_saved(&keys, "kc dump")?;
  let text: String =
    keys.iter().zip(&data).map(|((name, scope), x)| dump::line(name, scope, x)).collect();

  if !keys.is_empty() {
    log::note("dump", &keys.iter().map(|(x, y)| (x.as_str(), y.as_str())).collect::<Vec<_>>());
  }

  let mut out = io::stdout().lock();
  out.write_all(text.as_bytes())?;
  out.flush()
}

/// Saves the keys `kc dump` wrote, each in its scope; one already there is skipped.
fn load() -> io::Result<ExitCode> {
  if io::stdin().is_terminal() {
    return Err(bad("reads kc dump's output: kc dump | ssh <host> kc load"));
  }

  let mut text = Vec::new();
  io::stdin().lock().read_to_end(&mut text)?;
  let keys = dump::parse(&text)?;
  // A dump that failed on the other end leaves nothing here; a pipe's status is kc load's.
  if keys.is_empty() {
    return Err(bad("no keys to load"));
  }

  let mut have = keychain::index()?;
  let (mut saved, mut code) = (Vec::new(), Ok(ExitCode::SUCCESS));
  for (name, scope, value) in &keys {
    let label = keychain::label(name, scope);
    if !have.insert((name.clone(), scope.clone())) {
      println!("{label} skipped: there already");
      code = Ok(ExitCode::FAILURE);
      continue;
    }

    if let Err(e) = keychain::store(name, scope, value) {
      code = Err(e);
      break;
    }

    println!("{label} saved");
    saved.push((name.as_str(), scope.as_str()));
  }

  // The keys saved before one that couldn't be are logged too.
  if !saved.is_empty() {
    log::note("load", &saved);
  }

  code
}

fn pbcopy(value: &[u8]) -> io::Result<()> {
  let mut child = Command::new("pbcopy").stdin(Stdio::piped()).spawn()?;
  if let Some(mut stdin) = child.stdin.take() {
    stdin.write_all(value)?;
  }

  if !child.wait()?.success() {
    return Err(bad("pbcopy failed"));
  }

  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn names() {
    for x in ["HF_TOKEN", "_x", "a1"] {
      assert!(is_name(x), "{x}");
    }

    for x in ["", "1A", "A-B", "A B", "Ä"] {
      assert!(!is_name(x), "{x}");
    }
  }

  #[test]
  fn values_piped() {
    let cases: &[(&[u8], &[u8])] = &[
      (b"tok", b"tok"),
      (b"tok\n", b"tok"),
      (b"tok\r\n", b"tok"),
      (b"tok\n\n", b"tok\n\n"),
      (b"\n", b""),
      (b"", b""),
      (
        b"-----BEGIN KEY-----\nabc\n-----END KEY-----\n",
        b"-----BEGIN KEY-----\nabc\n-----END KEY-----\n",
      ),
      (b"a\r\nb", b"a\r\nb"),
    ];
    for (input, value) in cases {
      assert_eq!(piped(*input).unwrap(), *value, "{input:?}");
    }

    assert_eq!(piped(&[b'x'; VALUE_MAX][..]).unwrap().len(), VALUE_MAX);
    assert!(piped(&[b'x'; VALUE_MAX + 1][..]).unwrap_err().to_string().contains("longer"));
    assert!(piped(&b"a\0b"[..]).unwrap_err().to_string().contains("base64"));
  }
}
