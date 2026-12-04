// Copyright (c) vladkens | MIT License | https://github.com/vladkens/kc
//! The keys in the login Keychain, through Security.framework: an item kc saves trusts kc's
//! signature, so a kc signed the same way reads it without a prompt and other programs get one.
//! A key is a generic password with the service `kc:<name>` and the account its scope.
//! `/usr/bin/security` lists them, and moves over the items it saved for kc before.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, c_void};
use std::fs::{File, TryLockError};
use std::io::{self, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::Duration;
use std::{env, mem, ptr, slice, thread};

use crate::{bad, is_name, touchid};

const SECURITY: &str = "/usr/bin/security";
// errSecItemNotFound, as security's exit code.
const NOT_FOUND: i32 = 44;
// security -i reads lines of at most 4095 bytes; the rest of a longer one would run as a command.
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

  // Keys `security` saved, as the Python kc did, any program reads: a signed kc takes them over.
  let keys = parse_dump(&out.stdout);
  if signed() {
    for ((name, scope), _) in keys.iter().filter(|(_, ours)| !**ours) {
      // Not one another kc moved since the dump, nor one in a locked keychain: as `read` does.
      let old = matches!(copy(name, scope, false), Err(AUTH_FAILED)) && !marked(name, scope);
      if old && let Err(e) = migrate(name, scope) {
        eprintln!("kc: {e}");
      }
    }
  }

  Ok(keys.into_keys().collect())
}

/// The first of `scopes` that has `name`.
pub fn find<'a>(name: &str, scopes: &'a [String], index: &Index) -> Option<&'a str> {
  let key = |x: &String| (name.to_string(), x.clone());
  scopes.iter().find(|x| index.contains(&key(x))).map(String::as_str)
}

/// The values of `keys`, each (name, scope, named), for `program`. A key saved with Touch ID asks
/// the person first, once for all of them; one not named is left out instead, as `None`.
pub fn read(keys: &[(String, String, bool)], program: &str) -> io::Result<Vec<Option<Vec<u8>>>> {
  let data =
    keys.iter().map(|(name, scope, _)| stored(name, scope)).collect::<io::Result<Vec<_>>>()?;
  let marked = keys.iter().zip(&data).filter(|((_, _, named), x)| *named && is_marked(x));
  confirm(marked.map(|((name, scope, _), _)| label(name, scope)).collect(), program)?;

  let values = keys.iter().zip(data).map(|((_, _, named), x)| match touchid::unmark(&x) {
    Some(_) if !named => None,
    Some(value) => Some(value.to_vec()),
    None => Some(x),
  });
  Ok(values.collect())
}

/// The data of `keys`, each (name, scope), as saved, a Touch ID mark and all, for `program`: a
/// marked key asks the person first, once for all of them. `kc dump` writes it so, and a key stays
/// marked where `kc load` saves it.
pub fn read_as_saved(keys: &[(String, String)], program: &str) -> io::Result<Vec<Vec<u8>>> {
  let data =
    keys.iter().map(|(name, scope)| stored(name, scope)).collect::<io::Result<Vec<_>>>()?;
  let marked = keys.iter().zip(&data).filter(|(_, x)| is_marked(x));
  confirm(marked.map(|((name, scope), _)| label(name, scope)).collect(), program)?;
  Ok(data)
}

fn is_marked(data: &[u8]) -> bool {
  touchid::unmark(data).is_some()
}

/// Asks the person to let `program` read the `marked` keys, if there are any.
fn confirm(marked: Vec<String>, program: &str) -> io::Result<()> {
  match marked.is_empty() {
    true => Ok(()),
    false => touchid::ask(&format!("read {} for {program}", marked.join(", "))),
  }
}

/// A key's data as saved, a Touch ID mark and all.
fn stored(name: &str, scope: &str) -> io::Result<Vec<u8>> {
  let mut value = copy(name, scope, false);
  // `security` saved it, with no creator code: a team-signed kc takes it over, others only read it.
  if matches!(value, Err(AUTH_FAILED)) && !marked(name, scope) {
    return if signed() { migrate(name, scope) } else { security_read(name, scope) };
  }

  // Another build of kc saved it: macOS asks the person.
  if matches!(value, Err(AUTH_FAILED)) {
    value = copy(name, scope, true);
  }

  value.map_err(|x| failed("read", name, scope, x))
}

/// Saves `value` as a new item in place of one there: an update keeps the old item's access list.
pub fn store(name: &str, scope: &str, value: &[u8]) -> io::Result<()> {
  let mut status = add(name, scope, value);
  if status == DUPLICATE {
    // The old value, put back if the new one can't be saved after the delete.
    let old = if marked(name, scope) {
      copy(name, scope, false).ok()
    } else {
      security_read(name, scope).ok()
    };

    status = held(|| -> io::Result<i32> {
      delete(name, scope)?;
      let status = add(name, scope, value);
      if status != 0
        && let Some(old) = &old
      {
        add(name, scope, old);
      }

      Ok(status)
    })?;
  }

  match status {
    0 => Ok(()),
    x => Err(failed("save", name, scope, x)),
  }
}

pub fn delete(name: &str, scope: &str) -> io::Result<()> {
  let mut status = remove(name, scope, false);
  // Another build of kc saved it: macOS asks the person.
  if status == INVALID_OWNER_EDIT && marked(name, scope) {
    status = remove(name, scope, true);
  }

  match status {
    0 => Ok(()),
    INVALID_OWNER_EDIT => security_delete(name, scope),
    x => Err(failed("delete", name, scope, x)),
  }
}

/// Moves an item `security` saved to kc: read and deleted through it, then saved by kc.
fn migrate(name: &str, scope: &str) -> io::Result<Vec<u8>> {
  // One kc at a time: `security` on an item another kc moved meanwhile would ask for the login
  // password. The lock is on kc's own file, which needs no folder kc can write to; kc goes on
  // without it after 5 s, or when it can't take one.
  let lock = env::current_exe().and_then(File::open).ok();
  for _ in 0..50 {
    match lock.as_ref().map(File::try_lock) {
      Some(Err(TryLockError::WouldBlock)) => thread::sleep(Duration::from_millis(100)),
      _ => break,
    }
  }

  if marked(name, scope) {
    return stored(name, scope);
  }

  let value = security_read(name, scope)?;
  held(|| {
    // Another kc moving it at the same time leaves it kc's own.
    if let Err(e) = security_delete(name, scope) {
      return copy(name, scope, false).map_err(|_| e);
    }

    if add(name, scope, &value) != 0 {
      let lost = format!("{} lost while moving it to kc, kc set it again", label(name, scope));
      security_store(name, scope, &value).map_err(|_| bad(lost))?;
    }

    Ok(value)
  })
}

/// Runs `f` with the signals that end kc held, as between a delete and a save only kc has a key.
fn held<T>(f: impl FnOnce() -> T) -> T {
  // SAFETY: signal masks of plain numbers, kc's own put back after.
  unsafe {
    let (mut set, mut old) = (mem::zeroed(), mem::zeroed());
    libc::sigemptyset(&mut set);
    for x in [libc::SIGINT, libc::SIGQUIT, libc::SIGTERM, libc::SIGHUP] {
      libc::sigaddset(&mut set, x);
    }

    libc::sigprocmask(libc::SIG_BLOCK, &set, &mut old);
    let x = f();
    libc::sigprocmask(libc::SIG_SETMASK, &old, ptr::null_mut());
    x
  }
}

fn failed(action: &str, name: &str, scope: &str, status: i32) -> io::Error {
  let label = label(name, scope);
  match status {
    ITEM_NOT_FOUND => bad(format!("no {label}")),
    // A save to a locked keychain, with prompts off, fails as a wrong password (seen over ssh).
    x if x == INTERACTION_NOT_ALLOWED || x == AUTH_FAILED && action == "save" => {
      let hint = "if the keychain is locked, security unlock-keychain opens it, over ssh in the \
                  same session (kc help load)";
      bad(format!("cannot {action} {label}: {} {hint}", message(status)))
    }
    x => bad(format!("cannot {action} {label}: {}", message(x))),
  }
}

// MARK: Security.framework

type Ref = *const c_void;

// https://developer.apple.com/documentation/security/security-framework-result-codes
const ITEM_NOT_FOUND: i32 = -25300;
const DUPLICATE: i32 = -25299;
const AUTH_FAILED: i32 = -25293;
const INTERACTION_NOT_ALLOWED: i32 = -25308;
const INVALID_OWNER_EDIT: i32 = -25244;
/// kc's creator code on its items: `security` saves none.
const CREATOR: u32 = u32::from_be_bytes(*b"kc  ");
const UTF8: u32 = 0x0800_0100;
const SIGNING_INFORMATION: u32 = 1 << 1;
const SINT32: isize = 3;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
  static kCFTypeDictionaryKeyCallBacks: u8;
  static kCFTypeDictionaryValueCallBacks: u8;
  static kCFBooleanTrue: Ref;
  fn CFDictionaryCreateMutable(alloc: Ref, size: isize, keys: *const u8, values: *const u8) -> Ref;
  fn CFDictionarySetValue(dict: Ref, key: Ref, value: Ref);
  fn CFDictionaryGetValue(dict: Ref, key: Ref) -> Ref;
  fn CFDataCreate(alloc: Ref, bytes: *const u8, len: isize) -> Ref;
  fn CFDataGetBytePtr(data: Ref) -> *const u8;
  fn CFDataGetLength(data: Ref) -> isize;
  fn CFNumberCreate(alloc: Ref, kind: isize, value: *const c_void) -> Ref;
  fn CFStringCreateWithBytes(alloc: Ref, x: *const u8, len: isize, enc: u32, bom: bool) -> Ref;
  fn CFStringGetCString(x: Ref, buf: *mut u8, size: isize, enc: u32) -> u8;
  fn CFRelease(x: Ref);
}

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
  static kSecClass: Ref;
  static kSecClassGenericPassword: Ref;
  static kSecAttrService: Ref;
  static kSecAttrAccount: Ref;
  static kSecAttrLabel: Ref;
  static kSecAttrCreator: Ref;
  static kSecValueData: Ref;
  static kSecReturnData: Ref;
  static kSecCodeInfoTeamIdentifier: Ref;
  fn SecItemAdd(attrs: Ref, result: *mut Ref) -> i32;
  fn SecItemCopyMatching(query: Ref, result: *mut Ref) -> i32;
  fn SecItemDelete(query: Ref) -> i32;
  fn SecKeychainSetUserInteractionAllowed(allowed: bool) -> i32;
  fn SecCopyErrorMessageString(status: i32, reserved: Ref) -> Ref;
  fn SecCodeCopySelf(flags: u32, code: *mut Ref) -> i32;
  fn SecCodeCopySigningInformation(code: Ref, flags: u32, info: *mut Ref) -> i32;
}

/// A CoreFoundation object, released when dropped.
struct Cf(Ref);

impl Drop for Cf {
  fn drop(&mut self) {
    if !self.0.is_null() {
      // SAFETY: an object kc created or was handed, so kc's to release.
      unsafe { CFRelease(self.0) };
    }
  }
}

impl Cf {
  fn string(x: &str) -> Self {
    // SAFETY: the bytes of a str, copied by the call.
    Self(unsafe { CFStringCreateWithBytes(ptr::null(), x.as_ptr(), x.len() as isize, UTF8, false) })
  }

  fn data(x: &[u8]) -> Self {
    // SAFETY: the bytes of a slice, copied by the call.
    Self(unsafe { CFDataCreate(ptr::null(), x.as_ptr(), x.len() as isize) })
  }

  fn number(x: u32) -> Self {
    // SAFETY: a 32-bit number, copied by the call.
    Self(unsafe { CFNumberCreate(ptr::null(), SINT32, (&raw const x).cast()) })
  }

  /// A dictionary that retains its keys and values.
  fn dict(pairs: &[(Ref, Ref)]) -> Self {
    // SAFETY: CoreFoundation's own callbacks; pairs of live CF objects, retained by the dictionary.
    unsafe {
      let keys = &raw const kCFTypeDictionaryKeyCallBacks;
      let values = &raw const kCFTypeDictionaryValueCallBacks;
      let dict = Self(CFDictionaryCreateMutable(ptr::null(), 0, keys, values));
      for (key, value) in pairs {
        CFDictionarySetValue(dict.0, *key, *value);
      }

      dict
    }
  }
}

/// The query for the item of `name` in `scope`, with `more` pairs.
fn item(name: &str, scope: &str, more: &[(Ref, Ref)]) -> Cf {
  let (service, account) = (Cf::string(&format!("kc:{name}")), Cf::string(scope));
  // SAFETY: Security's constant keys and values, read as the pointers they are.
  let base = unsafe {
    [
      (kSecClass, kSecClassGenericPassword),
      (kSecAttrService, service.0),
      (kSecAttrAccount, account.0),
    ]
  };

  Cf::dict(&[&base[..], more].concat())
}

/// Lets macOS ask the person for a call that needs it, or makes the call fail instead.
fn prompts(allowed: bool) {
  // SAFETY: takes a flag.
  unsafe { SecKeychainSetUserInteractionAllowed(allowed) };
}

/// An item's value, or the status of a call that couldn't read it.
fn copy(name: &str, scope: &str, ask: bool) -> Result<Vec<u8>, i32> {
  prompts(ask);
  // SAFETY: Security's constants; the data the call returns is kc's to release.
  let (status, data) = unsafe {
    let query = item(name, scope, &[(kSecReturnData, kCFBooleanTrue)]);
    let mut data = ptr::null();
    (SecItemCopyMatching(query.0, &mut data), Cf(data))
  };

  prompts(false);
  if status != 0 {
    return Err(status);
  }

  // SAFETY: a CFData the call returned, alive here.
  let len = unsafe { CFDataGetLength(data.0) } as usize;
  if len == 0 {
    return Ok(vec![]);
  }

  // SAFETY: the bytes the CFData holds, while it lives; an empty one may have no pointer.
  Ok(unsafe { slice::from_raw_parts(CFDataGetBytePtr(data.0), len) }.to_vec())
}

/// Deletes an item, or gives the status of a call that couldn't.
fn remove(name: &str, scope: &str, ask: bool) -> i32 {
  prompts(ask);
  // SAFETY: a dictionary of CF objects alive for the call.
  let status = unsafe { SecItemDelete(item(name, scope, &[]).0) };
  prompts(false);
  status
}

/// Whether the item has kc's creator code; reading attributes asks nothing.
fn marked(name: &str, scope: &str) -> bool {
  let creator = Cf::number(CREATOR);
  // SAFETY: Security's constant key; a query of CF objects, with no result asked for.
  unsafe {
    SecItemCopyMatching(item(name, scope, &[(kSecAttrCreator, creator.0)]).0, ptr::null_mut()) == 0
  }
}

/// Saves a new item, which trusts kc's signature.
fn add(name: &str, scope: &str, value: &[u8]) -> i32 {
  let (label, data, creator) =
    (Cf::string(&label(name, scope)), Cf::data(value), Cf::number(CREATOR));
  prompts(false);
  // SAFETY: Security's constant keys; a dictionary of CF objects alive for the call.
  unsafe {
    let more = [(kSecAttrLabel, label.0), (kSecValueData, data.0), (kSecAttrCreator, creator.0)];
    SecItemAdd(item(name, scope, &more).0, ptr::null_mut())
  }
}

/// Whether kc's signature names a team, so a later build signed the same way reads its items.
fn signed() -> bool {
  let (mut code, mut info) = (ptr::null(), ptr::null());
  // SAFETY: objects the calls create, kc's to release; a lookup of Security's constant key.
  unsafe {
    let ok = SecCodeCopySelf(0, &mut code) == 0;
    let code = Cf(code);
    let ok = ok && SecCodeCopySigningInformation(code.0, SIGNING_INFORMATION, &mut info) == 0;
    let info = Cf(info);
    ok && !CFDictionaryGetValue(info.0, kSecCodeInfoTeamIdentifier).is_null()
  }
}

/// Security's message for a status, as `User interaction is not allowed.`
fn message(status: i32) -> String {
  let mut buf = [0u8; 256];
  // SAFETY: a CFString the call creates, written into a buffer of the size given.
  let ok = unsafe {
    let x = Cf(SecCopyErrorMessageString(status, ptr::null()));
    !x.0.is_null() && CFStringGetCString(x.0, buf.as_mut_ptr(), buf.len() as isize, UTF8) != 0
  };

  let x = CStr::from_bytes_until_nul(&buf).ok().filter(|_| ok);
  x.map_or(format!("error {status}"), |x| x.to_string_lossy().into_owned())
}

// MARK: security

/// Reads an item `security` saved, which trusts it.
fn security_read(name: &str, scope: &str) -> io::Result<Vec<u8>> {
  let service = format!("kc:{name}");
  let args = ["find-generic-password", "-a", scope, "-s", &service, "-g"];
  let out = Command::new(SECURITY).args(args).output()?;
  if out.status.code() == Some(NOT_FOUND) {
    return Err(bad(format!("no {}", label(name, scope))));
  }

  // -g prints the value on stderr: `password: "abc"`, or in hex when it isn't printable.
  let line = out.stderr.split(|x| *x == b'\n').find_map(|x| x.strip_prefix(b"password: "));
  let value = line.filter(|_| out.status.success()).and_then(blob);
  value.ok_or_else(|| bad(format!("cannot read {}", label(name, scope))))
}

/// Saves an item through `security`, on its stdin: an argument would show in `ps`.
fn security_store(name: &str, scope: &str, value: &[u8]) -> io::Result<()> {
  let (service, label) = (format!("kc:{name}"), label(name, scope));
  let args = ["add-generic-password", "-a", scope, "-s", &service, "-l", &label];
  let mut line = args.iter().map(|x| quote(x.as_bytes())).collect::<Vec<_>>().join(&b' ');
  // A line can't hold a line break, so such a value goes in hex.
  if value.iter().any(|x| matches!(x, b'\n' | b'\r' | 0)) {
    line.extend(b" -X ");
    line.extend(value.iter().flat_map(|x| format!("{x:02x}").into_bytes()));
  } else {
    line.extend(b" -w ");
    line.extend(quote(value));
  }

  line.push(b'\n');
  if line.len() > LINE_MAX {
    let max = format!("security takes a command of at most {LINE_MAX} bytes");
    return Err(bad(format!("{label} not saved: too long, {max}")));
  }

  let mut command = Command::new(SECURITY);
  command.arg("-i").stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null());
  // A group of its own, out of the terminal's reach: Ctrl+C would stop it halfway.
  command.process_group(0);
  let mut child = command.spawn()?;
  if let Some(mut stdin) = child.stdin.take() {
    stdin.write_all(&line)?;
  }

  if !child.wait()?.success() {
    return Err(bad(format!("{label} not saved")));
  }

  Ok(())
}

/// Deletes an item `security` saved, which only it may delete.
fn security_delete(name: &str, scope: &str) -> io::Result<()> {
  let service = format!("kc:{name}");
  let args = ["delete-generic-password", "-a", scope, "-s", &service];
  // A group of its own, out of the terminal's reach: Ctrl+C would stop it halfway.
  match Command::new(SECURITY).args(args).process_group(0).output()?.status.code() {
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

/// The kc keys in `security dump-keychain`'s output, a block per item starting `keychain: `, and
/// whether each has kc's creator code.
fn parse_dump(dump: &[u8]) -> BTreeMap<(String, String), bool> {
  let lines: Vec<&[u8]> = dump.split(|x| *x == b'\n').collect();
  let mut found = BTreeMap::new();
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
      let ours = block.iter().any(|x| x.trim_ascii_start() == br#""crtr"<uint32>="kc  ""#);
      found.insert((name.to_string(), scope), ours);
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
  fn messages() {
    assert_eq!(message(INTERACTION_NOT_ALLOWED), "User interaction is not allowed.");
    assert_eq!(CREATOR, 0x6B63_2020);
  }

  #[test]
  fn a_test_build_is_unsigned() {
    assert!(!signed());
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
    "crtr"<uint32>="kc  "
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
    let want = [("API_KEY", "~/д", true), ("HF_TOKEN", "global", false)];
    let want: BTreeMap<_, _> =
      want.iter().map(|(a, b, c)| ((a.to_string(), b.to_string()), *c)).collect();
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
