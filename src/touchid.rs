// Copyright (c) vladkens | MIT License | https://github.com/vladkens/kc
//! Touch ID for the keys `kc set --touch-id` saves: a mark at the start of the stored value, and
//! LocalAuthentication's dialog before kc gives such a value out. macOS gates no command-line
//! tool's item itself (`SecItemAdd` with an access control fails with errSecMissingEntitlement),
//! and any program may rewrite an item's attributes but not read its value, so the mark is in it.

use std::ffi::{CStr, c_char, c_void};
use std::sync::{Condvar, Mutex, PoisonError};
use std::{io, mem};

use crate::bad;

/// The start of a marked value: NUL bytes, which no value has, as a variable can't hold them.
const MARK: &[u8] = b"\0kc:touch-id\0";

/// LAPolicyDeviceOwnerAuthentication: Touch ID, or the login password where there's none.
const DEVICE_OWNER: isize = 2;
/// NSUTF8StringEncoding.
const UTF8: usize = 4;

/// The dialog's reply, from LocalAuthentication's queue: statics, which outlive that queue's use.
static REPLY: Mutex<Option<Result<(), String>>> = Mutex::new(None);
static REPLIED: Condvar = Condvar::new();

pub fn mark(value: &[u8]) -> Vec<u8> {
  [MARK, value].concat()
}

/// The value of a marked key's data, without the mark; `None` when it isn't marked.
pub fn unmark(data: &[u8]) -> Option<&[u8]> {
  data.strip_prefix(MARK)
}

/// Whether this Mac can ask: a login password is set; asks nothing.
pub fn check() -> io::Result<()> {
  let mut error: Id = std::ptr::null_mut();
  // SAFETY: a class LocalAuthentication registers, sent the messages it declares with their types;
  // the context `new` makes is kc's to release, the error isn't.
  let ok = unsafe {
    let context = context()?;
    let can: unsafe extern "C" fn(Id, Sel, isize, *mut Id) -> u8 = mem::transmute(MSG_SEND);
    let ok = can(context, sel(c"canEvaluatePolicy:error:"), DEVICE_OWNER, &mut error) != 0;
    release(context);
    ok
  };

  if ok { Ok(()) } else { Err(bad(format!("no Touch ID or password to ask: {}", describe(error)))) }
}

/// Asks the person to confirm with Touch ID or the password, for `reason`: macOS shows
/// `kc is trying to <reason>.` Fails when they cancel or can't.
pub fn ask(reason: &str) -> io::Result<()> {
  let block = Block {
    isa: (&raw const _NSConcreteStackBlock).cast(),
    flags: 0,
    reserved: 0,
    invoke: replied,
    descriptor: &DESCRIPTOR,
  };

  // SAFETY: as in `check`; LocalAuthentication copies the block, and the context and the reason
  // live until the reply is in.
  let reply = unsafe {
    let (context, reason) = (context()?, string(reason));
    let evaluate: unsafe extern "C" fn(Id, Sel, isize, Id, *const Block) = mem::transmute(MSG_SEND);
    let sel = sel(c"evaluatePolicy:localizedReason:reply:");
    evaluate(context, sel, DEVICE_OWNER, reason, &block);
    let reply = REPLY.lock().unwrap_or_else(PoisonError::into_inner);
    let reply =
      REPLIED.wait_while(reply, |x| x.is_none()).unwrap_or_else(PoisonError::into_inner).take();
    release(reason);
    release(context);
    reply
  };

  let reply = reply.unwrap_or_else(|| Err("no reply".into()));
  reply.map_err(|e| bad(format!("not confirmed: {e}")))
}

// MARK: Objective-C

type Id = *mut c_void;
type Sel = *const c_void;

#[link(name = "objc")]
unsafe extern "C" {
  fn objc_getClass(name: *const c_char) -> Id;
  fn sel_registerName(name: *const c_char) -> Sel;
  fn objc_msgSend();
}

// The class of blocks on the stack, in libSystem.
unsafe extern "C" {
  static _NSConcreteStackBlock: u8;
}

#[link(name = "LocalAuthentication", kind = "framework")]
unsafe extern "C" {}

/// objc_msgSend, cast to each message's own function type before a call: arm64 needs the exact one.
const MSG_SEND: unsafe extern "C" fn() = objc_msgSend;

/// A block literal as clang lays out `^(BOOL ok, NSError *error)`, capturing nothing:
/// https://clang.llvm.org/docs/Block-ABI-Apple.html
#[repr(C)]
struct Block {
  isa: *const c_void,
  flags: i32,
  reserved: i32,
  invoke: unsafe extern "C" fn(*const Block, u8, Id),
  descriptor: *const Descriptor,
}

#[repr(C)]
struct Descriptor {
  reserved: usize,
  size: usize,
}

/// No copy or dispose helpers: `Block_copy` copies the bytes.
static DESCRIPTOR: Descriptor = Descriptor { reserved: 0, size: size_of::<Block>() };

/// The block's code: LocalAuthentication calls it once, on a queue of its own.
unsafe extern "C" fn replied(_: *const Block, ok: u8, error: Id) {
  let reply = if ok != 0 { Ok(()) } else { Err(describe(error)) };
  *REPLY.lock().unwrap_or_else(PoisonError::into_inner) = Some(reply);
  REPLIED.notify_one();
}

fn sel(name: &CStr) -> Sel {
  // SAFETY: a C string, registered or looked up by the runtime.
  unsafe { sel_registerName(name.as_ptr()) }
}

/// A new LAContext, kc's to release.
unsafe fn context() -> io::Result<Id> {
  // SAFETY: a C string; `new` on a class returns a retained object.
  unsafe {
    let class = objc_getClass(c"LAContext".as_ptr());
    if class.is_null() {
      return Err(bad("no LocalAuthentication"));
    }

    let new: unsafe extern "C" fn(Id, Sel) -> Id = mem::transmute(MSG_SEND);
    Ok(new(class, sel(c"new")))
  }
}

/// A new NSString of `x`, kc's to release.
unsafe fn string(x: &str) -> Id {
  // SAFETY: `alloc` and NSString's initializer, which copies the bytes of a str.
  unsafe {
    let alloc: unsafe extern "C" fn(Id, Sel) -> Id = mem::transmute(MSG_SEND);
    let init: unsafe extern "C" fn(Id, Sel, *const u8, usize, usize) -> Id =
      mem::transmute(MSG_SEND);
    let string = alloc(objc_getClass(c"NSString".as_ptr()), sel(c"alloc"));
    init(string, sel(c"initWithBytes:length:encoding:"), x.as_ptr(), x.len(), UTF8)
  }
}

unsafe fn release(x: Id) {
  // SAFETY: an object kc retained.
  unsafe {
    let release: unsafe extern "C" fn(Id, Sel) = mem::transmute(MSG_SEND);
    release(x, sel(c"release"));
  }
}

/// An NSError's localized description, as `Canceled by user.`
fn describe(error: Id) -> String {
  if error.is_null() {
    return "unknown error".into();
  }

  // SAFETY: an NSError alive for the call, sent messages NSError and NSString declare; the C string
  // lives as long as the description, which is copied before either goes.
  unsafe {
    let get: unsafe extern "C" fn(Id, Sel) -> Id = mem::transmute(MSG_SEND);
    let utf8: unsafe extern "C" fn(Id, Sel) -> *const c_char = mem::transmute(MSG_SEND);
    let text = utf8(get(error, sel(c"localizedDescription")), sel(c"UTF8String"));
    if text.is_null() {
      "unknown error".into()
    } else {
      CStr::from_ptr(text).to_string_lossy().into()
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn marks() {
    let data = mark(b"abc");
    assert_eq!(unmark(&data), Some(&b"abc"[..]));
    assert_eq!(unmark(&mark(b"")), Some(&b""[..]));
    assert_eq!(unmark(b"abc"), None);
    assert_eq!(unmark(b""), None);
    assert_eq!(unmark(&data[1..]), None);
  }

  #[test]
  fn a_block_is_laid_out_as_clang_does() {
    // isa, flags and reserved, invoke, descriptor.
    assert_eq!(size_of::<Block>(), 32);
    assert_eq!(mem::offset_of!(Block, invoke), 16);
  }
}
