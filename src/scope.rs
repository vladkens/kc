// Copyright (c) vladkens | MIT License | https://github.com/vladkens/kc
//! Scopes, where a key belongs: a folder, written with `~` for the home folder, or `global`. In a
//! Git repo the folder is the repo's main checkout, which its worktrees share.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::{env, io};

pub const GLOBAL: &str = "global";

/// The scope a key is saved in from here.
pub fn here(global: bool) -> io::Result<String> {
  if global {
    return Ok(GLOBAL.into());
  }

  let root = git().map_or(env::current_dir()?, |(_, root)| root);
  Ok(short(&root, &home()))
}

/// The scopes a key is looked up in from here, nearest first: this folder and its parents, from
/// a worktree on through the main checkout and its parents, then `global`.
pub fn cascade(global: bool) -> io::Result<Vec<String>> {
  if global {
    return Ok(vec![GLOBAL.into()]);
  }

  Ok(chain(&env::current_dir()?, git(), &home()))
}

fn chain(cwd: &Path, git: Option<(PathBuf, PathBuf)>, home: &Path) -> Vec<String> {
  let mut dirs: Vec<&Path> = cwd.ancestors().collect();
  if let Some((top, root)) = &git
    && let Some(i) = dirs.iter().position(|x| x == top)
  {
    dirs.truncate(i + 1);
    dirs.extend(root.ancestors());
  }

  let mut scopes: Vec<String> = Vec::new();
  for x in dirs.iter().map(|x| short(x, home)).chain([GLOBAL.into()]) {
    if !scopes.contains(&x) {
      scopes.push(x);
    }
  }

  scopes
}

/// The Git repo around this folder: its top and its main checkout.
fn git() -> Option<(PathBuf, PathBuf)> {
  let args = ["rev-parse", "--path-format=absolute", "--show-toplevel", "--git-common-dir"];
  let out = Command::new("git").args(args).stderr(Stdio::null()).output().ok()?;
  if !out.status.success() {
    return None;
  }

  let out = String::from_utf8(out.stdout).ok()?;
  let mut lines = out.lines().map(PathBuf::from);
  let (top, common) = (lines.next()?, lines.next()?);
  // A worktree's common dir is the main checkout's .git; a submodule's is inside its parent's.
  let root = match common.file_name() {
    Some(x) if x == ".git" => common.parent()?.to_path_buf(),
    _ => top.clone(),
  };

  Some((top, root))
}

fn home() -> PathBuf {
  env::home_dir().unwrap_or_default()
}

fn short(path: &Path, home: &Path) -> String {
  match path.strip_prefix(home) {
    Ok(x) if x.as_os_str().is_empty() => "~".into(),
    Ok(x) => format!("~/{}", x.display()),
    Err(_) => path.display().to_string(),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn chain(cwd: &str, git: Option<(&str, &str)>) -> Vec<String> {
    let git = git.map(|(a, b)| (PathBuf::from(a), PathBuf::from(b)));
    super::chain(Path::new(cwd), git, Path::new("/Users/a"))
  }

  #[test]
  fn shortens_home() {
    let home = Path::new("/Users/a");
    assert_eq!(short(Path::new("/Users/a"), home), "~");
    assert_eq!(short(Path::new("/Users/a/Code/x"), home), "~/Code/x");
    assert_eq!(short(Path::new("/Users/ab"), home), "/Users/ab");
    assert_eq!(short(Path::new("/tmp"), home), "/tmp");
  }

  #[test]
  fn scopes_go_up_to_global() {
    assert_eq!(
      chain("/Users/a/Code/x", None),
      ["~/Code/x", "~/Code", "~", "/Users", "/", "global"]
    );
    assert_eq!(chain("/tmp", None), ["/tmp", "/", "global"]);
  }

  #[test]
  fn a_worktree_goes_on_through_its_main_checkout() {
    let git = Some(("/Users/a/Code/x/.worktrees/w", "/Users/a/Code/x"));
    assert_eq!(
      chain("/Users/a/Code/x/.worktrees/w/src", git),
      [
        "~/Code/x/.worktrees/w/src",
        "~/Code/x/.worktrees/w",
        "~/Code/x",
        "~/Code",
        "~",
        "/Users",
        "/",
        "global"
      ]
    );

    let git = Some(("/tmp/w", "/Users/a/Code/x"));
    assert_eq!(
      chain("/tmp/w", git),
      ["/tmp/w", "~/Code/x", "~/Code", "~", "/Users", "/", "global"]
    );
  }
}
