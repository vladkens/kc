// Copyright (c) vladkens | MIT License | https://github.com/vladkens/kc
//! The command line: kc's commands and their arguments, parsed by hand, and the help.

use std::env;
use std::io::{self, IsTerminal};

use crate::{bad, is_name};

/// `kc help`: the commands, a line each; a command's details are in `COMMANDS`.
fn main_help() -> String {
  let (b, c) = (|x: &str| paint("1", x), |x: &str| paint("36", x));
  let cmds = [
    ("set <name>", "Save a value from a prompt or stdin"),
    ("gen <name> [length]", "Save a random value and copy it"),
    ("get <name>", "Write a value to a pipe, never to a terminal"),
    ("copy <name>", "Copy a value to the clipboard"),
    ("rm <name>", "Delete a key"),
    ("ls", "List the keys visible here"),
    ("run [name...] -- <cmd>", "Run a command with the keys in its environment"),
    ("import [file]", "Move a .env file's values into the Keychain"),
    ("dump [name...]", "Write keys to a pipe, for kc load on another Mac"),
    ("load", "Save the keys kc dump wrote"),
  ];
  let cmds: Vec<String> =
    cmds.iter().map(|(x, what)| format!("  {} {what}", c(&format!("{x:<22}")))).collect();

  format!(
    "{} {}: secrets in the macOS Keychain, per project folder\n\n{} kc <command> [args]\n\n{}\n{}\n\n\
     {} a key is saved for this folder (a Git repo's main checkout) and found\n\
     from here up to /, then in the global scope; {} the global scope only.\n\n\
     {} each key kc reads or changes, when and from which programs, never a\n\
     value, in ~/Library/Logs/kc.log.\n\n\
     Details: {}\nDocs: {}\n",
    b("kc"),
    env!("CARGO_PKG_VERSION"),
    b("Usage:"),
    b("Commands:"),
    cmds.join("\n"),
    b("Scopes:"),
    c("-g:"),
    b("Log:"),
    c("kc help <command>"),
    env!("CARGO_PKG_REPOSITORY"),
  )
}

/// Colored when stdout is a terminal and NO_COLOR isn't set (https://no-color.org).
fn paint(code: &str, x: &str) -> String {
  let on = io::stdout().is_terminal() && env::var_os("NO_COLOR").is_none_or(|x| x.is_empty());
  if on { format!("\x1b[{code}m{x}\x1b[0m") } else { x.to_string() }
}

/// Each command's help, for `kc help <command>` and `kc <command> --help`.
const COMMANDS: &[(&str, &str)] = &[
  (
    "set",
    "\
Usage: kc set <name> [-g] [--touch-id]

Prompt for a value and save it as <name> in this folder's scope, or the global
one with -g, in place of one there. The value is read from the terminal and
shown as stars; a pasted one may span lines. Enter saves, Ctrl+U clears, Ctrl+C
cancels.

When stdin is a pipe or a file, the value is read from it as it is, but for the
newline ending a one-line value: kc set SSH_KEY < ~/.ssh/id_ed25519. A binary
value is refused, since a variable can't hold it: base64 it, as with
base64 -i cert.p12 | kc set CERT, and decode it where it is used.

--touch-id: kc get, copy, run and dump ask for Touch ID, or the login password,
before they read the key, once a call for all such keys; over ssh, on the Mac's
own screen. kc run sets such a key only when it is named or referenced, like a
global one. The asking is kc's own, as macOS gates no command-line tool's keys:
kc 0.1.0, older than the flag, reads the key without asking. kc set without the
flag saves the key as an ordinary one.
",
  ),
  (
    "gen",
    "\
Usage: kc gen <name> [length] [-g]

Save a random value of letters and digits, 32 long by default, as <name> in
this folder's scope, or the global one with -g, and copy it to the clipboard.
Fails if <name> is there already: kc rm it first.
",
  ),
  (
    "get",
    "\
Usage: kc get <name> [-g]

Write the value of <name> to stdout as it is, without a newline; refused when
stdout is a terminal. It is found from this folder up to /, then in the global
scope; -g: only in the global scope.
",
  ),
  (
    "copy",
    "\
Usage: kc copy <name> [-g]

Copy the value of <name> to the clipboard, found as kc get finds it.
",
  ),
  (
    "rm",
    "\
Usage: kc rm <name> [-g]

Delete <name> from this folder's scope, or the global one with -g.
",
  ),
  (
    "ls",
    "\
Usage: kc ls [-a]

The keys visible here and their scopes: this folder's, its parents' and the
global one; -a: in every scope.
",
  ),
  (
    "run",
    "\
Usage: kc run [<name>...] [--env-file <file>] [--no-mask] -- <cmd> [<arg>...]

Run a command with keys in its environment, each as a variable of its name:
- every key of this folder's and its parents' scopes, not the global one, whose
  variable isn't set already, but a key saved with --touch-id (kc help set);
- each <name>, found as kc get finds it;
- each variable whose value is kc://<name>, or kc:// for its own name, in the
  environment or in the env file (.env, if there is one).
Fails before running the command if a key isn't found. Its stdout and stderr,
when not a terminal, pass through kc with each value of 4 bytes or more
replaced by <kc:NAME>, so a pipe or a log doesn't get the keys; kc says when it
replaced one. --no-mask leaves the output as it is, for data such as a database
dump or a download, where a key's value may turn up by chance.
",
  ),
  (
    "import",
    "\
Usage: kc import [<file>]

Move the values of a .env file (.env by default) into the Keychain, in this
folder's scope: each KEY=value is saved as KEY and becomes KEY=kc://KEY in the
file, for kc run. Empty and kc:// values stay. Listed as skipped and left in
the file: values with line breaks, escapes or $ (they would change), and keys
already in this scope or twice in the file (kc rm a key to import it).
",
  ),
  (
    "dump",
    "\
Usage: kc dump [<name>...]

Write every key, or each <name> in every scope it is in, to stdout for kc load
to save on another Mac (kc help load has the ssh command). Refused when stdout
is a terminal. A key is a line with its scope and value in hex, which isn't
encryption: keep it in a pipe, not in a file. A key kc can't read stops the
dump before a line is written. A key saved with --touch-id asks first, once for
all of them, and stays so on the other Mac.
",
  ),
  (
    "load",
    "\
Usage: kc load

Save the keys kc dump wrote, read from stdin, each in its scope: a folder in
the home folder is the same folder in this Mac's home, global stays global.
A key already there is listed as skipped and stays (kc rm it to load it). If a
line isn't kc dump's, nothing is saved.

Over ssh, the other Mac's keychain is locked: unlock it in the same session,
security unlock-keychain takes the login password as stdin's first line. Give
kc's path too, as ssh's PATH has no Homebrew. With m2's password in kc:
  sh -c 'kc get -g M2_PASSWORD; echo; kc dump' |
    ssh m2 'security unlock-keychain && /opt/homebrew/bin/kc load'
",
  ),
];

#[derive(Debug, PartialEq)]
pub enum Cmd {
  Help(Option<String>),
  Version,
  Set { name: String, global: bool, touch_id: bool },
  Gen { name: String, length: usize, global: bool },
  Get { name: String, global: bool },
  Copy { name: String, global: bool },
  Rm { name: String, global: bool },
  Ls { all: bool },
  Run { names: Vec<String>, env_file: Option<String>, mask: bool, cmd: Vec<String> },
  Import { file: String },
  Dump { names: Vec<String> },
  Load,
}

pub fn help(cmd: Option<&str>) -> String {
  match COMMANDS.iter().find(|(x, _)| Some(*x) == cmd) {
    Some((_, x)) => x.replacen("Usage:", &paint("1", "Usage:"), 1),
    None => main_help(),
  }
}

pub fn parse(args: impl IntoIterator<Item = String>) -> io::Result<Cmd> {
  let mut args = args.into_iter();
  let Some(cmd) = args.next() else { return Ok(Cmd::Help(None)) };
  let mut rest: Vec<String> = args.collect();

  match cmd.as_str() {
    "help" | "-h" | "--help" => {
      let topic = rest.into_iter().next();
      if let Some(x) = &topic
        && !COMMANDS.iter().any(|(name, _)| name == x)
      {
        return Err(bad(format!("unknown command {x}: see kc help")));
      }

      return Ok(Cmd::Help(topic));
    }
    "version" | "-V" | "--version" => return Ok(Cmd::Version),
    _ => {}
  }

  let flags: &[&str] = match cmd.as_str() {
    "set" => &["-g", "--touch-id"],
    "gen" | "get" | "copy" | "rm" => &["-g"],
    "ls" => &["-a", "--all"],
    "run" => &["--env-file", "--no-mask"],
    "import" | "dump" | "load" => &[],
    _ => return Err(bad(format!("unknown command {cmd}: see kc help"))),
  };

  let tail = match rest.iter().position(|x| x == "--") {
    Some(i) if cmd == "run" => rest.split_off(i).split_off(1),
    _ => Vec::new(),
  };

  let (mut set, mut pos, mut env_file) = (Vec::new(), Vec::new(), None);
  let mut it = rest.into_iter();
  while let Some(x) = it.next() {
    let (flag, value) = match x.split_once('=') {
      Some((flag, value)) if flag.starts_with("--") => (flag.to_string(), Some(value.to_string())),
      _ => (x.clone(), None),
    };

    match flag.as_str() {
      "-h" | "--help" => return Ok(Cmd::Help(Some(cmd))),
      "--env-file" if flags.contains(&"--env-file") => {
        let value = value.or_else(|| it.next());
        env_file = Some(value.ok_or_else(|| bad(format!("{cmd}: --env-file: no file given")))?);
      }
      _ if flags.contains(&flag.as_str()) && value.is_none() => set.push(flag),
      _ if x.starts_with('-') && x.len() > 1 => {
        return Err(bad(format!("{cmd}: unknown flag {x}, see kc help {cmd}")));
      }
      _ => pos.push(x),
    }
  }

  let global = set.iter().any(|x| x == "-g");
  let at_most = |n: usize| match pos.get(n) {
    Some(x) => Err(bad(format!("{cmd}: unexpected argument {x}"))),
    None => Ok(()),
  };
  let name = |x: Option<&String>| {
    let x = x.ok_or_else(|| bad(format!("{cmd}: no name given")))?;
    if !is_name(x) {
      return Err(bad(format!("invalid name {x}: use letters, digits and _")));
    }

    Ok(x.clone())
  };

  let cmd = match cmd.as_str() {
    "set" | "get" | "copy" | "rm" => {
      at_most(1)?;
      let name = name(pos.first())?;
      match cmd.as_str() {
        "set" => Cmd::Set { name, global, touch_id: set.iter().any(|x| x == "--touch-id") },
        "get" => Cmd::Get { name, global },
        "copy" => Cmd::Copy { name, global },
        _ => Cmd::Rm { name, global },
      }
    }
    "gen" => {
      at_most(2)?;
      let length = match pos.get(1) {
        None => 32,
        Some(x) => match x.parse() {
          Ok(0) | Err(_) => return Err(bad(format!("gen: not a positive length: {x}"))),
          Ok(n) => n,
        },
      };

      Cmd::Gen { name: name(pos.first())?, length, global }
    }
    "ls" => {
      at_most(0)?;
      Cmd::Ls { all: !set.is_empty() }
    }
    "run" => {
      if tail.is_empty() {
        let usage = "kc run [<name>...] [--env-file <file>] [--no-mask] -- <cmd> [<arg>...]";
        return Err(bad(format!("usage: {usage}")));
      }

      let names = pos.iter().map(|x| name(Some(x))).collect::<io::Result<_>>()?;
      Cmd::Run { names, env_file, mask: !set.iter().any(|x| x == "--no-mask"), cmd: tail }
    }
    "dump" => Cmd::Dump { names: pos.iter().map(|x| name(Some(x))).collect::<io::Result<_>>()? },
    "load" => {
      at_most(0)?;
      Cmd::Load
    }
    _ => {
      at_most(1)?;
      Cmd::Import { file: pos.first().cloned().unwrap_or(".env".into()) }
    }
  };

  Ok(cmd)
}

#[cfg(test)]
mod tests {
  use super::*;

  fn args(line: &str) -> io::Result<Cmd> {
    parse(line.split_whitespace().map(String::from))
  }

  fn run(names: &[&str], env_file: Option<&str>, cmd: &[&str]) -> Cmd {
    let names = names.iter().map(|x| x.to_string()).collect();
    let cmd = cmd.iter().map(|x| x.to_string()).collect();
    Cmd::Run { names, env_file: env_file.map(String::from), mask: true, cmd }
  }

  #[test]
  fn commands() {
    let name = || "HF_TOKEN".to_string();
    assert_eq!(args("").unwrap(), Cmd::Help(None));
    assert_eq!(args("help run").unwrap(), Cmd::Help(Some("run".into())));
    assert_eq!(args("set --help").unwrap(), Cmd::Help(Some("set".into())));
    assert_eq!(args("--version").unwrap(), Cmd::Version);

    let set = |global, touch_id| Cmd::Set { name: name(), global, touch_id };
    assert_eq!(args("set HF_TOKEN").unwrap(), set(false, false));
    assert_eq!(args("set -g HF_TOKEN").unwrap(), set(true, false));
    assert_eq!(args("set --touch-id HF_TOKEN -g").unwrap(), set(true, true));
    assert_eq!(args("get HF_TOKEN -g").unwrap(), Cmd::Get { name: name(), global: true });
    assert_eq!(args("copy HF_TOKEN").unwrap(), Cmd::Copy { name: name(), global: false });
    assert_eq!(args("rm HF_TOKEN").unwrap(), Cmd::Rm { name: name(), global: false });

    assert_eq!(args("gen HF_TOKEN").unwrap(), Cmd::Gen { name: name(), length: 32, global: false });
    assert_eq!(
      args("gen HF_TOKEN 8 -g").unwrap(),
      Cmd::Gen { name: name(), length: 8, global: true }
    );

    assert_eq!(args("ls").unwrap(), Cmd::Ls { all: false });
    assert_eq!(args("ls --all").unwrap(), Cmd::Ls { all: true });
    assert_eq!(args("import").unwrap(), Cmd::Import { file: ".env".into() });
    assert_eq!(args("import a.env").unwrap(), Cmd::Import { file: "a.env".into() });
    assert_eq!(args("dump").unwrap(), Cmd::Dump { names: vec![] });
    assert_eq!(args("dump A B").unwrap(), Cmd::Dump { names: vec!["A".into(), "B".into()] });
    assert_eq!(args("load").unwrap(), Cmd::Load);
  }

  #[test]
  fn run_takes_the_command_after_dashes() {
    assert_eq!(args("run -- hf whoami").unwrap(), run(&[], None, &["hf", "whoami"]));
    assert_eq!(args("run A B -- env").unwrap(), run(&["A", "B"], None, &["env"]));
    assert_eq!(
      args("run A --env-file x.env -- ls -la -- y").unwrap(),
      run(&["A"], Some("x.env"), &["ls", "-la", "--", "y"])
    );
    assert_eq!(args("run --env-file=x.env -- env").unwrap(), run(&[], Some("x.env"), &["env"]));
    assert_eq!(args("run -- env --help").unwrap(), run(&[], None, &["env", "--help"]));
    let unmasked = Cmd::Run { names: vec![], env_file: None, mask: false, cmd: vec!["env".into()] };
    assert_eq!(args("run --no-mask -- env").unwrap(), unmasked);
  }

  #[test]
  fn errors() {
    for x in [
      "nope",
      "help nope",
      "set",
      "set a-b",
      "set A B",
      "set A -x",
      "set A --touch-id=1",
      "get A --touch-id",
      "ls -g",
      "gen A 0",
      "gen A x",
      "get A --env-file x",
      "run A",
      "run --",
      "run --env-file",
      "run --no-mask=1 -- env",
      "run 1A -- env",
      "import a b",
      "dump -g",
      "dump a-b",
      "load A",
    ] {
      assert!(args(x).is_err(), "{x}");
    }
  }

  /// What the terminal shows: a color's codes take no column.
  fn plain(x: &str) -> String {
    let mut text = String::new();
    let mut code = false;
    for x in x.chars() {
      match x {
        '\x1b' => code = true,
        'm' if code => code = false,
        _ if !code => text.push(x),
        _ => {}
      }
    }

    text
  }

  #[test]
  fn help_fits_80_columns() {
    let main = plain(&help(None));
    assert!(main.starts_with(&format!("kc {}: ", env!("CARGO_PKG_VERSION"))));
    for text in COMMANDS.iter().map(|(_, x)| x.to_string()).chain([main]) {
      for x in text.lines() {
        assert!(x.chars().count() <= 80, "wider than 80 columns: {x}");
      }
    }
  }

  #[test]
  fn every_command_has_help() {
    for x in ["set", "gen", "get", "copy", "rm", "ls", "run", "import", "dump", "load"] {
      assert!(plain(&help(Some(x))).starts_with(&format!("Usage: kc {x}")), "{x}");
      assert!(plain(&help(None)).contains(&format!("\n  {x} ")), "{x}");
    }
  }
}
