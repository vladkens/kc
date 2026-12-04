# kc

A macOS CLI that keeps secrets in the login Keychain, each in a scope: a project folder (a Git repo's main checkout, shared by its worktrees) or global; it prints, copies or runs them into a command's environment, so tokens live in no `.env` file, shell history or agent chat. Agents carry out each change end to end by following this file.

Each fact has one source, which this file points to: what kc does is `readme.md` and `kc help`, dependencies `Cargo.toml`, checks the `Makefile`.

## Scope

- Host: macOS only. kc reaches the Keychain through Security.framework, with its own bindings in `keychain.rs`: an item it saves trusts its signature (Developer ID, identifier `me.vladkens.kc`: `make build` signs so on a Mac with the identity, `make pack` a release in CI, both with `kc.entitlements`, macOS 26's Enhanced Security), so a kc signed the same way reads without a prompt and any other program, `security` too, gets one. `security dump-keychain` lists the items, values unread. Every item `security` saved (the Python kc) moves to kc on the first command of a kc signed by a team that lists the keys (`ls`, `run`, `get` and the like), so no other program reads it silently; an unsigned build only reads it. kc has no crypto of its own.
- An item is a generic password: service `kc:<NAME>`, account the scope (`~/<path>` or `global`), label `kc:<NAME> (<scope>)`. Never change this layout: the person's items are stored in it. The data of a key saved with `--touch-id` starts with the mark in `touchid.rs`, which never changes either.
- A value never shows up in a command line typed by a person or an agent, in a log or in a terminal: `kc get` refuses a terminal, `kc set` reads it masked or from stdin.
- Prefer a small own routine to a dependency. Change dependencies only with `cargo add` / `cargo remove` / `cargo upgrade`, never by hand.

## Code

- Start every `.rs` file with the line `// Copyright (c) vladkens | MIT License | https://github.com/vladkens/kc`, then a `//!` doc whose first sentence says what the file does.
- Comment only what the code can't say: platform quirks, measured numbers, ordering that matters. Write code that reads like the code around it. Code taken from another project names it in the file's header (project, licence, link to the file).
- Every `unsafe` block has a `// SAFETY:` line.

## Tests

- `make check` (format; clippy with warnings denied; rust-lint's rules) and `make test` run before every commit.
- Unit-test what breaks silently: the arguments, the scopes, `.env` parsing and rewriting, the parsing of `security`'s output, `kc dump`'s lines, the prompt's keys. Unit tests never touch the Keychain.
- The proof of a change to the Keychain or the prompt is the binary `make build` signs on this Mac (an unsigned build's items trust only that build): throwaway names in a scratch folder's scope, removed after. Never read a person's own keys with it: they would move to it.

## Workflow

- Every change reaches `main` through a pull request from a `feat/<name>` branch; the person reviews and squash-merges it.
- Before committing, run `make check` and `make test`. `make prepare` rewrites files: not a check.
- Make each commit one meaningful change a person can check: one short lowercase line, no body, docs updated in the same commit.
- Ask the person only when what kc does must change, a dependency is needed, or the request is ambiguous. Otherwise decide and say so in your report.
- CI runners are `macos-latest` and the like, never pinned.
- Keep docs to `readme.md`, `kc help`, the rustdoc and `AGENTS.md`. No progress journals, run logs or disclaimer paragraphs.
