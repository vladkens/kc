## v0.2.0 – 2026-12-07

### Features

- Added `kc set --touch-id`: kc asks for Touch ID, or the login password, before it reads such a key, and `kc run` sets it only when it is named or referenced (#9)
- Added `kc dump` and `kc load`, which move keys to another Mac through a pipe, such as over ssh, with no file in between; a Touch ID key asks before the dump and stays one there (#8, #9)
- Added values from stdin to `kc set`, from a pipe or a file, as they are but for the newline ending a one-line value; a binary value is refused with a hint to base64 it (#7)
- Added a log of each key kc reads or changes, when and from which programs, never its value, in `~/Library/Logs/kc.log` (#10)

### Fixes

- Fixed saving into a locked keychain over ssh failing without the hint to unlock it (#8)

### Improvements

- Improved the release binary's hardening with macOS 26's Enhanced Security; older macOS ignores it (#11)

**Full Changelog**: https://github.com/vladkens/kc/compare/v0.1.0...v0.2.0

---

## v0.1.0 – 2026-12-04

### Features

- Added `kc set`, `get`, `copy`, `rm` and `ls`: secrets in the macOS login Keychain, each saved for a project folder (a Git repo's main checkout, shared by its worktrees) or with `-g` for every folder, and found from the current folder up to `/`, then in the global scope (#1)
- Added `kc run`, which runs a command with the folder's keys, the keys it names and the `kc://` references in `.env` as environment variables (#1)
- Added `kc import`, which moves a `.env` file's values into the Keychain and leaves `kc://` references in their place (#1)
- Added `kc gen`, which saves a random value and copies it (#1)
- Added a masked prompt for `kc set`, with stars, that takes pastes of a few KB and line breaks, such as a private key (#1)
- Added masking to `kc run`: a key the command prints shows as `<kc:NAME>` when its output goes to a pipe or a file; `--no-mask` turns it off (#3)
- Added keys only kc reads: the Keychain gives them to the signed kc without a prompt, and any other program, `security` too, gets a macOS dialog; `kc:` keys that `security` saved move to kc on its first run (#4, #5)
- Added values of any length, such as a 4 KB base64 certificate (#4)
- Added `kc help`, with each command's details in `kc help <command>` (#1, #2)
- Added installation with Homebrew: `brew install vladkens/tap/kc` (#1)

**Full Changelog**: https://github.com/vladkens/kc/commits/v0.1.0
