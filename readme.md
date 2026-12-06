<div align="center">

<h1>kc</h1>

**Secrets in the macOS Keychain, per project folder**

[<img src="https://badges.ws/github/release/vladkens/kc" alt="version" />](https://github.com/vladkens/kc/releases)
[<img src="https://badges.ws/github/license/vladkens/kc" alt="license" />](https://github.com/vladkens/kc/blob/main/LICENSE)
[<img src="https://badges.ws/badge/-/buy%20me%20a%20coffee/ff813f?icon=buymeacoffee&label" alt="donate" />](https://buymeacoffee.com/vladkens)

</div>

kc keeps API tokens and keys in your Mac's login Keychain instead of plain `.env` files, each saved for a project folder or for every folder, and runs commands with them as environment variables. No secret sits in a file or your shell history, and a command that prints one shows `<kc:NAME>` when its output goes to a pipe or a file, not a terminal.

```sh
brew install vladkens/tap/kc
kc set HF_TOKEN        # asks for the value, saves it for this folder
kc run -- hf whoami    # hf gets HF_TOKEN in its environment
```

## 🌟 Features

- 🔐 **The macOS Keychain** holds the values, locked with your login; no crypto of kc's own
- 📁 **A scope per project folder**: a repo's key is found in its subfolders and worktrees
- 🌍 Global keys for every folder (`-g`); a folder's own key of the same name wins
- 🚀 **`kc run`** puts keys in a command's environment; `.env` files keep `kc://` references
- 📥 `kc import` moves a `.env` file's values into the Keychain and rewrites the file
- 🚚 `kc dump` and `kc load` move keys to another Mac over ssh, through a pipe, not a file
- 🤖 **Masked in pipes and logs**: a printed key shows as `<kc:NAME>`; `--no-mask` for data
- ⌨️ A masked prompt with stars, pasted line breaks too (private keys); or a file or a pipe
- 🎲 `kc gen` saves a random value and copies it
- 👆 `kc set --touch-id`: kc asks for Touch ID before it reads the key, as for a certificate
- 📜 **A log** of each key read or changed, when and from which programs, never its value
- 🪶 One small signed binary, hardened: the Keychain gives keys to kc alone, others ask first

Requires macOS.

## 📥 Installation

```sh
brew install vladkens/tap/kc
```

Or from the sources:

```sh
git clone https://github.com/vladkens/kc && cd kc
make build && cp target/release/kc /usr/local/bin/
```

## 🚀 Usage

```sh
kc set OPENAI_API_KEY            # this folder's scope; -g: the global one
kc set CERT < cert.pem           # from a file or a pipe, as it is
kc ls                            # the keys visible here and their scopes
kc run -- npm run dev            # this folder's keys in the environment
kc run GH_TOKEN -- gh repo list  # a global key, by name
kc get OPENAI_API_KEY | wc -c    # the value to a pipe, never to the screen
kc import                        # .env's values into the Keychain
```

`kc help` lists the commands; `kc help <command>` has each one's details.

## 🔑 Scopes

A key saved here belongs to this folder or, in a Git repo, to its main checkout, which its worktrees share. `kc get`, `copy` and `run` look for it from the current folder up to `/`, then in the global scope, and the nearest wins. `kc run` sets every key of the folder scopes by itself; a global key, or one saved with `--touch-id`, only when it is named or referenced in `.env`:

```sh
DATABASE_URL=postgres://localhost/app
OPENAI_API_KEY=kc://           # the key of this variable's name
STRIPE_KEY=kc://STRIPE_TEST    # the key STRIPE_TEST
```

Each key is a generic password in the login Keychain with the service `kc:<name>` and the account its scope, so Keychain Access shows them too.

## 🔍 See also

- [envchain](https://github.com/sorah/envchain): environment variables in the macOS Keychain, in named namespaces
- [1Password CLI](https://developer.1password.com/docs/cli/reference/commands/run/): `op run` resolves `op://` references in `.env` files

## 🤝 Contributing

Pull requests are welcome, including ones made with agents: point yours at [AGENTS.md](AGENTS.md).

## 📝 License

Distributed under the [MIT License](LICENSE).
