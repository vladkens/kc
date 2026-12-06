.PHONY: prepare check test build update clean

LINT := uv run --script https://raw.githubusercontent.com/vladkens/lint/main/rust.py
CARGO_FLAGS := --release --locked
# The signature's identifier, as make build and pack sign: kc's items trust it and the team.
ID := me.vladkens.kc
# macOS 26's Enhanced Security, as make build and pack sign: a hardened heap, read-only dyld state
# and checks on the libraries loaded and the Mach messages received. Older systems ignore it.
ENT := kc.entitlements

prepare:
	cargo +nightly fmt
	$(LINT) fix
	cargo clippy $(CARGO_FLAGS) --fix --all-targets --allow-dirty --allow-no-vcs -- -D warnings

check:
	cargo +nightly fmt --check
	cargo clippy $(CARGO_FLAGS) --all-targets -- -D warnings
	$(LINT)

test:
	cargo test $(CARGO_FLAGS)

# kc's items trust the signature of the kc that saved them: the Developer ID's, when this Mac has it.
# CI signs a release the same way (pack).
build:
	cargo build $(CARGO_FLAGS)
	if security find-identity -v -p codesigning | grep -q "Developer ID Application"; then \
		codesign -f -s "Developer ID Application" -o runtime -i $(ID) --entitlements $(ENT) --timestamp=none target/release/kc; \
	fi
	ls -lh target/release/kc

update:
	cargo upgrade -i
	cargo update

clean:
	cargo clean

.PHONY: pack

# CI's publish job runs it (vladkens/actions rust-publish) on Linux, with shipo on the PATH and the
# APPLE_CERTIFICATE (a base64 .p12) and APPLE_CERTIFICATE_PASSWORD secrets. shipo signs by the
# Developer ID or fails: keys a release took over would trust another signature, and the next
# release couldn't read them. The build job's archives are untrusted (it runs dependencies' build
# scripts): each is packed again from rust-dist's four files by name, so no member's name reaches
# a command line.
pack: # kc in target/distrib's archives signed by the Developer ID, with shipo sign
	for f in target/distrib/kc-*.tar.gz; do \
		rm -rf target/pack && mkdir -p target/pack && tar xzf "$$f" -C target/pack && \
		shipo sign target/pack/kc --id $(ID) --entitlements $(ENT) && \
		tar czf "$$f" -C target/pack LICENSE readme.md kc kc.dSYM || exit 1; \
	done
