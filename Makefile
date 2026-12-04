.PHONY: prepare check test build update clean

LINT := uv run --script https://raw.githubusercontent.com/vladkens/lint/main/rust.py
CARGO_FLAGS := --release --locked
# The signature's identifier, as make build and pack sign: kc's items trust it and the team.
ID := me.vladkens.kc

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
		codesign -f -s "Developer ID Application" -o runtime -i $(ID) --timestamp=none target/release/kc; \
	fi
	ls -lh target/release/kc

update:
	cargo upgrade -i
	cargo update

clean:
	cargo clean

.PHONY: pack

# rcodesign (apple-codesign 0.29.0) for Linux x64, pinned by its archive's SHA-256 as shipo pins it.
RCODESIGN := https://github.com/indygreg/apple-platform-rs/releases/download/apple-codesign/0.29.0/apple-codesign-0.29.0-x86_64-unknown-linux-musl.tar.gz
RCODESIGN_SHA256 := dbe85cedd8ee4217b64e9a0e4c2aef92ab8bcaaa41f20bde99781ff02e600002

# CI's publish job runs it (vladkens/actions rust-publish) with the APPLE_CERTIFICATE (a base64
# .p12) and APPLE_CERTIFICATE_PASSWORD secrets. Another signature than a Developer ID's fails it:
# keys that release took over would trust it, and the next release couldn't read them. The build
# job's archives are untrusted (it runs dependencies' build scripts): each is packed again from
# rust-dist's four files by name, so no member's name reaches a command line.
pack: # kc in target/distrib's archives signed by the Developer ID, on Linux
	test -n "$$APPLE_CERTIFICATE" || { echo "pack: APPLE_CERTIFICATE is not set"; exit 1; }
	rm -rf target/pack && mkdir -p target/pack
	curl -fsSL $(RCODESIGN) -o target/pack/rcodesign.tar.gz
	echo "$(RCODESIGN_SHA256)  target/pack/rcodesign.tar.gz" | sha256sum -c --quiet
	tar xzf target/pack/rcodesign.tar.gz -C target/pack --strip-components 1
	umask 077 && printenv APPLE_CERTIFICATE | base64 -d > target/pack/id.p12 && \
		printenv APPLE_CERTIFICATE_PASSWORD > target/pack/id.password
	for f in target/distrib/kc-*.tar.gz; do \
		rm -rf target/pack/kc && mkdir target/pack/kc && tar xzf "$$f" -C target/pack/kc && \
		target/pack/rcodesign sign --p12-file target/pack/id.p12 \
			--p12-password-file target/pack/id.password \
			--binary-identifier $(ID) --code-signature-flags runtime target/pack/kc/kc && \
		target/pack/rcodesign print-signature-info target/pack/kc/kc | grep -q 'leaf\[subject.OU\]' && \
		tar czf "$$f" -C target/pack/kc LICENSE readme.md kc kc.dSYM || exit 1; \
	done
	rm target/pack/id.p12 target/pack/id.password
