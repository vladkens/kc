.PHONY: prepare check test build update clean

LINT := uv run --script https://raw.githubusercontent.com/vladkens/lint/main/rust.py
CARGO_FLAGS := --release --locked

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
build:
	cargo build $(CARGO_FLAGS)
	if security find-identity -v -p codesigning | grep -q "Developer ID Application"; then \
		codesign -f -s "Developer ID Application" -o runtime -i com.vladkens.kc --timestamp=none target/release/kc; \
	fi
	ls -lh target/release/kc

update:
	cargo upgrade -i
	cargo update

clean:
	cargo clean
