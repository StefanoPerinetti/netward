.PHONY: check fmt lint test licenses

check: fmt lint test

fmt:
	cargo fmt --all -- --check

lint:
	cargo clippy --workspace --all-targets -- -D warnings

test:
	cargo test --workspace

fix:
	cargo fmt --all

licenses:
	cargo about generate about.hbs > THIRD-PARTY-LICENSES