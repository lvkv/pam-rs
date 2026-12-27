#!/bin/sh
#
# Run every test. Used by the CI job of each platform.
#
# It is not possible to run all the tests in a single `cargo test` invocation.
# Specifically, `--all-targets` does not cover doc tests [1].
#
# [1]: https://github.com/rust-lang/cargo/issues/6669

set -eux

# Run tests (debug)
cargo test \
    --workspace \
    --all-features \
    --verbose \
    --all-targets

# Run tests (release).
cargo test \
    --workspace \
    --all-features \
    --verbose \
    --all-targets \
    --release

# Run all doc tests (debug).
cargo test \
    --workspace \
    --all-features \
    --verbose \
    --doc

# Run all doc tests (release).
cargo test \
    --workspace \
    --all-features \
    --verbose \
    --doc \
    --release
