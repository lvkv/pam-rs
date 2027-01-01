# {{crate}}

[![Test Status](https://github.com/lvkv/pam-rs/actions/workflows/rust.yml/badge.svg)](https://github.com/lvkv/pam-rs/actions/workflows/rust.yml)
[![Crate](https://img.shields.io/crates/v/{{crate}}.svg)](https://crates.io/crates/{{crate}})

{{readme}}

## Usage

Add `{{crate}}` to your dependencies in Cargo.toml:

```toml
[dependencies]
{{crate}} = "{{version}}"
```

## Examples

Example PAM modules can be found under [`pam/examples`](https://github.com/lvkv/pam-rs/tree/main/pam/examples).

### Running an example

The exact paths and package names below may vary by distribution.

```bash
# Install prerequisites
sudo apt-get install -y libpam0g-dev pamtester

# Build an example PAM module
# This walkthrough uses the "username" example module
example=username
cargo build --example $example

# Register a PAM service that loads the module
service=test-pam-service
facility=session
sudo tee /etc/pam.d/$service <<EOF
$facility required    $(pwd)/target/debug/examples/lib$example.so
EOF

# Test the relevant PAM operation
operation=open_session
pamtester $service $USER $operation

# Clean up
sudo rm /etc/pam.d/$service
```

## Development

Use `cargo build` to build and `cargo test` to run unit and integration tests.

Note that integration tests require `pamtester` and, on Linux, `bwrap` ([bubblewrap](https://github.com/containers/bubblewrap)).

Other platforms have no equivalent of `bwrap`, so there the integration tests temporarily add services to the system's own `/etc/pam.d`.
They refuse to do so unless run as root with `PAM_RS_TEST_SYSTEM_PAM=1` set.
If the tests are interrupted, remove any `/etc/pam.d/pam-rs-test-*` files that are left behind.

The PAM constants under `pam/src/sys` are generated from each platform's PAM headers and committed, so building the crate requires neither the headers nor [`bindgen`](https://rust-lang.github.io/rust-bindgen/).
To regenerate them all, on any platform with `libclang` and network access:

```bash
cargo run --locked --manifest-path generator/Cargo.toml
```

This downloads the headers from the exact commits listed in [`generator/src/platforms.rs`](https://github.com/lvkv/pam-rs/blob/main/generator/src/platforms.rs), verifies their checksums, and runs a pinned version of `bindgen`, so the output only changes when one of those is deliberately updated.
CI checks that it matches what is committed.

For a full list of relevant development commands, see the [`rust.yml`](https://github.com/lvkv/pam-rs/blob/main/.github/workflows/rust.yml) GitHub Actions workflow.

## Acknowledgements

The initial contents of this repository were heavily borrowed from:

- [tozny/rust-pam](https://github.com/tozny/rust-pam)
- [ndenev/pam_groupmap](https://github.com/ndenev/pam_groupmap)
- [beatgammit/pam-http](https://github.com/beatgammit/pam-http)
