# pam-bindings

[![Test Status](https://github.com/lvkv/pam-rs/actions/workflows/rust.yml/badge.svg)](https://github.com/lvkv/pam-rs/actions/workflows/rust.yml)
[![Crate](https://img.shields.io/crates/v/pam-bindings.svg)](https://crates.io/crates/pam-bindings)

Simplified PAM module creation in Rust.

```rust
use pam::constants::{PamFlag, PamResultCode};
use pam::module::{PamHandle, PamHooks};
use std::ffi::CStr;

struct AliceOnly;
pam::pam_hooks!(AliceOnly);

impl PamHooks for AliceOnly {
    fn sm_authenticate(pamh: &mut PamHandle, _args: Vec<&CStr>, _flags: PamFlag) -> PamResultCode {
        let username = match pamh.get_user(None) {
            Ok(username) => username,
            Err(e) => {
                eprintln!("failed to get username, error code: {e:?}");
                return e;
            }
        };

        match username.as_str() {
            "alice" => PamResultCode::PAM_SUCCESS,
            _ => PamResultCode::PAM_AUTH_ERR,
        }
    }
}
```

## Introduction

The Pluggable Authentication Modules (PAM) framework enables systems to
authenticate users and perform other functions by composing PAM modules,
which are distributed as shared libraries.

The goal of this library is to provide a simple, type-safe API to write
these modules.

## Platform support

- Linux, using Linux-PAM
- FreeBSD and macOS, using OpenPAM

The crate doesn't build for other targets. Please open an issue if you'd
like support for other platforms.

The numeric values of PAM's constants differ between these platforms, so
always refer to them by name. Some only exist on certain platforms, and
using them elsewhere is a compile error:

| Name | Platforms |
|---|---|
| `PamResultCode::{PAM_CONV_AGAIN, PAM_INCOMPLETE}` | Linux |
| `PamResultCode::PAM_BAD_ITEM` | Linux, FreeBSD |
| `PamResultCode::PAM_DOMAIN_UNKNOWN` | FreeBSD, macOS |
| `PamResultCode::{PAM_BAD_HANDLE, PAM_BAD_FEATURE, PAM_BAD_CONSTANT}` | FreeBSD |
| `PAM_RADIO_TYPE` | Linux |
| `ItemType::{FailDelay, XDisplay, XAuthData, AuthTokType}` | Linux |

## Usage

Add `pam-bindings` to your dependencies in Cargo.toml:

```toml
[dependencies]
pam-bindings = "0.4.0"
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
