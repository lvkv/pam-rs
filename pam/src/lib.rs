//! Simplified PAM module creation in Rust.
//!
//! ```rust
//! use pam::constants::{PamFlag, PamResultCode};
//! use pam::module::{PamHandle, PamHooks};
//! use std::ffi::CStr;
//!
//! struct AliceOnly;
//! pam::pam_hooks!(AliceOnly);
//!
//! impl PamHooks for AliceOnly {
//!     fn sm_authenticate(pamh: &mut PamHandle, _args: Vec<&CStr>, _flags: PamFlag) -> PamResultCode {
//!         let username = match pamh.get_user(None) {
//!             Ok(username) => username,
//!             Err(e) => {
//!                 eprintln!("failed to get username, error code: {e:?}");
//!                 return e;
//!             }
//!         };
//!
//!         match username.as_str() {
//!             "alice" => PamResultCode::PAM_SUCCESS,
//!             _ => PamResultCode::PAM_AUTH_ERR,
//!         }
//!     }
//! }
//! # fn main() {}
//! ```
//!
//! # Introduction
//!
//! The Pluggable Authentication Modules (PAM) framework enables systems to
//! authenticate users and perform other functions by composing PAM modules,
//! which are distributed as shared libraries.
//!
//! The goal of this library is to provide a simple, type-safe API to write
//! these modules.
//!
//! # Platform support
//!
//! - Linux, using Linux-PAM
//! - FreeBSD and macOS, using OpenPAM
//!
//! The crate doesn't build for other targets. Please open an issue if you'd
//! like support for other platforms.
//!
//! The numeric values of PAM's constants differ between these platforms, so
//! always refer to them by name. Some only exist on certain platforms, and
//! using them elsewhere is a compile error:
//!
//! | Name | Platforms |
//! |---|---|
//! | `PamResultCode::{PAM_CONV_AGAIN, PAM_INCOMPLETE}` | Linux |
//! | `PamResultCode::PAM_BAD_ITEM` | Linux, FreeBSD |
//! | `PamResultCode::PAM_DOMAIN_UNKNOWN` | FreeBSD, macOS |
//! | `PamResultCode::{PAM_BAD_HANDLE, PAM_BAD_FEATURE, PAM_BAD_CONSTANT}` | FreeBSD |
//! | `PAM_RADIO_TYPE` | Linux |
//! | `ItemType::{FailDelay, XDisplay, XAuthData, AuthTokType}` | Linux |
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    improper_ctypes,
    improper_ctypes_definitions
)]

#[cfg(not(any(target_os = "linux", target_os = "freebsd", target_os = "macos")))]
compile_error!(
    "pam-bindings supports Linux-PAM (Linux) and OpenPAM (FreeBSD, macOS). Please open an issue if you'd like support for other platforms."
);

pub mod constants;
pub mod conv;
pub mod items;
#[doc(hidden)]
pub mod macros;
pub mod module;
pub mod secret;
mod sys;
