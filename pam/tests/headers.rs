//! Checks the crate's constants against the system's PAM headers.

use pam::constants::{self, PamResultCode};
use pam::items::ItemType;
use std::fmt::Write;
use std::process::Command;

/// Pairs each constant's name in the headers with its value in the crate.
#[allow(clippy::cast_possible_wrap)]
fn crate_constants() -> Vec<(&'static str, i32)> {
    let mut all = Vec::new();

    // Flags are unsigned in the crate, but may be signed in the headers.
    macro_rules! flags {
        ($($name:ident),+ $(,)?) => {
            $(all.push((stringify!($name), constants::$name as i32));)+
        };
    }
    macro_rules! styles {
        ($($name:ident),+ $(,)?) => {
            $(all.push((stringify!($name), constants::$name));)+
        };
    }
    macro_rules! result_codes {
        ($($name:ident),+ $(,)?) => {
            $(all.push((stringify!($name), PamResultCode::$name as i32));)+
        };
    }
    macro_rules! items {
        ($($name:ident => $variant:ident),+ $(,)?) => {
            $(all.push((stringify!($name), ItemType::$variant as i32));)+
        };
    }

    flags!(
        PAM_SILENT,
        PAM_DISALLOW_NULL_AUTHTOK,
        PAM_ESTABLISH_CRED,
        PAM_DELETE_CRED,
        PAM_REINITIALIZE_CRED,
        PAM_REFRESH_CRED,
        PAM_CHANGE_EXPIRED_AUTHTOK,
    );

    styles!(
        PAM_PROMPT_ECHO_OFF,
        PAM_PROMPT_ECHO_ON,
        PAM_ERROR_MSG,
        PAM_TEXT_INFO,
    );
    #[cfg(target_os = "linux")]
    styles!(PAM_RADIO_TYPE);

    result_codes!(
        PAM_SUCCESS,
        PAM_OPEN_ERR,
        PAM_SYMBOL_ERR,
        PAM_SERVICE_ERR,
        PAM_SYSTEM_ERR,
        PAM_BUF_ERR,
        PAM_PERM_DENIED,
        PAM_AUTH_ERR,
        PAM_CRED_INSUFFICIENT,
        PAM_AUTHINFO_UNAVAIL,
        PAM_USER_UNKNOWN,
        PAM_MAXTRIES,
        PAM_NEW_AUTHTOK_REQD,
        PAM_ACCT_EXPIRED,
        PAM_SESSION_ERR,
        PAM_CRED_UNAVAIL,
        PAM_CRED_EXPIRED,
        PAM_CRED_ERR,
        PAM_NO_MODULE_DATA,
        PAM_CONV_ERR,
        PAM_AUTHTOK_ERR,
        PAM_AUTHTOK_RECOVERY_ERR,
        PAM_AUTHTOK_LOCK_BUSY,
        PAM_AUTHTOK_DISABLE_AGING,
        PAM_TRY_AGAIN,
        PAM_IGNORE,
        PAM_ABORT,
        PAM_AUTHTOK_EXPIRED,
        PAM_MODULE_UNKNOWN,
    );
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    result_codes!(PAM_BAD_ITEM);
    #[cfg(target_os = "linux")]
    result_codes!(PAM_CONV_AGAIN, PAM_INCOMPLETE);
    #[cfg(any(target_os = "freebsd", target_os = "macos"))]
    result_codes!(PAM_DOMAIN_UNKNOWN);
    #[cfg(target_os = "freebsd")]
    result_codes!(PAM_BAD_HANDLE, PAM_BAD_FEATURE, PAM_BAD_CONSTANT);

    items!(
        PAM_SERVICE => Service,
        PAM_USER => User,
        PAM_TTY => Tty,
        PAM_RHOST => RHost,
        PAM_CONV => Conv,
        PAM_AUTHTOK => AuthTok,
        PAM_OLDAUTHTOK => OldAuthTok,
        PAM_RUSER => RUser,
        PAM_USER_PROMPT => UserPrompt,
    );
    #[cfg(target_os = "linux")]
    items!(
        PAM_FAIL_DELAY => FailDelay,
        PAM_XDISPLAY => XDisplay,
        PAM_XAUTHDATA => XAuthData,
        PAM_AUTHTOK_TYPE => AuthTokType,
    );

    all
}

#[test]
fn constants_match_system_headers() {
    let constants = crate_constants();

    let mut source = String::from(
        "#include <stddef.h>\n#include <stdio.h>\n#include <security/pam_appl.h>\nint main(void) {\n",
    );
    for (name, _) in &constants {
        writeln!(source, "printf(\"{name} %d\\n\", (int){name});").unwrap();
    }
    source.push_str("return 0;\n}\n");

    let dir = tempfile::tempdir().unwrap();
    let source_path = dir.path().join("constants.c");
    let program_path = dir.path().join("constants");
    std::fs::write(&source_path, source).unwrap();

    let cc = std::env::var_os("CC").unwrap_or_else(|| "cc".into());
    let compiled = Command::new(cc)
        .arg("-o")
        .args([&program_path, &source_path])
        .output()
        .expect("this test requires a C compiler");
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );

    let output = Command::new(&program_path).output().unwrap();
    assert!(output.status.success());

    let mut actual = String::new();
    for (name, value) in constants {
        writeln!(actual, "{name} {value}").unwrap();
    }
    let expected = String::from_utf8(output.stdout).unwrap();
    let mismatches: Vec<_> = expected
        .lines()
        .zip(actual.lines())
        .filter(|(expected, actual)| expected != actual)
        .map(|(expected, actual)| format!("headers: {expected}, crate: {actual}"))
        .collect();
    assert!(mismatches.is_empty(), "{mismatches:#?}");
    assert_eq!(expected.lines().count(), actual.lines().count());
}
