use crate::harness::pamtester_with_args;

/// Asserts that a module returning `code` makes the application see `expected_error`.
///
/// The expected text is spelled out by each test rather than looked up with `pam_strerror`, as a
/// wrong value for `code` would then go unnoticed.
fn assert_error(code: &str, service_line: &str, op: &str, expected_error: &str) {
    let output = pamtester_with_args("result_code", &[code], &[service_line], None, op, &[]);

    let actual_stdout = String::from_utf8_lossy(&output.stdout);
    let actual_stderr = String::from_utf8_lossy(&output.stderr);
    let mut expected_stderr = format!("pamtester: {expected_error}\n");
    let mut comparable_stderr = actual_stderr.to_string();
    // The capitalization of OpenPAM's messages depends on its version.
    if cfg!(not(target_os = "linux")) {
        expected_stderr = expected_stderr.to_lowercase();
        comparable_stderr = comparable_stderr.to_lowercase();
    }

    assert!(
        !output.status.success(),
        "stdout: {actual_stdout} stderr: {actual_stderr}"
    );
    assert_eq!("", actual_stdout);
    assert_eq!(expected_stderr, comparable_stderr);
}

#[test]
fn test_auth_err() {
    let expected_error = if cfg!(target_os = "linux") {
        "Authentication failure"
    } else {
        "Authentication error"
    };
    assert_error(
        "PAM_AUTH_ERR",
        "auth required",
        "authenticate",
        expected_error,
    );
}

#[test]
fn test_user_unknown() {
    let expected_error = if cfg!(target_os = "linux") {
        "User not known to the underlying authentication module"
    } else {
        "Unknown user"
    };
    assert_error(
        "PAM_USER_UNKNOWN",
        "account required",
        "acct_mgmt",
        expected_error,
    );
}

#[test]
fn test_acct_expired() {
    assert_error(
        "PAM_ACCT_EXPIRED",
        "account required",
        "acct_mgmt",
        "User account has expired",
    );
}
