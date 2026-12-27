use pam::constants::{PamFlag, PamResultCode};
use pam::module::{PamHandle, PamHooks};
use pam::pam_hooks;
use std::ffi::CStr;

/// Returns the result code named by the module's first argument.
struct ResultCode;
pam_hooks!(ResultCode);

fn named_code(args: &[&CStr]) -> PamResultCode {
    match args.first().map(|arg| arg.to_bytes()) {
        Some(b"PAM_AUTH_ERR") => PamResultCode::PAM_AUTH_ERR,
        Some(b"PAM_USER_UNKNOWN") => PamResultCode::PAM_USER_UNKNOWN,
        Some(b"PAM_ACCT_EXPIRED") => PamResultCode::PAM_ACCT_EXPIRED,
        _ => PamResultCode::PAM_SERVICE_ERR,
    }
}

impl PamHooks for ResultCode {
    fn sm_authenticate(_pamh: &mut PamHandle, args: Vec<&CStr>, _flags: PamFlag) -> PamResultCode {
        named_code(&args)
    }

    fn acct_mgmt(_pamh: &mut PamHandle, args: Vec<&CStr>, _flags: PamFlag) -> PamResultCode {
        named_code(&args)
    }
}
