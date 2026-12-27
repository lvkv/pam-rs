use crate::sys;
use libc::{c_int, c_uint};

pub type PamFlag = c_uint;
pub type PamItemType = c_int;
pub type PamMessageStyle = c_int;

/// Defines public constants from the raw ones of the same name in [`sys`].
///
/// The raw constants' types depend on how the platform's headers define them, hence the cast.
macro_rules! constants {
    ($type:ty: $($(#[$attr:meta])* $vis:vis $name:ident),+ $(,)?) => {
        $(
            $(#[$attr])*
            #[allow(
                clippy::cast_possible_wrap,
                clippy::cast_sign_loss,
                clippy::unnecessary_cast
            )]
            $vis const $name: $type = sys::$name as $type;
        )+
    };
}

// PAM flags. Their values differ between platforms.
constants! { PamFlag:
    pub PAM_SILENT,
    pub PAM_DISALLOW_NULL_AUTHTOK,
    pub PAM_ESTABLISH_CRED,
    pub PAM_DELETE_CRED,
    pub PAM_REINITIALIZE_CRED,
    pub PAM_REFRESH_CRED,
    pub PAM_CHANGE_EXPIRED_AUTHTOK,
}

// Message styles
constants! { PamMessageStyle:
    pub PAM_PROMPT_ECHO_OFF,
    pub PAM_PROMPT_ECHO_ON,
    pub PAM_ERROR_MSG,
    pub PAM_TEXT_INFO,
    /// Linux-PAM only.
    #[cfg(target_os = "linux")]
    pub PAM_RADIO_TYPE,
    // Intentionally not public: we don't yet have a send API for this style.
    #[cfg(target_os = "linux")]
    #[allow(dead_code)]
    pub(crate) PAM_BINARY_PROMPT,
}

/// Defines [`PamResultCode`] and its conversion from [`c_int`] from the raw constants in [`sys`].
macro_rules! result_codes {
    ($($(#[$attr:meta])* $name:ident),+ $(,)?) => {
        /// The PAM return values.
        ///
        /// Their numeric values differ between platforms, and some only exist on certain platforms.
        #[allow(non_camel_case_types, dead_code, clippy::cast_possible_wrap)]
        #[derive(Debug, PartialEq, Eq)]
        #[repr(C)]
        #[non_exhaustive]
        pub enum PamResultCode {
            $(
                $(#[$attr])*
                $name = sys::$name as isize,
            )+
        }

        impl TryFrom<c_int> for PamResultCode {
            /// The original value is returned when it does not name a known result code.
            type Error = c_int;

            /// Map a raw [`c_int`] to a [`PamResultCode`].
            #[allow(unused_doc_comments)]
            fn try_from(value: c_int) -> Result<Self, Self::Error> {
                $(
                    $(#[$attr])*
                    if value == Self::$name as c_int {
                        return Ok(Self::$name);
                    }
                )+
                Err(value)
            }
        }
    };
}

result_codes! {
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
    /// Linux and FreeBSD only.
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    PAM_BAD_ITEM,
    /// Linux only.
    #[cfg(target_os = "linux")]
    PAM_CONV_AGAIN,
    /// Linux only.
    #[cfg(target_os = "linux")]
    PAM_INCOMPLETE,
    /// FreeBSD and macOS only.
    #[cfg(any(target_os = "freebsd", target_os = "macos"))]
    PAM_DOMAIN_UNKNOWN,
    /// FreeBSD only.
    #[cfg(target_os = "freebsd")]
    PAM_BAD_HANDLE,
    /// FreeBSD only.
    #[cfg(target_os = "freebsd")]
    PAM_BAD_FEATURE,
    /// FreeBSD only.
    #[cfg(target_os = "freebsd")]
    PAM_BAD_CONSTANT,
}

impl PamResultCode {
    /// Map a [`c_int`] to a [`PamResultCode`].
    /// Unknown values are mapped to [`PamResultCode::PAM_SYSTEM_ERR`].
    pub(crate) fn from_raw(value: c_int) -> Self {
        Self::try_from(value).unwrap_or(Self::PAM_SYSTEM_ERR)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn result_codes_match_platform() {
        #[cfg(target_os = "linux")]
        let cases = [
            (PamResultCode::PAM_SUCCESS, 0),
            (PamResultCode::PAM_PERM_DENIED, 6),
            (PamResultCode::PAM_AUTH_ERR, 7),
            (PamResultCode::PAM_USER_UNKNOWN, 10),
            (PamResultCode::PAM_NEW_AUTHTOK_REQD, 12),
            (PamResultCode::PAM_ACCT_EXPIRED, 13),
            (PamResultCode::PAM_CONV_ERR, 19),
            (PamResultCode::PAM_IGNORE, 25),
            (PamResultCode::PAM_BAD_ITEM, 29),
        ];
        #[cfg(not(target_os = "linux"))]
        let cases = [
            (PamResultCode::PAM_SUCCESS, 0),
            (PamResultCode::PAM_CONV_ERR, 6),
            (PamResultCode::PAM_PERM_DENIED, 7),
            (PamResultCode::PAM_AUTH_ERR, 9),
            (PamResultCode::PAM_NEW_AUTHTOK_REQD, 10),
            (PamResultCode::PAM_USER_UNKNOWN, 13),
            (PamResultCode::PAM_ACCT_EXPIRED, 17),
            (PamResultCode::PAM_IGNORE, 25),
            #[cfg(target_os = "freebsd")]
            (PamResultCode::PAM_BAD_ITEM, 31),
        ];

        for (code, value) in cases {
            assert_eq!(PamResultCode::try_from(value).as_ref(), Ok(&code));
            assert_eq!(code as c_int, value);
        }
    }

    #[test]
    fn flags_match_platform() {
        let actual = [
            PAM_SILENT,
            PAM_DISALLOW_NULL_AUTHTOK,
            PAM_ESTABLISH_CRED,
            PAM_DELETE_CRED,
            PAM_REINITIALIZE_CRED,
            PAM_REFRESH_CRED,
            PAM_CHANGE_EXPIRED_AUTHTOK,
        ];
        #[cfg(target_os = "linux")]
        let expected = [0x8000, 0x1, 0x2, 0x4, 0x8, 0x10, 0x20];
        #[cfg(not(target_os = "linux"))]
        let expected = [0x8000_0000, 0x1, 0x1, 0x2, 0x4, 0x8, 0x4];

        assert_eq!(actual, expected);
    }

    #[test]
    fn unknown_codes_are_rejected() {
        for value in [-1, 1024] {
            assert_eq!(PamResultCode::try_from(value), Err(value));
            assert_eq!(
                PamResultCode::from_raw(value),
                PamResultCode::PAM_SYSTEM_ERR
            );
        }
    }
}
