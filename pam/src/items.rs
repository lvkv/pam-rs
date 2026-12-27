use crate::sys;

#[repr(i32)]
#[non_exhaustive]
#[allow(clippy::cast_possible_wrap)]
pub enum ItemType {
    /// The service name
    Service = sys::PAM_SERVICE as i32,
    /// The user name
    User = sys::PAM_USER as i32,
    /// The tty name
    Tty = sys::PAM_TTY as i32,
    /// The remote host name
    RHost = sys::PAM_RHOST as i32,
    /// The `pam_conv` structure
    Conv = sys::PAM_CONV as i32,
    /// The authentication token (password)
    AuthTok = sys::PAM_AUTHTOK as i32,
    /// The old authentication token
    OldAuthTok = sys::PAM_OLDAUTHTOK as i32,
    /// The remote user name
    RUser = sys::PAM_RUSER as i32,
    /// the prompt for getting a username
    UserPrompt = sys::PAM_USER_PROMPT as i32,
    /// app supplied function to override failure delays (Linux only)
    #[cfg(target_os = "linux")]
    FailDelay = sys::PAM_FAIL_DELAY as i32,
    /// X :display name (Linux only)
    #[cfg(target_os = "linux")]
    XDisplay = sys::PAM_XDISPLAY as i32,
    /// X :server authentication data (Linux only)
    #[cfg(target_os = "linux")]
    XAuthData = sys::PAM_XAUTHDATA as i32,
    /// The type for `pam_get_authtok` (Linux only)
    #[cfg(target_os = "linux")]
    AuthTokType = sys::PAM_AUTHTOK_TYPE as i32,
}

/// A type that can be requested by [`crate::module::PamHandle::get_item`].
///
/// This trait is sealed. The following code will not compile:
///
/// ```compile_fail,E0277
/// use pam::items::{Item, ItemType};
/// use std::ffi::c_char;
///
/// struct MyItem;
///
/// impl<'a> Item<'a> for MyItem {
///     type Raw = c_char;
///
///     fn type_id() -> ItemType {
///         ItemType::User
///     }
///
///     unsafe fn from_raw(_raw: *const c_char) -> Self {
///         Self
///     }
///
///     fn into_raw(self) -> *const c_char {
///         std::ptr::null()
///     }
/// }
/// ```
pub trait Item<'a>: private::Sealed {
    /// The `repr(C)` type that is returned (by pointer) by the underlying `pam_get_item` function.
    type Raw;

    /// The `ItemType` for this type
    fn type_id() -> ItemType;

    /// The function to convert from the pointer to the C-representation to this safer wrapper type
    ///
    /// # Safety
    ///
    /// This function can assume the pointer is a valid pointer to a `Self::Raw` instance valid for `'a`.
    unsafe fn from_raw(raw: *const Self::Raw) -> Self;

    /// The function to convert from this wrapper type to a C-compatible pointer.
    fn into_raw(self) -> *const Self::Raw;
}

/// Seals [`Item`].
mod private {
    pub trait Sealed {}
}

impl private::Sealed for crate::conv::Conv<'_> {}

macro_rules! cstr_item {
    ($name:ident) => {
        #[derive(Debug)]
        pub struct $name<'s>(pub &'s std::ffi::CStr);

        impl<'s> std::ops::Deref for $name<'s> {
            type Target = &'s std::ffi::CStr;
            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl private::Sealed for $name<'_> {}

        impl<'s> Item<'s> for $name<'s> {
            type Raw = libc::c_char;

            fn type_id() -> ItemType {
                ItemType::$name
            }

            unsafe fn from_raw(raw: *const Self::Raw) -> Self {
                unsafe { Self(std::ffi::CStr::from_ptr(raw)) }
            }

            fn into_raw(self) -> *const Self::Raw {
                self.0.as_ptr()
            }
        }
    };
}

cstr_item!(Service);
cstr_item!(User);
cstr_item!(Tty);
cstr_item!(RHost);
// Conv
cstr_item!(RUser);
cstr_item!(UserPrompt);

macro_rules! secret_cstr_item {
    ($name:ident, $doc:expr) => {
        #[doc = $doc]
        ///
        /// Borrow from PAM-owned memory.
        pub struct $name<'s>(&'s std::ffi::CStr);

        impl<'s> $name<'s> {
            /// Borrow the raw secret bytes without a null terminator.
            #[must_use]
            #[allow(clippy::missing_const_for_fn)]
            pub fn as_bytes(&self) -> &[u8] {
                self.0.to_bytes()
            }

            /// Return an owned copy of the bytes.
            #[must_use]
            pub fn to_owned_secret(&self) -> $crate::secret::SecretBytes {
                $crate::secret::SecretBytes::new(self.0.to_bytes().to_vec())
            }
        }

        impl std::fmt::Debug for $name<'_> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_tuple(stringify!($name))
                    .field(&"[redacted]")
                    .finish()
            }
        }

        impl private::Sealed for $name<'_> {}

        impl<'s> Item<'s> for $name<'s> {
            type Raw = libc::c_char;

            fn type_id() -> ItemType {
                ItemType::$name
            }

            unsafe fn from_raw(raw: *const Self::Raw) -> Self {
                unsafe { Self(std::ffi::CStr::from_ptr(raw)) }
            }

            fn into_raw(self) -> *const Self::Raw {
                self.0.as_ptr()
            }
        }
    };
}

secret_cstr_item!(AuthTok, "The user's current authentication token.");
secret_cstr_item!(OldAuthTok, "The user's previous authentication token.");
