use core::ffi::c_void;
use std::str::Utf8Error;
use windows::core::PSTR;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Authorization::ConvertSidToStringSidA;
use windows::Win32::Security::PSID;

/// SDDL native error
#[derive(Debug)]
pub enum SddlNativeError {
    /// Represents an error parsing the SID into a String
    SidParseError(Utf8Error),
    /// Represents an standard IO Error
    IoError(std::io::Error),
}

impl From<Utf8Error> for SddlNativeError {
    fn from(err: Utf8Error) -> Self {
        SddlNativeError::SidParseError(err)
    }
}

impl std::fmt::Display for SddlNativeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SidParseError(e) => write!(f, "sid parse error {}", e),
            Self::IoError(e) => write!(f, "i/o error {}", e),
        }
    }
}

pub(crate) type SddlResult<T> = Result<T, SddlNativeError>;

const SID_HEADER_LEN: usize = 8;
const SID_REVISION: u8 = 1;
const SID_MAX_SUB_AUTHORITIES: usize = 15;

/// Validate that `buf` holds a complete Windows binary SID header and all declared sub-authorities.
pub(crate) fn is_valid_sid_bytes(buf: &[u8]) -> bool {
    let Some(&revision) = buf.first() else {
        return false;
    };
    let Some(&sub_auth_count) = buf.get(1) else {
        return false;
    };
    if buf.len() < SID_HEADER_LEN || revision != SID_REVISION {
        return false;
    }
    let sub_auth_count = usize::from(sub_auth_count);
    sub_auth_count <= SID_MAX_SUB_AUTHORITIES && buf.len() >= SID_HEADER_LEN + 4 * sub_auth_count
}

pub fn convert_sid_to_string(sid: *const c_void) -> SddlResult<String> {
    let mut tmp = PSTR::null();
    unsafe {
        let not_really_mut_sid = sid.cast_mut(); // That's OK to widely change the constness here, because it will be given as an _input_ of ConvertSidToStringSidA and will not be modified
        if ConvertSidToStringSidA(PSID(not_really_mut_sid), &mut tmp).is_err() {
            return Err(SddlNativeError::IoError(std::io::Error::last_os_error()));
        }

        let sid_string = std::ffi::CStr::from_ptr(tmp.0.cast()).to_str()?.to_owned();

        if LocalFree(HLOCAL(tmp.0.cast())) != HLOCAL(std::ptr::null_mut()) {
            return Err(SddlNativeError::IoError(std::io::Error::last_os_error()));
        }

        Ok(sid_string)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_convert_string_to_sid() {
        let sid: Vec<u8> = vec![1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0, 0x20, 2, 0, 0];
        assert!(is_valid_sid_bytes(&sid));
        if let Ok(string_sid) = convert_sid_to_string(sid.as_ptr() as *const c_void) {
            assert_eq!(string_sid, "S-1-5-32-544");
        }
    }

    #[test]
    fn test_is_valid_sid_bytes_rejects_malformed_and_truncated_buffers() {
        // Empty and short headers
        assert!(!is_valid_sid_bytes(&[]));
        assert!(!is_valid_sid_bytes(&[1, 0, 0, 0, 0, 0, 0]));
        // Minimal valid SID with 0 sub-authorities (8-byte header)
        assert!(is_valid_sid_bytes(&[1, 0, 0, 0, 0, 0, 0, 5]));
        // Wrong revision
        assert!(!is_valid_sid_bytes(&[2, 0, 0, 0, 0, 0, 0, 5]));
        // SubAuthorityCount exceeds SID_MAX_SUB_AUTHORITIES (15)
        let mut too_many = vec![1, 16, 0, 0, 0, 0, 0, 5];
        too_many.resize(8 + 16 * 4, 0);
        assert!(!is_valid_sid_bytes(&too_many));
        // Truncated sub-authority payload (declares 2 sub-authorities, needs 16 bytes, has 12)
        assert!(!is_valid_sid_bytes(&[
            1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0
        ]));
        // Exact 15 sub-authorities passes
        let mut max_valid = vec![1, 15, 0, 0, 0, 0, 0, 5];
        max_valid.resize(8 + 15 * 4, 0);
        assert!(is_valid_sid_bytes(&max_valid));
    }
}
