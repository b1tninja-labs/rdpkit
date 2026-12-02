//! The one error type of the codec.

use core::fmt;

/// Why a PDU could not be decoded or encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The buffer ended before the structure did.
    Truncated,
    /// A field holds a value the specification does not permit.
    Invalid(&'static str),
    /// The structure is valid but this crate does not decode it yet.
    Unsupported(&'static str),
    /// The value does not fit the field that must carry it.
    TooLong(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated PDU"),
            Self::Invalid(what) => write!(f, "invalid {what}"),
            Self::Unsupported(what) => write!(f, "unsupported {what}"),
            Self::TooLong(what) => write!(f, "{what} too long"),
        }
    }
}

impl core::error::Error for Error {}
