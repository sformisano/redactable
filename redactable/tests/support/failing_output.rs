//! A producer whose two public representations fail after writing private data.
use redactable::SensitiveDual;
use serde::{Serialize, Serializer, ser::SerializeSeq};
use std::fmt;

pub struct Partial;

impl Serialize for Partial {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(2))?;
        seq.serialize_element("private-json-fragment")?;
        Err(serde::ser::Error::custom("private-serializer-error"))
    }
}

impl fmt::Display for Partial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("private-text-fragment")?;
        Err(fmt::Error)
    }
}

#[derive(SensitiveDual)]
#[error("private-template-prefix {0}")]
pub struct Broken(#[not_sensitive] pub Partial);
