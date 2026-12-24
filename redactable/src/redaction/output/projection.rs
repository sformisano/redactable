//! Borrowed field adapters shared by structured output and conservative Debug.
use super::{Redactable, RedactedValue};
use crate::{REDACTED_PLACEHOLDER, RedactionPolicy, Secret};
use serde::{Serialize, Serializer};
use std::marker::PhantomData;

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum Mode {
    Diagnostic,
    Debug,
}

#[derive(Copy, Clone)]
pub struct Child<'a, T>(pub &'a T, pub Mode);
impl<T: Redactable> Serialize for Child<'_, T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.__serialize_redacted(s, self.1)
    }
}

#[derive(Copy, Clone)]
pub struct Public<'a, T: ?Sized>(pub &'a T);
impl<T: Serialize + ?Sized> Serialize for Public<'_, T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        // A public serializer can emit more than the owned JSON model accepts.
        public_json(self.0)
            .map_err(|_| serde::ser::Error::custom("unrepresentable public field"))?
            .serialize(s)
    }
}

fn public_json<T: Serialize + ?Sized>(v: &T) -> serde_json::Result<serde_json::Value> {
    #[cfg(feature = "mask-map-keys")]
    let raw = super::map_keys::MaskMapKeys(v);
    #[cfg(not(feature = "mask-map-keys"))]
    let raw = v;
    serde_json::to_value(raw)
}

pub(crate) fn public_compact<T: Serialize + ?Sized>(v: &T) -> Result<String, std::fmt::Error> {
    public_json(v)
        .map(|value| value.to_string())
        .map_err(|_| std::fmt::Error)
}

// Only the checked public and explicit JSON bypass implementations call this.
pub(crate) fn public_snapshot<T: Serialize + ?Sized>(v: &T) -> RedactedValue {
    public_json(v).map_or_else(|_| selected::<Secret, T>(v), RedactedValue::from_json)
}

// This entry point requires a producer. No arbitrary Serialize -> RedactedValue.
pub fn snapshot<T: Redactable>(v: &T) -> RedactedValue {
    serde_json::to_value(Child(v, Mode::Diagnostic))
        .map_or_else(|_| selected::<Secret, T>(v), RedactedValue::from_json)
}

// A dual producer can select JSON without evaluating its text template.
pub fn json<T: Redactable>(v: &T) -> serde_json::Value {
    snapshot(v).into_json()
}

// A fallible write must finish privately before the caller can see the bytes.
pub fn buffered<T: Redactable>(v: &T, buffer: &mut Vec<u8>) {
    buffer.clear();
    if serde_json::to_writer(&mut *buffer, &Child(v, Mode::Diagnostic)).is_err() {
        buffer.clear();
        buffer.extend_from_slice(br#""[REDACTED]""#);
    }
}

pub fn compact<T: Redactable>(v: &T) -> Result<String, std::fmt::Error> {
    serde_json::to_string(&Child(v, Mode::Diagnostic)).map_err(|_| std::fmt::Error)
}

pub fn debug<T: Redactable>(
    v: &T,
    name: &str,
    f: &mut std::fmt::Formatter<'_>,
) -> std::fmt::Result {
    match serde_json::to_string(&Child(v, Mode::Debug)) {
        Ok(body) => write!(f, "{name}({body})"),
        Err(_) => f.write_str(REDACTED_PLACEHOLDER),
    }
}

pub struct Field<'a, P, T: ?Sized>(&'a T, PhantomData<P>, Mode);
impl<'a, P, T: ?Sized> Field<'a, P, T> {
    pub fn new(v: &'a T, mode: Mode) -> Self {
        Self(v, PhantomData, mode)
    }
}

impl<P: RedactionPolicy<T>, T: ?Sized> Serialize for Field<'_, P, T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.__serialize_redacted(s, self.2)
    }
}

impl<P: RedactionPolicy<T>, T: ?Sized> Redactable for Field<'_, P, T> {
    fn redact_as_json(&self) -> serde_json::Value {
        P::redact(self.0).into_owned().into()
    }

    fn to_redacted(&self) -> RedactedValue {
        selected::<P, T>(self.0)
    }

    fn __redactable_text(&self) -> Result<String, std::fmt::Error> {
        Ok(P::redact(self.0).into_owned())
    }

    fn __serialize_redacted<S: Serializer>(&self, s: S, mode: Mode) -> Result<S::Ok, S::Error> {
        match mode {
            Mode::Debug => s.serialize_str(REDACTED_PLACEHOLDER),
            Mode::Diagnostic => s.serialize_str(&P::redact(self.0)),
        }
    }
}

pub fn selected<P: RedactionPolicy<T>, T: ?Sized>(v: &T) -> RedactedValue {
    let text = P::redact(v).into_owned();
    RedactedValue::from_text_and_json(text.clone(), text.into())
}
