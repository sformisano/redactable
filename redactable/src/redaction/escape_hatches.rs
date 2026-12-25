//! Explicit disclosure at a single observation boundary.
use super::output::{
    Redactable, RedactedValue, format_text,
    projection::{public_compact, public_snapshot},
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt::{Debug, Display, Formatter, Result as FmtResult};

/// Borrows a value whose complete Display or JSON output you declare public.
///
/// The methods construct borrowed wrappers. Formatting or serialization
/// happens when the wrapper produces its output. The receiver can be unsized.
/// For example, `str` supports both methods, and serializable slices support
/// [`bypass_json()`](Self::bypass_json).
///
/// ```
/// use redactable::{BypassRedactionExt, Redactable};
///
/// let channel: &str = "web";
/// assert_eq!(channel.bypass_display().redact_as_string(), "web");
///
/// let codes: &[u16] = &[200, 204];
/// let field = codes.bypass_json();
/// assert!(std::ptr::eq(field.inner(), codes));
/// assert_eq!(field.redact_as_json(), serde_json::json!([200, 204]));
/// ```
pub trait BypassRedactionExt {
    /// Borrows `self` and declares its complete [`Display`] text public.
    #[must_use]
    fn bypass_display(&self) -> BypassDisplayRedaction<&Self>
    where
        Self: Display,
    {
        BypassDisplayRedaction(self)
    }

    /// Borrows `self` and declares its complete [`Serialize`] representation public as JSON.
    #[must_use]
    fn bypass_json(&self) -> BypassJsonRedaction<'_, Self>
    where
        Self: Serialize,
    {
        BypassJsonRedaction(self)
    }
}

impl<T: ?Sized> BypassRedactionExt for T {}

/// Logs a value's `Display` form without redacting it.
///
/// Constructing this wrapper declares that the complete formatted value is safe
/// to log. Construct it over a reference for a borrowed logging view
/// (`BypassDisplayRedaction(&value)`) or over the value itself when the wrapper
/// must own it. Consume an owned wrapper with [`Self::into_inner`].
///
/// Use `BypassDisplayRedaction(text)` for summary text you have reviewed as
/// public. The wrapper performs no redaction or check that every field appears
/// in the summary. Empty text is allowed.
///
/// # Raw serialization warning
///
/// `Serialize` and `Deserialize` transparently expose the complete inner value.
/// Keep that representation for transport and storage. Use the diagnostic
/// producer for logging. See [`BypassDebugRedaction`] for
/// `Debug`-selected output, [`BypassJsonRedaction`] for a borrowed JSON view.
///
/// ```
/// use redactable::{BypassDisplayRedaction, Redactable};
///
/// let count = BypassDisplayRedaction(42_u64);
/// assert_eq!(count.redact_as_string(), "42");
/// assert_eq!(count.into_inner(), 42);
/// ```
///
/// The `Display` bound is checked where the value is produced, so a type
/// without `Display` cannot reach a logging boundary this way:
///
/// ```compile_fail
/// use redactable::{BypassDisplayRedaction, Redactable};
///
/// struct NoDisplay;
///
/// fn main() {
///     let value = BypassDisplayRedaction(NoDisplay);
///     let _ = value.to_redacted();
/// }
/// ```
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BypassDisplayRedaction<T>(pub T);

impl<T> BypassDisplayRedaction<T> {
    /// Returns the inner value.
    #[must_use]
    pub fn inner(&self) -> &T {
        &self.0
    }

    /// Consumes the wrapper and returns the owned inner value.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Redactable for BypassDisplayRedaction<T>
where
    T: Display,
{
    fn to_redacted(&self) -> RedactedValue {
        RedactedValue::from_text(self.redact_as_string())
    }

    fn __redactable_text(&self) -> Result<String, std::fmt::Error> {
        format_text(format_args!("{}", self.0))
    }
}

impl<T> Display for BypassDisplayRedaction<T>
where
    T: Display,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.write_str(&self.redact_as_string())
    }
}

impl<T> Debug for BypassDisplayRedaction<T>
where
    T: Display,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.write_str(&self.redact_as_string())
    }
}

impl<T: Serialize> Serialize for BypassDisplayRedaction<T> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.0.serialize(serializer)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for BypassDisplayRedaction<T> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        T::deserialize(deserializer).map(Self)
    }
}

/// Logs a value's `Debug` form without redacting it.
///
/// Constructing this wrapper declares that the complete debug representation is
/// safe to log. Construct it over a reference for a borrowed logging view
/// (`BypassDebugRedaction(&value)`) or over the value itself when the wrapper
/// must own it. Consume an owned wrapper with [`Self::into_inner`].
///
/// # Raw serialization warning
///
/// `Serialize` and `Deserialize` transparently expose the complete inner value.
/// Keep that representation for transport and storage. Use the diagnostic
/// producer for logging. See [`BypassDisplayRedaction`] for
/// `Display`-selected output, [`BypassJsonRedaction`] for a borrowed JSON view.
///
/// ```
/// use redactable::{BypassDebugRedaction, Redactable};
///
/// let id = BypassDebugRedaction(("public", 7_u64));
/// assert_eq!(id.redact_as_string(), "(\"public\", 7)");
/// assert_eq!(id.into_inner(), ("public", 7));
/// ```
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BypassDebugRedaction<T>(pub T);

impl<T> BypassDebugRedaction<T> {
    /// Returns the inner value.
    #[must_use]
    pub fn inner(&self) -> &T {
        &self.0
    }

    /// Consumes the wrapper and returns the owned inner value.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Redactable for BypassDebugRedaction<T>
where
    T: Debug,
{
    fn to_redacted(&self) -> RedactedValue {
        RedactedValue::from_text(self.redact_as_string())
    }

    fn __redactable_text(&self) -> Result<String, std::fmt::Error> {
        format_text(format_args!("{:?}", self.0))
    }
}

impl<T> Debug for BypassDebugRedaction<T>
where
    T: Debug,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.write_str(&self.redact_as_string())
    }
}

impl<T: Serialize> Serialize for BypassDebugRedaction<T> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.0.serialize(serializer)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for BypassDebugRedaction<T> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        T::deserialize(deserializer).map(Self)
    }
}

/// Approve the borrowed Serde representation for diagnostic JSON.
///
/// The `mask-map-keys` feature masks keys, including JSON object keys.
pub struct BypassJsonRedaction<'a, T: ?Sized>(pub &'a T);

impl<T: ?Sized> BypassJsonRedaction<'_, T> {
    /// Returns the inner value.
    #[must_use]
    pub fn inner(&self) -> &T {
        self.0
    }
}

impl<T> Redactable for BypassJsonRedaction<'_, T>
where
    T: Serialize + ?Sized,
{
    fn to_redacted(&self) -> RedactedValue {
        public_snapshot(self.0)
    }

    fn __redactable_text(&self) -> Result<String, std::fmt::Error> {
        public_compact(self.0)
    }
}

impl<T> Debug for BypassJsonRedaction<'_, T>
where
    T: Serialize + ?Sized,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_tuple("BypassJsonRedaction")
            .field(&self.to_redacted())
            .finish()
    }
}
