//! Adapters for emitting redacted values through `slog`.
//!
//! This module connects redacting derives and the Bypass family with `slog`.
//! A native snapshot carrying JSON uses nested-value support. A text-only
//! snapshot emits a string.
//! Use `SlogRedactedExt::slog_redacted_json` for selected structured fields.
//! Direct borrowed `Sensitive` and `SensitiveDual` output is an opaque placeholder.
//!
//! Select your logger once with [`crate::logging::set_sink`] and
//! [`crate::logging::Sink::Slog`]. Redactable's checked macros select JSON for
//! plain fields. The `:%` and `:?` selectors use the producer's redacted text.
//! A nested-value drain can read an existing snapshot by reference or request
//! an owned copy for asynchronous logging.
//!
//! ```compile_fail
//! redactable::info!(count = 42_u32; "reviewed");
//! ```
//!
//! ```compile_fail
//! let token = String::from("raw token");
//! redactable::warn!(token:?; "retrying");
//! ```
//!
//! Validate public declarations and custom producers before logging.

use std::fmt::{Debug, Display};

#[cfg(feature = "tracing")]
use crate::tracing::TracingRedacted;

use serde::Serialize;
use slog::{Key, Record, Result as SlogResult, Serde, Serializer, Value as SlogValue};

use crate::{
    policy::RedactionPolicy,
    redaction::{
        BypassDebugRedaction, BypassDisplayRedaction, BypassJsonRedaction, Redactable,
        RedactedValue, SensitiveValue,
    },
};

/// Marker trait for types whose `slog` integration has a declared output policy.
///
/// This trait requires `slog::Value` so the type can be logged with slog.
/// Implementations redact their value or emit a representation declared public.
/// The marker validates neither confidentiality nor diagnostic usefulness.
///
/// The crate implements this marker for its declared adapters and wrappers.
/// It supplies no blanket implementation for raw types.
///
/// ```compile_fail
/// use redactable::slog::SlogRedacted;
///
/// fn assert_slog_redacted<T: SlogRedacted>() {}
///
/// assert_slog_redacted::<String>();
/// ```
pub trait SlogRedacted: SlogValue {}

impl<T: SlogRedacted + ?Sized> SlogRedacted for &T {}

#[doc(hidden)]
pub use ::slog::{Level as __Level, log as __log};

#[doc(hidden)]
#[macro_export]
macro_rules! __redactable_emit_slog {
    (@level Warn) => { $crate::slog::__Level::Warning };
    (@level $level:ident) => { $crate::slog::__Level::$level };
    (@field [] ($value:expr)) => {
        $crate::slog::__json($crate::__redactable_field!(json $value))
    };
    (@field [%] ($value:expr)) => { $crate::__redactable_field!(text $value) };
    (@field [?] ($value:expr)) => { $crate::__redactable_field!(text $value) };
    ($level:ident, $destination:expr, [$($key:ident [$($mode:tt)?] ($value:expr)),*], $message:expr) => {{
        // slog's kv! uses SingleKV::from in the caller's scope.
        #[allow(unused_imports)]
        use ::core::convert::From as _;
        $crate::slog::__log!(
            $destination, $crate::__redactable_emit_slog!(@level $level), "",
            "{}", $message;
            $($crate::logging::__field_key(::core::stringify!($key)) => $crate::__redactable_emit_slog!(@field [$($mode)?] ($value))),*
        )
    }};
}

/// Keep the snapshot borrowed until a drain requests ownership.
#[derive(Serialize)]
#[serde(transparent)]
struct BorrowedJson<'a>(&'a RedactedValue);

impl SlogValue for BorrowedJson<'_> {
    fn serialize(&self, _: &Record<'_>, key: Key, serializer: &mut dyn Serializer) -> SlogResult {
        serializer.emit_serde(key, self)
    }
}

impl slog::SerdeValue for BorrowedJson<'_> {
    fn as_serde(&self) -> &dyn erased_serde::Serialize {
        self.0
    }

    fn to_sendable(&self) -> Box<dyn slog::SerdeValue + Send + 'static> {
        Box::new(Serde(self.0.json()))
    }
}

#[doc(hidden)]
pub fn __json(value: &RedactedValue) -> impl SlogValue + '_ {
    BorrowedJson(value)
}

fn emit_value(
    value: &RedactedValue,
    record: &Record<'_>,
    key: Key,
    serializer: &mut dyn Serializer,
) -> SlogResult {
    if value.structured().is_some() {
        SlogValue::serialize(&BorrowedJson(value), record, key, serializer)
    } else {
        serializer.emit_str(key, value.message_field().1)
    }
}

// =============================================================================
// impl_slog_redacted! — SlogValue + SlogRedacted for Redactable types
// =============================================================================
//
// Most types in this module share the same SlogValue body: delegate to
// `emit_value(&self.to_redacted_cow(), ...)`. This macro generates both
// the SlogValue and SlogRedacted impls for those types.

macro_rules! impl_slog_redacted {
    // With generics: `@ [T, P] Type<T, P> where Bounds`
    (@ [$($gen:ident),+] $ty:ty where $($bounds:tt)+) => {
        impl<$($gen),+> SlogValue for $ty where $($bounds)+ {
            fn serialize(
                &self,
                record: &Record<'_>,
                key: Key,
                serializer: &mut dyn Serializer,
            ) -> SlogResult {
                emit_value(&self.to_redacted_cow(), record, key, serializer)
            }
        }

        impl<$($gen),+> SlogRedacted for $ty where $($bounds)+ {}
    };
    // Without generics: `Type`
    ($ty:ty) => {
        impl SlogValue for $ty {
            fn serialize(
                &self,
                record: &Record<'_>,
                key: Key,
                serializer: &mut dyn Serializer,
            ) -> SlogResult {
                emit_value(&self.to_redacted_cow(), record, key, serializer)
            }
        }

        impl SlogRedacted for $ty {}
    };
}

impl_slog_redacted!(RedactedValue);
impl_slog_redacted!(@ [T, P] SensitiveValue<T, P> where P: RedactionPolicy<T>);
impl_slog_redacted!(@ [T] BypassDisplayRedaction<T> where T: Display);
impl_slog_redacted!(@ [T] BypassDebugRedaction<T> where T: Debug);
impl_slog_redacted!(@ [T] BypassJsonRedaction<'_, T> where T: Serialize + ?Sized);

/// Extension trait for logging redacted values through slog.
///
/// `slog_redacted()` borrows the producer. Each time slog serializes the
/// record, the adapter requests the selected text. `slog_redacted_json()`
/// captures an owned JSON snapshot immediately.
///
/// Both methods require [`Redactable`]. To log raw public text, explicitly
/// approve its formatter with [`crate::BypassDisplayRedaction`] or
/// [`crate::BypassDebugRedaction`]. Use [`crate::BypassJsonRedaction`] to
/// approve an entire serialized value.
///
/// User policies and explicitly selected serializers can panic. A returned
/// serialization error discards the partial output.
///
/// ## Example
///
/// Enable `redactable/slog` and add `slog` and `serde_json` to your dependencies.
///
/// ```
/// # pub use redactable::*;
/// # mod example {
/// use redactable::slog::SlogRedactedExt;
/// use redactable::{Secret, Sensitive, Redactable};
///
/// #[derive(Sensitive)]
/// struct Event {
///     #[not_sensitive]
///     request_id: String,
///     #[not_sensitive]
///     attempt: u32,
///     #[sensitive(Secret)]
///     token: String,
/// }
/// # pub fn run() {
/// use ::slog::{Discard, Logger};
/// let event = Event { request_id: "review-42".into(), attempt: 3, token: "secret".into() };
/// assert_eq!(event.redact_as_json(), serde_json::json!({
///     "request_id": "review-42", "attempt": 3, "token": "[REDACTED]",
/// }));
/// let logger = Logger::root(Discard, ::slog::o!());
/// ::slog::info!(logger, "event"; "data" => event.slog_redacted_json());
/// # }
/// # }
/// # fn main() { example::run(); }
/// ```
pub trait SlogRedactedExt: Redactable {
    /// Wraps `&self` for slog logging of its redacted text.
    ///
    /// A JSON-only producer emits compact JSON text, as with
    /// tracing's display adapter.
    ///
    /// This borrowed adapter requires a sized producer. The owned JSON adapter
    /// also accepts unsized producers.
    ///
    /// ```compile_fail
    /// use redactable::{BypassDisplayRedaction, Redactable};
    /// use redactable::slog::SlogRedactedExt;
    ///
    /// let value = BypassDisplayRedaction("safe output");
    /// let producer: &dyn Redactable = &value;
    /// let _ = producer.slog_redacted();
    /// ```
    fn slog_redacted(&self) -> RedactedDisplayValue<'_, Self>
    where
        Self: Sized,
    {
        RedactedDisplayValue::new(self)
    }

    /// Returns a `slog::Value` that serializes as this value's redacted JSON.
    ///
    /// A text-only producer contributes `{"message": text}`.
    #[must_use]
    fn slog_redacted_json(&self) -> RedactedValue {
        RedactedValue::from_json(RedactedValue::json_from(self))
    }
}

impl<T: Redactable + ?Sized> SlogRedactedExt for T {}

#[doc(hidden)]
pub fn __slog_serialize_not_sensitive<T: Redactable + ?Sized>(
    value: &T,
    record: &Record<'_>,
    key: Key,
    serializer: &mut dyn Serializer,
) -> SlogResult {
    emit_value(&value.to_redacted_cow(), record, key, serializer)
}

/// Wrapper that emits a producer's redacted text through slog.
///
/// Use [`SlogRedactedExt::slog_redacted`] for ergonomic construction, or call
/// `RedactedDisplayValue::new(&value)` directly.
pub struct RedactedDisplayValue<'a, T: ?Sized>(&'a T);

impl<'a, T: ?Sized> RedactedDisplayValue<'a, T> {
    /// Wraps a reference to a `Redactable` value for slog logging.
    pub fn new(value: &'a T) -> Self {
        Self(value)
    }
}

// The producer is the admission bound. It selects the content; a JSON
// representation is emitted as compact text.
impl<T> SlogValue for RedactedDisplayValue<'_, T>
where
    T: Redactable,
{
    fn serialize(
        &self,
        _record: &Record<'_>,
        key: Key,
        serializer: &mut dyn Serializer,
    ) -> SlogResult {
        let value = self.0.to_redacted_cow();
        serializer.emit_str(key, &value.text_view())
    }
}

impl<T> SlogRedacted for RedactedDisplayValue<'_, T> where T: Redactable {}

#[cfg(feature = "tracing")]
impl<T> TracingRedacted for RedactedDisplayValue<'_, T> where T: Redactable {}
