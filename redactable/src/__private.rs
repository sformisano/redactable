//! Support for expansions from the matching derive crate.
pub use crate::redaction::{declared_json, dual, format_text, projection, template};
/// Witness for a whole-type public serialization declaration.
pub trait DeclaredNotSensitive {}
#[cfg(feature = "slog")]
use crate::RedactedValue;
pub use serde;
pub use serde_json::Value;
#[cfg(feature = "slog")]
pub use slog;
#[doc(hidden)]
#[macro_export]
macro_rules! __redactable_include_impls {
    ($($implementation:item)*) => { $($implementation)* };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __redactable_omit_impls {
    ($($implementation:item)*) => {};
}

#[cfg(feature = "slog")]
pub use crate::__redactable_include_impls as with_slog;
#[cfg(feature = "tracing")]
pub use crate::__redactable_include_impls as with_tracing;
#[cfg(not(feature = "slog"))]
pub use crate::__redactable_omit_impls as with_slog;
#[cfg(not(feature = "tracing"))]
pub use crate::__redactable_omit_impls as with_tracing;

#[cfg(feature = "slog")]
#[doc(hidden)]
pub fn generated_redacted_json_placeholder() -> RedactedValue {
    RedactedValue::from_json(Value::String(crate::REDACTED_PLACEHOLDER.to_owned()))
}
