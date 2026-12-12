//! Routing from Axis's `crates/framework/public/application/src/macros/logging.rs`
//! and `observability/logger.rs`, revision 14417ae77286e45a7d4dbbd8e674a9a6cc091397.

use redactable::Redactable;
use serde_json::Value;

pub fn field_typed<T: Redactable + ?Sized>(value: &T) -> Value {
    value.to_redacted().json()
}

pub fn field_text<T: Redactable + ?Sized>(value: &T) -> Value {
    Value::String(value.to_redacted().text())
}

// The audit display renders a JSON-only diagnostic as compact JSON text.
pub fn audit_display<T: Redactable + ?Sized>(value: &T) -> String {
    value.to_redacted().text()
}

// This recursive routing preserves Axis's syntax and borrowing at each field.
// Qualified paths are macro hygiene: resolution happens at the invocation site.
macro_rules! axis_fields {
    (@acc [$($acc:expr),*]) => {
        serde_json::Value::Object([$($acc),*].into_iter().collect())
    };
    (@acc [$($acc:expr),*] $key:ident = %$value:expr, $($rest:tt)*) => {
        $crate::logging::axis_fields!(@acc [$($acc,)*
            (stringify!($key).to_owned(), $crate::logging::field_text(&$value))] $($rest)*)
    };
    (@acc [$($acc:expr),*] $key:ident = ?$value:expr, $($rest:tt)*) => {
        $crate::logging::axis_fields!(@acc [$($acc,)*
            (stringify!($key).to_owned(), $crate::logging::field_text(&$value))] $($rest)*)
    };
    (@acc [$($acc:expr),*] $key:ident = @$value:expr, $($rest:tt)*) => {
        $crate::logging::axis_fields!(@acc [$($acc,)*
            (stringify!($key).to_owned(), $crate::logging::field_typed(&$value))] $($rest)*)
    };
    (@acc [$($acc:expr),*] $key:ident = $value:expr, $($rest:tt)*) => {
        $crate::logging::axis_fields!(@acc [$($acc,)*
            (stringify!($key).to_owned(), $crate::logging::field_typed(&$value))] $($rest)*)
    };
    (@acc [$($acc:expr),*] $key:ident = %$value:expr) => {
        $crate::logging::axis_fields!(@acc [$($acc),*] $key = %$value,)
    };
    (@acc [$($acc:expr),*] $key:ident = ?$value:expr) => {
        $crate::logging::axis_fields!(@acc [$($acc),*] $key = ?$value,)
    };
    (@acc [$($acc:expr),*] $key:ident = @$value:expr) => {
        $crate::logging::axis_fields!(@acc [$($acc),*] $key = @$value,)
    };
    (@acc [$($acc:expr),*] $key:ident = $value:expr) => {
        $crate::logging::axis_fields!(@acc [$($acc),*] $key = $value,)
    };
    ($($fields:tt)*) => {
        $crate::logging::axis_fields!(@acc [] $($fields)*)
    };
}

pub(crate) use axis_fields;
