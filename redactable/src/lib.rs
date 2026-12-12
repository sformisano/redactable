//! Redact sensitive fields in logs, error messages and diagnostic JSON.
//!
//! Derive [`Sensitive`](derive@Sensitive) on a struct or enum. Put a policy
//! on a field once and enclosing types can reuse it without any attributes.
//!
//! ```
//! # #![allow(hidden_glob_reexports)]
//! # pub use redactable::*;
//! # fn main() {
//! # #[cfg(feature = "redaction")]
//! # {
//! use redactable::{Email, Redactable, Secret, Sensitive};
//!
//! #[derive(Sensitive)]
//! struct EmailAddress(#[sensitive(Email)] String);
//!
//! #[derive(Sensitive)]
//! struct Delivery {
//!     recipient: EmailAddress,
//!     #[not_sensitive]
//!     attempt: u32,
//!     #[sensitive(Secret)]
//!     body: Vec<u8>,
//! }
//!
//! let delivery = Delivery {
//!     recipient: EmailAddress("alice@example.com".into()),
//!     attempt: 2,
//!     body: b"Your receipt".to_vec(),
//! };
//!
//! let report = delivery.redact_as_json();
//! assert_eq!(report["recipient"], "al***@example.com");
//! assert_eq!(report["attempt"], 2);
//! assert_eq!(report["body"], "[REDACTED]");
//! # }
//! # }
//! ```
//!
//! `Secret` hides the entire field, including the length of the message.
//! The mailer can still send the original bytes. Serializing the delivery
//! with your own Serde implementation also uses the original data.
//!
//! Call `redact_as_string()` for compact JSON or `to_redacted()` to save
//! the result for reuse. Choose [`SensitiveDisplay`](derive@SensitiveDisplay)
//! for a formatted message or [`SensitiveDual`](derive@SensitiveDual) for
//! both the message and structured fields.
//!
//! The default features enable policies and redaction. Enable `log`, `slog`
//! or `tracing` for checked logging. See the [guide](https://github.com/sformisano/redactable/blob/main/README.md)
//! for examples and the [reference](https://github.com/sformisano/redactable/blob/main/docs/reference.md)
//! for supported types, features and output formats.
#![warn(
    anonymous_parameters,
    bare_trait_objects,
    elided_lifetimes_in_paths,
    missing_copy_implementations,
    rust_2018_idioms,
    trivial_casts,
    trivial_numeric_casts,
    unreachable_pub,
    unsafe_code,
    unused_extern_crates,
    unused_import_braces
)]
// <https://rust-lang.github.io/rust-clippy/stable>
#![warn(
    clippy::all,
    clippy::cargo,
    clippy::dbg_macro,
    clippy::float_cmp_const,
    clippy::get_unwrap,
    clippy::mem_forget,
    clippy::nursery,
    clippy::pedantic,
    clippy::todo,
    clippy::unwrap_used,
    clippy::uninlined_format_args
)]
// Allow some clippy lints
#![allow(
    clippy::cargo_common_metadata,
    clippy::missing_const_for_fn,
    clippy::missing_errors_doc,
    clippy::module_name_repetitions,
    clippy::must_use_candidate,
    clippy::use_self
)]
// Allow some lints while testing
#![cfg_attr(test, allow(clippy::non_ascii_literal, clippy::unwrap_used))]

pub use redactable_derive::{
    NotSensitive, NotSensitiveDisplay, Sensitive, SensitiveDisplay, SensitiveDual,
};

#[allow(unused_extern_crates)]
extern crate self as redactable;

// Module declarations
#[doc(hidden)]
#[cfg(feature = "redaction")]
pub mod __private;
#[cfg(feature = "log")]
pub mod log;
#[cfg(any(feature = "log", feature = "slog", feature = "tracing"))]
pub mod logging;
#[cfg(feature = "policy")]
pub mod policy;
#[cfg(feature = "redaction")]
mod redaction;
#[cfg(feature = "slog")]
pub mod slog;
#[cfg(all(feature = "testing", feature = "redaction"))]
pub mod testing;
#[cfg(feature = "tracing")]
pub mod tracing;

#[cfg(feature = "log")]
pub use log::LogRedactedExt;
#[cfg(feature = "policy")]
pub use policy::{
    BlockchainAddress, CreditCard, Email, EmailConfig, IpAddress, KeepConfig, MASK_CHAR,
    MaskConfig, PhoneNumber, Pii, REDACTED_PLACEHOLDER, RedactionPolicy, Secret,
    TextRedactionPolicy, Token,
};
#[cfg(feature = "redaction")]
pub use redaction::{
    BypassDebugRedaction, BypassDisplayRedaction, BypassJsonRedaction, BypassRedactionExt,
    PublicMapKey, Redactable, RedactedList, RedactedValue, SensitiveValue,
};
#[cfg(feature = "slog")]
pub use slog::{RedactedDisplayValue, SlogRedactedExt};
