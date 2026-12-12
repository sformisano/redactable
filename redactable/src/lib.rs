//! Choose which parts of a Rust value observers can see.
//!
//! Derive [`Sensitive`](derive@Sensitive) on a record. Each unannotated field
//! supplies its own `Redactable` output. Approve a public field with
//! `#[not_sensitive]` or select a policy with `#[sensitive(P)]`.
//! `Secret` hides the entire field, including length and optional presence.
//!
//! Import `Redactable` to get a traversable `serde_json::Value` with
//! `redact_as_json()` or an owned `String` with `redact_as_string()`.
//! Use `to_redacted()` to save the selection for multiple sinks.
//! Serializing the business value itself uses its own Serde implementation.
//!
//! The default features enable policies and diagnostic output. Enable
//! `log`, `slog` or `tracing` for checked logging.
//!
//! See the [guide](https://github.com/sformisano/redactable/blob/main/README.md)
//! and [reference](https://github.com/sformisano/redactable/blob/main/docs/reference.md).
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
