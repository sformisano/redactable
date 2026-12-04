//! Application layer: Redaction machinery.
//!
//! This module provides the infrastructure for applying redaction:
//!
//! - [`RedactableMapper`]: Internal trait for mapping values during traversal
//! - [`PolicyApplicable`]: Types that can have policies applied recursively
//! - [`redact`]: Low-level mapper entry point; raw leaves may pass through unchanged
//! - [`ScalarRedaction`]: Helper trait for scalar default values
//!
//! ## How `PolicyApplicable` Works
//!
//! For a field like:
//! ```text
//! #[sensitive(Secret)]
//! api_keys: Option<Vec<String>>
//! ```
//!
//! The generated code calls:
//! ```text
//! PolicyApplicable::<Secret>::apply_policy(api_keys, mapper)
//! ```
//!
//! At runtime, this recursively descends:
//! 1. `Option<Vec<String>>` → calls `.map(|v| PolicyApplicable::<Secret>::apply_policy(v, mapper))`
//! 2. `Vec<String>` → calls `.into_iter().map(|v| PolicyApplicable::<Secret>::apply_policy(v, mapper)).collect()`
//! 3. `String` → calls `mapper.map_sensitive::<_, Secret>(self)`
//!
//! The recursion handles any nesting depth automatically!

mod borrowed;
mod core;
mod leaf;
mod maps;
mod owned;
mod sets;
#[cfg(test)]
mod tests;

pub use core::{
    PolicyApplicable, PolicyApplicableRef, PolicyFormat, PolicyFormattingMapper,
    PolicyFormattingOutput, PolicyMapper, RedactableMapper, ScalarRedaction, apply_policy,
    apply_policy_ref, redact,
};
pub use maps::PolicyMapOutput;
