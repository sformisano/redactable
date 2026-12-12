//! End-to-end tests for the public redaction API.
//!
//! These tests exercise the integration of:
//! - `Sensitive` derive traversal,
//! - policy-bound redaction selection, and
//! - container traversal for common standard library types.

#![allow(clippy::redundant_locals)]

use redactable::{Redactable, RedactedValue};

fn log_redacted<T: Redactable>(value: &T) -> RedactedValue {
    value.to_redacted()
}

#[path = "integration_basic/text_policy.rs"]
mod text_policy;
#[path = "integration_basic/to_redacted.rs"]
mod to_redacted;
