//! Checked tracing fields and an explicit text adapter.
//!
//! A plain field in a checked macro carries compact JSON text.
//! Enable `tracing-valuable` and compile with `--cfg tracing_unstable` for
//! nested subscriber values. The [`TracingRedactedExt`] adapter always
//! selects the producer's text for a native tracing call.
use std::fmt::{Debug, Display};

mod checked;
use crate::{
    BypassDebugRedaction, BypassDisplayRedaction, BypassJsonRedaction, Redactable, RedactedValue,
    RedactionPolicy, SensitiveValue,
};
#[doc(hidden)]
pub use ::tracing::{Level as __Level, event as __event};
#[doc(hidden)]
pub use checked::JsonField as __JsonField;
use serde::Serialize;
use tracing::field::{DisplayValue, display};

/// Marks types with an explicit diagnostic declaration.
pub trait TracingRedacted {}
/// Format the selected text for a tracing field.
pub trait TracingRedactedExt {
    /// Capture the selected text immediately for a native tracing field.
    fn tracing_redacted(&self) -> DisplayValue<String>;
}

impl<T: Redactable + ?Sized> TracingRedactedExt for T {
    fn tracing_redacted(&self) -> DisplayValue<String> {
        display(self.redact_as_string())
    }
}

impl TracingRedacted for RedactedValue {}

impl<T, P> TracingRedacted for SensitiveValue<T, P> where P: RedactionPolicy<T> {}

impl<T> TracingRedacted for BypassDisplayRedaction<T> where T: Display {}

impl<T> TracingRedacted for BypassDebugRedaction<T> where T: Debug {}

impl<T> TracingRedacted for BypassJsonRedaction<'_, T> where T: Serialize + ?Sized {}
