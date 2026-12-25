#[cfg(feature = "mask-map-keys")]
mod map_keys;
#[cfg(test)]
mod tests;

use std::{
    borrow::Cow,
    fmt::{Debug, Formatter, Result as FmtResult},
    rc::Rc,
    sync::Arc,
};

use serde::{Serialize, Serializer};
use serde_json::Value as JsonValue;

mod containers;
pub mod projection;
use crate::{REDACTED_PLACEHOLDER, RedactionPolicy, SensitiveValue};
use projection::{Child, Mode};
use std::fmt;

/// The value a logging boundary receives.
///
/// Obtain it from [`Redactable::to_redacted`]. The producer chooses whether a
/// value carries redacted text, redacted JSON, or both. Both [`Self::text`] and
/// [`Self::json`] always answer, adapting the stored representation when the
/// requested one was not built.
///
/// Serde borrows this value and serializes the same shape as [`Self::json`]
/// without cloning its stored JSON. Text-only values serialize as
/// `{"message": text}`.
///
/// Redaction finishes when the value is constructed. The accessors convert
/// the stored result. Nothing here is deferred, so holding a `RedactedValue`
/// never keeps the original value reachable and never runs a policy a second
/// time.
///
/// Construction is crate-private: a `RedactedValue` can only come from a
/// declared producer, a logging adapter, or the built-in null output for
/// `None` and `()`. There is no `From`, no `Deserialize`, and no mutable access.
#[derive(Clone, PartialEq, Eq)]
pub struct RedactedValue {
    text: Option<String>,
    json: Option<JsonValue>,
}

impl RedactedValue {
    const MESSAGE_KEY: &str = "message";

    /// Returns the redacted text for this value.
    ///
    /// A JSON-only value answers with its JSON rendered as compact text, which
    /// is what a text sink such as `tracing`'s display path emits for it.
    #[must_use]
    pub fn text(&self) -> String {
        self.text_view().into_owned()
    }

    pub(crate) fn text_view(&self) -> Cow<'_, str> {
        match (&self.text, &self.json) {
            (Some(text), _) => Cow::Borrowed(text),
            (None, Some(json)) => Cow::Owned(json.to_string()),
            // Unreachable: every constructor sets at least one representation.
            (None, None) => Cow::Borrowed(""),
        }
    }

    /// Moves freshly produced text or renders a snapshot into an owned string.
    pub(crate) fn text_from<T: Redactable + ?Sized>(producer: &T) -> String {
        match producer.to_redacted_cow() {
            Cow::Borrowed(value) => value.text(),
            Cow::Owned(mut value) => value.text.take().unwrap_or_else(|| value.text()),
        }
    }

    /// Returns the redacted JSON for this value.
    ///
    /// A text-only value answers with `{"message": text}`. The two
    /// representations are never merged into one shape: a value that carries
    /// both returns the JSON its producer built.
    #[must_use]
    pub fn json(&self) -> JsonValue {
        self.json
            .clone()
            .unwrap_or_else(|| JsonValue::from_iter([self.message_field()]))
    }

    pub(crate) fn message_field(&self) -> (&'static str, &str) {
        (Self::MESSAGE_KEY, self.text.as_deref().unwrap_or_default())
    }

    /// Returns owned JSON, moving a fresh result or copying the selected JSON of a borrowed value.
    pub(crate) fn json_from<T: Redactable + ?Sized>(producer: &T) -> JsonValue {
        match producer.to_redacted_cow() {
            Cow::Borrowed(value) => value.json(),
            Cow::Owned(value) => value.into_json(),
        }
    }

    fn into_json(self) -> JsonValue {
        self.json.unwrap_or_else(|| {
            JsonValue::from_iter([(Self::MESSAGE_KEY, self.text.unwrap_or_default())])
        })
    }

    pub(crate) fn from_text(text: String) -> Self {
        Self {
            text: Some(text),
            json: None,
        }
    }

    pub(crate) fn from_json(json: JsonValue) -> Self {
        Self {
            text: None,
            json: Some(json),
        }
    }

    /// Carries both representations, as `SensitiveDual` producers do.
    pub(crate) fn from_text_and_json(text: String, json: JsonValue) -> Self {
        Self {
            text: Some(text),
            json: Some(json),
        }
    }

    /// Borrows the stored JSON, if the producer supplied it.
    pub(crate) fn structured(&self) -> Option<&JsonValue> {
        self.json.as_ref()
    }
}

impl Serialize for RedactedValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.structured() {
            Some(json) => json.serialize(serializer),
            None => serializer.collect_map([self.message_field()]),
        }
    }
}

impl Debug for RedactedValue {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        let mut shown = formatter.debug_struct("RedactedValue");
        if let Some(text) = &self.text {
            shown.field("text", text);
        }
        if let Some(json) = &self.json {
            shown.field("json", json);
        }
        shown.finish()
    }
}

/// Selects the JSON and text a value can reveal in diagnostics.
///
/// Implement [`Self::to_redacted`] through a derived view. Audit every
/// disclosure in a handwritten implementation. Both direct methods work
/// on `&dyn Redactable`.
///
/// Containers delegate to each producer. Collections are unbounded unless
/// you explicitly select [`RedactedList`](crate::RedactedList). `None` and `()`
/// both produce null. `Some` has no extra tag.
#[diagnostic::on_unimplemented(
    message = "`{Self}` has no diagnostic representation",
    note = "derive Sensitive, select a policy such as #[sensitive(Secret)], or explicitly approve a public field with #[not_sensitive]"
)]
pub trait Redactable {
    /// Return the selected JSON value. Structured children remain objects and
    /// arrays. A text-only producer contributes `{"message": text}`.
    #[must_use]
    fn redact_as_json(&self) -> JsonValue {
        RedactedValue::json_from(self)
    }

    /// Return the selected text, using compact JSON for structured records
    /// without a text template. A formatting failure yields `[REDACTED]`.
    #[must_use]
    fn redact_as_string(&self) -> String {
        self.__redactable_text()
            .unwrap_or_else(|_| REDACTED_PLACEHOLDER.into())
    }

    /// Capture an owned diagnostic without retaining the business value.
    ///
    /// Derived producers discard a failed serialization or formatting stage
    /// and return the fixed marker for that channel.
    ///
    /// # Panics
    ///
    /// Panics in user policies, producers, formatters or serializers propagate.
    #[must_use]
    fn to_redacted(&self) -> RedactedValue;

    /// Reuse a saved snapshot when available.
    #[must_use]
    fn to_redacted_cow(&self) -> Cow<'_, RedactedValue> {
        Cow::Owned(self.to_redacted())
    }

    // Only the matching derive and runtime override these hooks. Erased and
    // handwritten producers need no additional methods.
    #[doc(hidden)]
    fn __serialize_redacted<S: Serializer>(&self, s: S, mode: Mode) -> Result<S::Ok, S::Error>
    where
        Self: Sized,
    {
        match mode {
            Mode::Debug => s.serialize_str(REDACTED_PLACEHOLDER),
            Mode::Diagnostic => self.to_redacted_cow().serialize(s),
        }
    }

    #[doc(hidden)]
    fn __redactable_text(&self) -> Result<String, fmt::Error> {
        Ok(RedactedValue::text_from(self))
    }
}

impl Redactable for RedactedValue {
    fn to_redacted(&self) -> RedactedValue {
        self.clone()
    }

    fn to_redacted_cow(&self) -> Cow<'_, RedactedValue> {
        Cow::Borrowed(self)
    }
}

impl<T: Redactable> Redactable for Option<T> {
    fn redact_as_json(&self) -> JsonValue {
        self.as_ref()
            .map_or(JsonValue::Null, Redactable::redact_as_json)
    }

    fn __redactable_text(&self) -> Result<String, fmt::Error> {
        self.as_ref()
            .map_or_else(|| Ok("null".into()), Redactable::__redactable_text)
    }

    fn __serialize_redacted<S: Serializer>(&self, s: S, mode: Mode) -> Result<S::Ok, S::Error> {
        self.as_ref().map(|v| Child(v, mode)).serialize(s)
    }
    fn to_redacted(&self) -> RedactedValue {
        self.as_ref().map_or_else(
            || RedactedValue::from_json(JsonValue::Null),
            Redactable::to_redacted,
        )
    }

    fn to_redacted_cow(&self) -> Cow<'_, RedactedValue> {
        self.as_ref().map_or_else(
            || Cow::Owned(self.to_redacted()),
            Redactable::to_redacted_cow,
        )
    }
}

impl Redactable for () {
    fn __serialize_redacted<S: Serializer>(&self, s: S, _: Mode) -> Result<S::Ok, S::Error> {
        s.serialize_unit()
    }
    fn to_redacted(&self) -> RedactedValue {
        RedactedValue::from_json(JsonValue::Null)
    }
}

// A phantom type parameter carries no value. Use the same null representation
// as unit without requiring the referenced type to implement any trait.
impl<T: ?Sized> Redactable for std::marker::PhantomData<T> {
    fn to_redacted(&self) -> RedactedValue {
        ().to_redacted()
    }

    fn __serialize_redacted<S: Serializer>(&self, s: S, _: Mode) -> Result<S::Ok, S::Error> {
        s.serialize_unit()
    }
}

macro_rules! forward {
    ($pointer:ty) => {
        impl<T: Redactable + ?Sized> Redactable for $pointer {
            fn redact_as_json(&self) -> JsonValue {
                T::redact_as_json(self)
            }

            fn __serialize_redacted<S: Serializer>(
                &self,
                s: S,
                mode: Mode,
            ) -> Result<S::Ok, S::Error> {
                match mode {
                    Mode::Debug => s.serialize_str(REDACTED_PLACEHOLDER),
                    Mode::Diagnostic => T::redact_as_json(self).serialize(s),
                }
            }

            fn __redactable_text(&self) -> Result<String, fmt::Error> {
                T::__redactable_text(self)
            }

            fn to_redacted(&self) -> RedactedValue {
                T::to_redacted(self)
            }

            fn to_redacted_cow(&self) -> Cow<'_, RedactedValue> {
                T::to_redacted_cow(self)
            }
        }
    };
}

forward!(&T);
forward!(&mut T);
forward!(Box<T>);
forward!(Rc<T>);
forward!(Arc<T>);

impl<T, P: RedactionPolicy<T>> Redactable for SensitiveValue<T, P> {
    fn to_redacted(&self) -> RedactedValue {
        projection::selected::<P, T>(self.expose())
    }
    fn __serialize_redacted<S: Serializer>(&self, s: S, mode: Mode) -> Result<S::Ok, S::Error> {
        projection::Field::<P, T>::new(self.expose(), mode).serialize(s)
    }
}

pub fn declared_json<T: crate::__private::DeclaredNotSensitive + Serialize + ?Sized>(
    v: &T,
) -> RedactedValue {
    projection::public_snapshot(v)
}

pub fn format_text(args: fmt::Arguments<'_>) -> Result<String, fmt::Error> {
    let mut buffer = String::new();
    fmt::write(&mut buffer, args)?;
    Ok(buffer)
}

pub fn template<T: Redactable + ?Sized>(v: &T) -> RedactedValue {
    RedactedValue::from_text(v.redact_as_string())
}

pub fn dual<T: Redactable>(v: &T) -> RedactedValue {
    let mut output = projection::snapshot(v);
    output.text = template(v).text;
    output
}
