//! Integration tests for the tracing module.
//!
//! These tests install a small subscriber and assert the actual field values
//! delivered through tracing's visitor API.

#![cfg(feature = "tracing")]
#![allow(unexpected_cfgs)]

use std::{
    fmt::Debug,
    sync::{Arc, Mutex, MutexGuard},
};

use redactable::{Redactable, Secret, SensitiveValue, tracing::TracingRedactedExt};
use redactable_test_fixtures::{AuthEvent, FixtureError, FixtureUser, GenericDualFixture};
use tracing::{
    Event, Id, Metadata, Subscriber,
    field::{Field, Visit},
    span::{Attributes, Record},
    subscriber::with_default,
};
#[cfg(all(feature = "tracing-valuable", tracing_unstable))]
use valuable::Value as ValuableValue;

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedField {
    name: String,
    value: RecordedValue,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RecordedValue {
    Debug(String),
    Str(String),
    #[cfg(all(feature = "tracing-valuable", tracing_unstable))]
    Valuable(serde_json::Value),
}

#[derive(Clone, Default)]
struct CapturingSubscriber {
    fields: Arc<Mutex<Vec<RecordedField>>>,
    level: Option<tracing::Level>,
}

impl CapturingSubscriber {
    fn lock_fields(&self) -> MutexGuard<'_, Vec<RecordedField>> {
        self.fields
            .lock()
            .expect("capturing subscriber fields lock should not be poisoned")
    }

    fn captured_fields(&self) -> Vec<RecordedField> {
        self.lock_fields().clone()
    }
}

struct CapturingVisitor<'a> {
    fields: &'a mut Vec<RecordedField>,
}

impl CapturingVisitor<'_> {
    fn push(&mut self, field: &Field, value: RecordedValue) {
        self.fields.push(RecordedField {
            name: field.name().to_owned(),
            value,
        });
    }
}

impl Visit for CapturingVisitor<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.push(field, RecordedValue::Debug(format!("{value:?}")));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.push(field, RecordedValue::Str(value.to_owned()));
    }

    #[cfg(all(feature = "tracing-valuable", tracing_unstable))]
    fn record_value(&mut self, field: &Field, value: ValuableValue<'_>) {
        let json = serde_json::to_value(valuable_serde::Serializable::new(value)).unwrap();
        self.push(field, RecordedValue::Valuable(json));
    }
}

impl Subscriber for CapturingSubscriber {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        self.level.is_none_or(|level| level == *metadata.level())
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let mut fields = self.lock_fields();
        span.record(&mut CapturingVisitor {
            fields: &mut fields,
        });
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, values: &Record<'_>) {
        let mut fields = self.lock_fields();
        values.record(&mut CapturingVisitor {
            fields: &mut fields,
        });
    }

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut fields = self.lock_fields();
        event.record(&mut CapturingVisitor {
            fields: &mut fields,
        });
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

fn capture_fields(record: impl FnOnce()) -> Vec<RecordedField> {
    let subscriber = CapturingSubscriber::default();
    let handle = subscriber.clone();
    with_default(subscriber, record);
    handle.captured_fields()
}

fn field_named<'a>(fields: &'a [RecordedField], name: &str) -> &'a RecordedField {
    fields
        .iter()
        .find(|field| field.name == name)
        .expect("expected tracing field to be recorded")
}

fn debug_text<'a>(field: &'a RecordedField, name: &str) -> &'a str {
    let RecordedValue::Debug(output) = &field.value else {
        panic!("{name} field should be recorded through Debug");
    };
    output
}

#[test]
fn checked_tracing_fields_follow_the_selected_shape_and_level() {
    use std::cell::Cell;

    use redactable::{
        Sensitive,
        logging::{Sink, set_sink},
    };
    use serde_json::json;

    #[derive(Clone, Sensitive, serde::Serialize)]
    struct Batch {
        users: Vec<Option<FixtureUser>>,
        #[not_sensitive]
        attempts: u64,
        #[not_sensitive]
        accepted: bool,
    }

    // A method in the caller's scope must not replace Redactable's field recorder.
    trait CallerRecord {
        fn record(self) -> &'static str;
    }
    impl<T> CallerRecord for T {
        fn record(self) -> &'static str {
            "checked-tracing-private-token-8647"
        }
    }
    let secret = ().record();
    let batch = Batch {
        users: vec![
            Some(FixtureUser {
                name: "Alice".into(),
                api_key: secret.into(),
            }),
            None,
        ],
        attempts: 2,
        accepted: true,
    };
    let saved = batch.to_redacted();
    let text = SensitiveValue::<_, Secret>::from(secret.to_owned());
    let dual = GenericDualFixture {
        label: "audit",
        secret: secret.into(),
    };
    let subscriber = CapturingSubscriber {
        level: Some(tracing::Level::INFO),
        ..Default::default()
    };
    let calls = Cell::new(0);
    let select = || {
        calls.set(calls.get() + 1);
        &saved
    };
    set_sink(Sink::Tracing).unwrap();
    with_default(subscriber.clone(), || {
        redactable::info!(
            r#type = select(), text, absent = None::<()>, dual,
            displayed:% = dual, debugged:? = dual;
            "checked {{event}} for {who}", who = &dual
        );
        redactable::debug!(disabled = select(); "filtered {}", select());
    });

    let fields = subscriber.captured_fields();
    assert_eq!(calls.get(), 1);
    assert_eq!(fields.len(), 7);
    for (name, selected_json) in [
        (
            "type",
            json!({
                "users": [{"name": "Alice", "api_key": "[REDACTED]"}, null], "attempts": 2, "accepted": true
            }),
        ),
        ("text", json!("[REDACTED]")),
        ("absent", json!(null)),
        ("dual", json!({"label": "audit", "secret": "[REDACTED]"})),
    ] {
        #[cfg(all(feature = "tracing-valuable", tracing_unstable))]
        let expected = RecordedValue::Valuable(selected_json);
        #[cfg(not(all(feature = "tracing-valuable", tracing_unstable)))]
        let expected = RecordedValue::Str(selected_json.to_string());
        assert_eq!(field_named(&fields, name).value, expected, "{name}");
    }
    for name in ["displayed", "debugged"] {
        assert_eq!(
            field_named(&fields, name).value,
            RecordedValue::Str("audit: [REDACTED]".into())
        );
    }
    let message = &field_named(&fields, "message").value;
    assert!(
        matches!(message, RecordedValue::Str(s) | RecordedValue::Debug(s) if s == "checked {event} for audit: [REDACTED]"),
        "unexpected tracing message {message:?}"
    );
    assert!(!format!("{fields:?}").contains(secret));
}

#[cfg(all(feature = "tracing-valuable", tracing_unstable))]
#[test]
fn checked_tracing_preserves_digits_beyond_valuables_numeric_range() {
    use redactable::{BypassJsonRedaction, logging::Sink};
    use serde_json::Value;

    let precise = "0.12345678901234567890123456789";
    let numbers: Value = serde_json::from_str(&format!("[0.5,1.00,{precise}]")).unwrap();
    let expected = if serde_json::Number::from_f64(1.0).as_ref() == numbers[1].as_number() {
        // Default serde_json has already read these decimals as machine floats.
        numbers.clone()
    } else {
        // With arbitrary_precision the stored decimal spelling is significant.
        serde_json::json!([0.5, "1.00", precise])
    };
    let saved = BypassJsonRedaction(&numbers).to_redacted();
    let fields = capture_fields(|| {
        redactable::info!(sink: &Sink::Tracing, numbers = &saved; "numbers");
    });
    assert_eq!(
        field_named(&fields, "numbers").value,
        RecordedValue::Valuable(expected)
    );
}

#[test]
fn conservative_debug_records_redacted_debug_field() {
    let user = FixtureUser {
        name: "alice".to_owned(),
        api_key: "sk-super-secret".to_owned(),
    };

    let fields = capture_fields(|| tracing::info!(user = ?user));
    let user = field_named(&fields, "user");
    let output = debug_text(user, "user");

    assert!(
        output.contains("alice"),
        "non-sensitive field should remain visible, got: {output}"
    );
    assert!(
        output.contains("[REDACTED]"),
        "sensitive field should be redacted, got: {output}"
    );
    assert!(
        !output.contains("sk-super-secret"),
        "raw sensitive field must not reach tracing, got: {output}"
    );
}

#[test]
fn production_auth_event_tracing_matches_documentation() {
    const API_KEY: &str = "sk-secret-key-12345";
    const EMAIL: &str = "alice@example.com";
    let event = AuthEvent {
        api_key: API_KEY.to_owned(),
        user_email: EMAIL.to_owned(),
        action: "login".to_owned(),
    };
    assert_eq!(
        event.to_redacted().json(),
        serde_json::json!({"api_key": "[REDACTED]", "user_email": "al***@example.com", "action": "login"})
    );
    assert_eq!(serde_json::to_value(&event).unwrap()["api_key"], API_KEY);

    let fields = capture_fields(|| tracing::info!(event = ?event));
    let output = debug_text(field_named(&fields, "event"), "event");
    let expected = "AuthEvent({\"api_key\":\"[REDACTED]\",\"user_email\":\"[REDACTED]\",\"action\":\"login\"})";

    assert_eq!(output, expected);
    assert!(!output.contains(API_KEY));
    assert!(!output.contains(EMAIL));
}

#[test]
fn genuine_generic_dual_tracing_omits_canary() {
    const CANARY: &str = "generic-dual-tracing-canary-1e39";
    let value = GenericDualFixture {
        label: String::from("event"),
        secret: String::from(CANARY),
    };

    let fields = capture_fields(|| tracing::info!(value = value.tracing_redacted()));
    let output = debug_text(field_named(&fields, "value"), "value");
    assert!(output.contains("[REDACTED]"));
    assert!(!output.contains(CANARY));
}

#[test]
fn display_helper_records_redacted_string_field() {
    let token = SensitiveValue::<String, Secret>::from("hunter2".to_owned());
    let error = FixtureError {
        user: "alice".to_owned(),
        password: "raw-password".to_owned(),
    };

    let fields = capture_fields(|| {
        tracing::info!(
            token = token.tracing_redacted(),
            login_error = error.tracing_redacted()
        );
    });
    let token = field_named(&fields, "token");
    let token_output = debug_text(token, "token");
    let error = field_named(&fields, "login_error");
    let error_output = debug_text(error, "login_error");

    assert_eq!(token_output, "[REDACTED]");
    assert_eq!(
        error_output, "login failed for alice with [REDACTED]",
        "SensitiveDisplay tracing output must redact template fields"
    );
    assert!(
        !error_output.contains("raw-password"),
        "raw display secret must not reach tracing, got: {error_output}"
    );
}

#[test]
fn unsized_producer_tracing_text_matches_concrete_output() {
    let token = SensitiveValue::<String, Secret>::from("unsized-tracing-canary".to_owned());
    let producer: &dyn Redactable = &token;

    let fields = capture_fields(|| {
        tracing::info!(
            concrete = token.tracing_redacted(),
            dynamic = producer.tracing_redacted(),
        );
    });
    let concrete = debug_text(field_named(&fields, "concrete"), "concrete");
    let dynamic = debug_text(field_named(&fields, "dynamic"), "dynamic");

    assert_eq!(concrete, "[REDACTED]");
    assert_eq!(dynamic, concrete);
}

#[test]
fn composed_producers_preserve_selected_text_through_tracing() {
    const CANARY: &str = "tracing-producer-composition-private-9137";
    let text = Some(Box::new(SensitiveValue::<_, Secret>::from(
        CANARY.to_owned(),
    )));
    let dual = Some(Arc::new(GenericDualFixture {
        label: "account",
        secret: CANARY.to_owned(),
    }));
    let fields = capture_fields(|| {
        tracing::info!(
            text = text.tracing_redacted(),
            dual = dual.tracing_redacted(),
            absent = None::<()>.tracing_redacted(),
            unit = ().tracing_redacted(),
        );
    });
    for (name, expected) in [
        ("text", "[REDACTED]"),
        ("dual", "account: [REDACTED]"),
        ("absent", "null"),
        ("unit", "null"),
    ] {
        assert_eq!(debug_text(field_named(&fields, name), name), expected);
    }
    assert!(!format!("{fields:?}").contains(CANARY));
}

#[test]
fn redacted_string_works_with_tracing_display_field() {
    let error = FixtureError {
        user: "alice".to_owned(),
        password: "raw-password".to_owned(),
    };

    let fields = capture_fields(|| tracing::info!(login_error = %error.redact_as_string()));
    let error = field_named(&fields, "login_error");
    let output = debug_text(error, "login_error");

    assert_eq!(output, "login failed for alice with [REDACTED]");
    assert!(
        !output.contains("raw-password"),
        "raw display secret must not reach tracing, got: {output}"
    );
}

#[path = "support/failing_output.rs"]
mod failing_output;

#[test]
fn checked_tracing_discards_failed_json_and_message_fragments() {
    let broken = failing_output::Broken(failing_output::Partial);
    let fields = capture_fields(|| {
        redactable::info!(sink: &redactable::logging::Sink::Tracing,
            data = broken, summary:% = broken; "failed {}", broken);
    });
    #[cfg(all(feature = "tracing-valuable", tracing_unstable))]
    let expected = RecordedValue::Valuable(serde_json::json!("[REDACTED]"));
    #[cfg(not(all(feature = "tracing-valuable", tracing_unstable)))]
    let expected = RecordedValue::Str(r#""[REDACTED]""#.into());
    assert_eq!(field_named(&fields, "data").value, expected);
    assert_eq!(
        field_named(&fields, "summary").value,
        RecordedValue::Str("[REDACTED]".into())
    );
    assert!(matches!(&field_named(&fields, "message").value,
        RecordedValue::Str(s) | RecordedValue::Debug(s) if s == "failed [REDACTED]"));
    assert!(!format!("{fields:?}").contains("private-"));
}

#[test]
fn not_sensitive_wrapper_is_tracing_certified_without_certifying_the_raw_type() {
    use redactable::{BypassDebugRedaction, tracing::TracingRedacted};
    use std::fmt;

    fn record_certified<O, B>(owned: &O, borrowed: &B)
    where
        O: TracingRedacted + fmt::Debug,
        B: TracingRedacted + fmt::Debug,
    {
        tracing::info!(owned = ?owned, borrowed = ?borrowed);
    }

    const RAW_VALUE: &str = "declared-safe-tracing-value-665d";
    let value = RAW_VALUE.to_owned();
    let owned = BypassDebugRedaction(value.clone());
    let borrowed = BypassDebugRedaction(&value);

    let fields = capture_fields(|| record_certified(&owned, &borrowed));
    let expected = format!("{RAW_VALUE:?}");
    for name in ["owned", "borrowed"] {
        assert_eq!(debug_text(field_named(&fields, name), name), expected);
    }
}
