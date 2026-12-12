//! Borrowed and saved diagnostics through containers and explicit wrappers.
#![cfg(feature = "redaction")]
use std::{cell::Cell, rc::Rc, sync::Arc};

use redactable::{
    BypassDebugRedaction, BypassDisplayRedaction, BypassJsonRedaction, Redactable, RedactedValue,
    Secret, Sensitive, SensitiveDisplay, SensitiveDual, SensitiveValue,
};
use serde_json::{Value, json};

#[test]
fn accepts_escape_hatches() {
    #[derive(Clone, serde::Serialize)]
    struct ExternalId(String);

    #[derive(Clone, Sensitive, serde::Serialize)]
    struct Event {
        id: SensitiveValue<ExternalId, Secret>,
        #[not_sensitive]
        status: String,
    }

    let event = Event {
        id: SensitiveValue::from(ExternalId("abc".into())),
        status: "ok".into(),
    };

    assert_eq!(snapshot(&event.id).text(), "[REDACTED]");
    assert_eq!(
        snapshot(&BypassDisplayRedaction(&event.status)).text(),
        "ok"
    );

    let debug_output = snapshot(&BypassDebugRedaction(&event.status));
    assert_eq!(debug_output.text(), "\"ok\"");

    let structured = snapshot(&event);
    assert_eq!(
        structured.json(),
        serde_json::json!({"id":"[REDACTED]","status":"ok"})
    );
}

#[test]
fn produces_the_redacted_json_without_mutating_the_value() {
    #[derive(Clone, Sensitive, serde::Serialize)]
    struct Event {
        #[sensitive(Secret)]
        token: String,
        #[not_sensitive]
        name: String,
    }

    let event = Event {
        token: "secret".into(),
        name: "alpha".into(),
    };

    let value = snapshot(&event);
    assert_eq!(
        value.json(),
        serde_json::json!({"token":"[REDACTED]","name":"alpha"})
    );
    // The original is untouched, and its production `Debug` still redacts.
    assert_eq!(event.token, "secret");
    assert_eq!(
        format!("{event:?}"),
        "Event({\"token\":\"[REDACTED]\",\"name\":\"alpha\"})"
    );
}

const COMPOSITION_SECRET: &str = "composition-secret-39";
fn assert_composed_output<T: Redactable>(mut producer: T, text: &str, json: Value) {
    let expected = snapshot(&producer);
    assert_eq!(expected.text(), text);
    assert_eq!(expected.json(), json);
    assert!(!expected.text().contains(COMPOSITION_SECRET));
    assert!(!expected.json().to_string().contains(COMPOSITION_SECRET));

    // The generic boundary requires the wrapper's implementation, even when
    // method-call autoderef would also find the inner producer.
    assert_eq!(snapshot(&Some(&producer)), expected);
    assert_eq!(snapshot(&Some(Some(&producer))), expected);
    assert_eq!(snapshot(&&producer), expected);
    assert_eq!(snapshot(&&mut producer), expected);
    assert_eq!(snapshot(&Box::new(&producer)), expected);
    assert_eq!(snapshot(&Rc::new(&producer)), expected);
    assert_eq!(snapshot(&Arc::new(&producer)), expected);

    let borrowed: &dyn Redactable = &producer;
    assert_eq!(snapshot(&borrowed), expected);
    let boxed: Box<dyn Redactable + '_> = Box::new(&producer);
    assert_eq!(snapshot(&boxed), expected);
    let shared: Rc<dyn Redactable + '_> = Rc::new(&producer);
    assert_eq!(snapshot(&shared), expected);
    let atomic: Arc<dyn Redactable + '_> = Arc::new(&producer);
    assert_eq!(snapshot(&atomic), expected);
    drop((boxed, shared, atomic));
    let borrowed_mut: &mut dyn Redactable = &mut producer;
    assert_eq!(snapshot(&borrowed_mut), expected);
}

#[test]
fn composition_preserves_structured_text_and_dual_representations() {
    #[derive(Clone, Sensitive, serde::Serialize)]
    struct Structured {
        #[sensitive(Secret)]
        token: String,
    }

    /// account {token}
    #[derive(SensitiveDisplay)]
    struct Text {
        #[sensitive(Secret)]
        token: String,
    }

    /// account {token}
    #[derive(Clone, SensitiveDual, serde::Serialize)]
    struct Dual {
        #[sensitive(Secret)]
        token: String,
    }

    let structured = Structured {
        token: COMPOSITION_SECRET.into(),
    };
    assert_composed_output(
        &structured,
        r#"{"token":"[REDACTED]"}"#,
        json!({"token": "[REDACTED]"}),
    );
    assert_eq!(structured.token, COMPOSITION_SECRET);
    let text = Text {
        token: COMPOSITION_SECRET.into(),
    };
    assert_composed_output(
        &text,
        "account [REDACTED]",
        json!({"message": "account [REDACTED]"}),
    );
    assert_eq!(text.token, COMPOSITION_SECRET);
    let dual = Dual {
        token: COMPOSITION_SECRET.into(),
    };
    assert_composed_output(&dual, "account [REDACTED]", json!({"token": "[REDACTED]"}));
    assert_eq!(dual.token, COMPOSITION_SECRET);
}

struct BorrowedAccount<'a> {
    token: &'a str,
    calls: &'a Cell<usize>,
}

impl Redactable for BorrowedAccount<'_> {
    fn to_redacted(&self) -> RedactedValue {
        self.calls.set(self.calls.get() + 1);
        #[derive(Sensitive)]
        struct Account<'a> {
            #[sensitive(Secret)]
            token: &'a str,
        }
        Account { token: self.token }.to_redacted()
    }
}

#[test]
fn borrowed_producers_need_no_clone_or_formatting_bounds() {
    let token = String::from(COMPOSITION_SECRET);
    let calls = Cell::new(0);
    let account = Some(BorrowedAccount {
        token: &token,
        calls: &calls,
    });
    assert_composed_output(
        account,
        r#"{"token":"[REDACTED]"}"#,
        json!({"token": "[REDACTED]"}),
    );
    assert_eq!(token, COMPOSITION_SECRET);
}

#[test]
fn nested_forwarding_invokes_the_borrowed_producer_once() {
    let calls = Cell::new(0);
    let account = BorrowedAccount {
        token: COMPOSITION_SECRET,
        calls: &calls,
    };
    let wrapped = Some(Box::new(Rc::new(&account)));
    let output = snapshot(&wrapped);
    assert_eq!(calls.get(), 1);
    assert_eq!(output.json(), json!({"token": "[REDACTED]"}));
    assert_eq!(output.text(), r#"{"token":"[REDACTED]"}"#);
    assert_eq!(calls.get(), 1);
    assert_eq!(account.token, COMPOSITION_SECRET);
}

#[test]
fn absent_unit_and_nested_null_producers_have_identical_json_null_output() {
    let expected = BypassJsonRedaction(&Value::Null).to_redacted();
    for output in [
        snapshot(&None::<BorrowedAccount<'_>>),
        snapshot(&()),
        snapshot(&Some(())),
        snapshot(&None::<Option<()>>),
        snapshot(&Some(None::<()>)),
        snapshot(&Some(Some(()))),
        snapshot(&Some(BypassJsonRedaction(&Value::Null))),
    ] {
        assert_eq!(output, expected);
        assert_eq!(output.json(), Value::Null);
        assert_eq!(output.text(), "null");
    }
}

fn snapshot<T: Redactable>(value: &T) -> RedactedValue {
    value.to_redacted()
}
