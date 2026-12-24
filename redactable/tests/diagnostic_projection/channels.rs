use super::fixtures::{Event, Hidden, Trap, expected, payment};
use redactable::{Redactable, Secret, Sensitive};
use serde::{Serialize, Serializer};
use serde_json::{Value, json, to_value};
use std::fmt;

#[test]
fn json_is_traversable_through_records_arrays_and_erased_children() {
    #[derive(Sensitive)]
    struct Batch {
        events: Vec<Option<Event<Box<dyn Redactable>>>>,
    }
    let batch = Batch {
        events: vec![Some(Event::Received(Box::new(payment()))), None],
    };
    let source: &dyn Redactable = &batch;
    let document: Value = source.redact_as_json();
    let received = &document["events"][0]["Received"];
    assert_eq!(received["reference"]["message"], "issued");
    assert_eq!(received["attempt_count"].as_u64(), Some(3));
    assert_eq!(received["active"].as_bool(), Some(true));
    assert_eq!(received["amount"], "[REDACTED]");
    assert_eq!(
        document,
        json!({"events": [{"Received": expected()}, null]})
    );
    let text: String = source.redact_as_string();
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), document);
    let saved = source.to_redacted();
    assert_eq!(saved.redact_as_json(), document);
    assert_eq!(to_value(&saved).unwrap(), document);
}

#[test]
fn direct_outputs_select_only_the_requested_dual_channel() {
    use std::cell::Cell;

    struct Attempt {
        displays: Cell<usize>,
        serializations: Cell<usize>,
    }

    impl Serialize for Attempt {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            self.serializations.set(self.serializations.get() + 1);
            serializer.serialize_u32(3)
        }
    }

    impl fmt::Display for Attempt {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.displays.set(self.displays.get() + 1);
            f.write_str("3")
        }
    }

    #[derive(redactable::SensitiveDual)]
    #[error("attempt {attempt}")]
    struct Retry {
        #[not_sensitive]
        attempt: Attempt,
        #[sensitive(Secret)]
        token: String,
    }

    let retry = Retry {
        attempt: Attempt {
            displays: Cell::new(0),
            serializations: Cell::new(0),
        },
        token: "private".into(),
    };
    let view: &dyn Redactable = &retry;
    assert_eq!(
        Some(view).redact_as_json(),
        json!({"attempt": 3, "token": "[REDACTED]"})
    );
    assert_eq!(retry.attempt.displays.get(), 0);
    assert_eq!(view.redact_as_string(), "attempt 3");
    assert_eq!(retry.attempt.displays.get(), 1);
    assert_eq!(retry.attempt.serializations.get(), 1);

    #[derive(Sensitive)]
    struct Envelope {
        retry: Box<Retry>,
    }
    #[derive(Sensitive)]
    struct Forwarded<'a>(&'a Retry);

    let envelope = Envelope {
        retry: Box::new(retry),
    };
    let retry = envelope.retry.as_ref();
    let wrapped = Forwarded(retry);
    let list =
        redactable::RedactedList::new(std::slice::from_ref(retry), std::num::NonZeroUsize::MIN);
    let selected = json!({"attempt": 3, "token": "[REDACTED]"});
    let cases: [(&dyn Redactable, Value); 3] = [
        (&envelope, json!({"retry": selected})),
        (&wrapped, selected.clone()),
        (&list, json!({"items": [selected], "omitted": 0})),
    ];
    for (producer, expected) in cases {
        retry.attempt.displays.set(0);
        retry.attempt.serializations.set(0);
        assert_eq!(producer.redact_as_json(), expected);
        assert_eq!(retry.attempt.displays.get(), 0);
        assert_eq!(retry.attempt.serializations.get(), 1);
    }
}

#[test]
fn public_shapes_match_between_writers_and_snapshots() {
    #[derive(Sensitive)]
    struct Public<T: Serialize>(#[not_sensitive] T);
    let public = Public(u128::MAX);
    let mut buffer = Vec::new();
    redactable::__private::projection::buffered(&public, &mut buffer);
    assert_eq!(
        std::str::from_utf8(&buffer).unwrap(),
        public.to_redacted().json().to_string()
    );
    let literal = Public("[REDACTED]");
    assert_eq!(literal.to_redacted().text(), r#""[REDACTED]""#);
    assert_eq!(Hidden(Trap).to_redacted().text(), "[REDACTED]");
}
