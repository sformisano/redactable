use crate::slog_capture::{CapturedValue, CapturingSerializer, serialize_to_capture};
use redactable::{Redactable, Secret, Sensitive, slog::SlogRedactedExt};
use serde::{Serialize, Serializer, ser::Error};
use serde_json::json;
use std::cell::Cell;

const CANARY: &str = "private-serializer-input";
const ERROR_MARKER: &str = "private-error-detail";

#[derive(Sensitive)]
struct Event {
    #[sensitive(Secret)]
    secret: String,
    #[not_sensitive]
    count: Count,
}

struct Count {
    fail: bool,
    attempted: Cell<bool>,
}

impl Serialize for Count {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.attempted.set(true);
        if self.fail {
            return Err(S::Error::custom(format!("{ERROR_MARKER}:{CANARY}")));
        }
        serializer.serialize_u32(3)
    }
}

fn event(fail: bool) -> Event {
    Event {
        secret: CANARY.into(),
        count: Count {
            fail,
            attempted: Cell::new(false),
        },
    }
}

#[test]
fn native_slog_placeholder_never_calls_the_public_serializer() {
    for fail in [false, true] {
        let value = event(fail);
        let mut capture = CapturingSerializer::new();
        serialize_to_capture(&value, "event", &mut capture);
        assert_eq!(
            capture.get("event"),
            Some(CapturedValue::Serde(json!("[REDACTED]")))
        );
        assert!(!value.count.attempted.get());
    }
}

#[test]
fn serialization_errors_stay_json_and_omit_error_canary_across_slog_paths() {
    for (fail, expected) in [
        (false, json!({"secret":"[REDACTED]", "count":3})),
        (true, json!("[REDACTED]")),
    ] {
        let value = event(fail);
        let snapshot = value.to_redacted().json();
        assert_eq!(snapshot, expected);
        assert!(value.count.attempted.replace(false));

        let mut capture = CapturingSerializer::new();
        serialize_to_capture(&value.slog_redacted_json(), "event", &mut capture);
        let Some(CapturedValue::Serde(output)) = capture.get("event") else {
            panic!("slog must emit a Serde value");
        };
        assert!(value.count.attempted.get());
        assert_eq!(output, expected);
        for rendered in [
            snapshot.to_string(),
            format!("{snapshot:?}"),
            output.to_string(),
            format!("{output:?}"),
        ] {
            assert!(!rendered.contains(CANARY));
            assert!(!rendered.contains(ERROR_MARKER));
        }
    }
}
