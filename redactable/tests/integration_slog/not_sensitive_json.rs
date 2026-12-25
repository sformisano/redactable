use crate::log_redacted;
use crate::slog_capture::{CapturedValue, CapturingSerializer, serialize_to_capture};
use redactable::{BypassJsonRedaction, NotSensitive, Redactable};
use serde::Serialize;

#[test]
fn emits_structured_json() {
    #[derive(Serialize)]
    struct Metadata {
        id: u64,
        label: String,
    }

    let value = Metadata {
        id: 42,
        label: "ok".into(),
    };

    let wrapped = BypassJsonRedaction(&value);
    let mut serializer = CapturingSerializer::new();
    serialize_to_capture(&wrapped, "meta", &mut serializer);

    if let Some(CapturedValue::Serde(json)) = serializer.get("meta") {
        assert_eq!(json["id"], 42);
        assert_eq!(json["label"], "ok");
    } else {
        panic!("Expected Serde value for 'meta' key");
    }
}

#[test]
fn works_with_to_redacted() {
    #[derive(Serialize)]
    struct Metadata {
        id: u64,
        label: String,
    }

    let value = Metadata {
        id: 99,
        label: "ok".into(),
    };

    let json = log_redacted(&BypassJsonRedaction(&value)).json();
    assert_eq!(json["id"], 99);
    assert_eq!(json["label"], "ok");
}

#[test]
fn emits_unsized_public_values() {
    #[derive(Serialize, NotSensitive)]
    #[serde(transparent)]
    struct Public<T: ?Sized>(T);

    let data = Public([3_u16, 5]);
    let slice: &Public<[u16]> = &data;
    let expected = serde_json::json!([3, 5]);
    let mut serializer = CapturingSerializer::new();
    serialize_to_capture(&slice, "public", &mut serializer);
    assert_eq!(slice.redact_as_json(), expected);
    assert!(
        matches!(serializer.get("public"), Some(CapturedValue::Serde(json)) if json == expected)
    );
}
