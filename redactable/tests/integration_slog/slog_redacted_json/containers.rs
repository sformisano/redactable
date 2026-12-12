use crate::slog_capture::{CapturedValue, CapturingSerializer, serialize_to_capture};
use redactable::slog::SlogRedactedExt;
use redactable::{Secret, Sensitive};
use serde::Serialize;
use std::collections::HashMap;

#[test]
fn conceals_entire_vec() {
    #[derive(Clone, Sensitive, Serialize)]
    struct ApiKeys {
        #[sensitive(Secret)]
        keys: Vec<String>,
        #[not_sensitive]
        public_client_id: String,
    }

    let list = ApiKeys {
        keys: vec!["sk_live_abc123def456".into(), "sk_test_xyz789ghi012".into()],
        public_client_id: "pk_live_jkl345mno678".into(),
    };

    let redacted = list.slog_redacted_json();

    let mut serializer = CapturingSerializer::new();
    serialize_to_capture(&redacted, "list", &mut serializer);

    if let Some(CapturedValue::Serde(json)) = serializer.get("list") {
        assert_eq!(json["keys"], "[REDACTED]");
        assert_eq!(json["public_client_id"], "pk_live_jkl345mno678");
    } else {
        panic!("Expected Serde value for 'list' key");
    }
}

#[test]
fn redacts_option_values() {
    #[derive(Clone, Sensitive, Serialize)]
    struct OptionalSensitive {
        #[sensitive(Secret)]
        secret: Option<String>,
        #[not_sensitive]
        public: String,
    }

    let with_sensitive = OptionalSensitive {
        secret: Some("my_secret".into()),
        public: "visible".into(),
    };

    let redacted = with_sensitive.slog_redacted_json();
    let mut serializer = CapturingSerializer::new();
    serialize_to_capture(&redacted, "data", &mut serializer);

    if let Some(CapturedValue::Serde(json)) = serializer.get("data") {
        assert_eq!(json["secret"], "[REDACTED]");
        assert_eq!(json["public"], "visible");
    } else {
        panic!("Expected Serde value");
    }

    let without_sensitive = OptionalSensitive {
        secret: None,
        public: "visible".into(),
    };

    let redacted = without_sensitive.slog_redacted_json();
    let mut serializer = CapturingSerializer::new();
    serialize_to_capture(&redacted, "data", &mut serializer);

    if let Some(CapturedValue::Serde(json)) = serializer.get("data") {
        assert_eq!(json["secret"], "[REDACTED]");
        assert_eq!(json["public"], "visible");
    } else {
        panic!("Expected Serde value");
    }
}

#[test]
fn conceals_entire_map() {
    #[derive(Clone, Sensitive, Serialize)]
    struct Config {
        #[sensitive(Secret)]
        secrets: HashMap<String, String>,
    }

    let mut secrets = HashMap::new();
    secrets.insert("api_key".into(), "sk_live_abc123".into());
    secrets.insert("db_password".into(), "p4ssw0rd!".into());

    let config = Config { secrets };
    let redacted = config.slog_redacted_json();

    let mut serializer = CapturingSerializer::new();
    serialize_to_capture(&redacted, "config", &mut serializer);

    if let Some(CapturedValue::Serde(json)) = serializer.get("config") {
        assert_eq!(json["secrets"], "[REDACTED]");
    } else {
        panic!("Expected Serde value");
    }
}
