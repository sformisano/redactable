use super::fixtures::{EmailAddress, Hidden, Trap};
use redactable::{Email, Redactable, Sensitive};
use serde::Serialize;
use serde_json::{Value, json, to_value};

#[test]
fn one_leaf_policy_supplies_text_and_structured_output() {
    use redactable::RedactionPolicy as Policy;
    use std::borrow::Cow;
    struct FirstPart;
    impl Policy<String> for FirstPart {
        fn redact(value: &String) -> Cow<'_, str> {
            Cow::Borrowed(value.split_once('/').map_or("[REDACTED]", |(kind, _)| kind))
        }
    }
    #[derive(Sensitive)]
    struct Kind(#[sensitive(FirstPart)] String);
    let kind = Kind("invoice/1234".into());
    assert_eq!(kind.to_redacted().json(), json!("invoice"));
    assert_eq!(kind.redact_as_string(), "invoice");
    assert_eq!(
        EmailAddress("alice@example.com".into())
            .to_redacted()
            .text(),
        "al***@example.com"
    );
    assert_eq!(Hidden(Trap).redact_as_string(), "[REDACTED]");
}

#[test]
fn optional_reference_and_partial_lists_preserve_selected_output() {
    use redactable::{Pii, SensitiveValue};
    #[derive(Sensitive, Serialize)]
    struct RequestReference(#[sensitive(Pii)] String);
    #[derive(Sensitive, Serialize)]
    struct Request {
        request_reference: Option<RequestReference>,
    }
    let empty = Request {
        request_reference: None,
    };
    assert_eq!(
        empty.to_redacted().json(),
        json!({"request_reference":null})
    );
    let full = Request {
        request_reference: Some(RequestReference("order-89".into())),
    };
    assert_eq!(
        full.to_redacted().json(),
        json!({"request_reference":"******89"})
    );
    assert_eq!(
        to_value(&full).unwrap(),
        json!({"request_reference":"order-89"})
    );
    assert!(!format!("{full:?}").contains("89"));
    let addresses: Vec<SensitiveValue<String, Email>> = ["alice@example.com", "al@example.com"]
        .into_iter()
        .map(|s| SensitiveValue::from(s.to_owned()))
        .collect();
    assert_eq!(
        addresses.to_redacted().json(),
        json!(["al***@example.com", "**@example.com"])
    );
    assert_eq!(
        to_value(&addresses).unwrap(),
        json!(["alice@example.com", "al@example.com"])
    );
    assert_eq!(
        Some(EmailAddress("alice@example.com".into()))
            .to_redacted()
            .text(),
        "al***@example.com"
    );
    assert_eq!(None::<EmailAddress>.to_redacted().json(), Value::Null);
}

#[cfg(feature = "extras")]
#[test]
fn public_foreign_scalars_use_their_approved_wire_serializers() {
    #[derive(Sensitive, Serialize)]
    struct Audit {
        #[not_sensitive]
        event_id: uuid::Uuid,
        #[not_sensitive]
        created: chrono::DateTime<chrono::Utc>,
        #[not_sensitive]
        updated: time::OffsetDateTime,
    }

    let audit = Audit {
        event_id: uuid::Uuid::nil(),
        created: chrono::DateTime::UNIX_EPOCH,
        updated: time::OffsetDateTime::UNIX_EPOCH,
    };
    assert_eq!(
        audit.to_redacted().json(),
        serde_json::to_value(&audit).unwrap()
    );
}

#[cfg(feature = "ip-address")]
#[test]
fn typed_ip_aliases_and_qualified_policies_compose_through_a_list() {
    type Peer = std::net::SocketAddr;
    #[derive(Sensitive)]
    struct Socket(#[sensitive(redactable::IpAddress)] Peer);

    let sockets = [Socket("[::ffff:192.0.2.19]:443".parse().unwrap())];
    assert_eq!(
        sockets.to_redacted().json(),
        json!(["[::ffff:0.0.0.19]:443"])
    );
    assert!(!format!("{sockets:?}").contains("443"));
}

#[test]
fn template_selects_a_field_once_across_placeholder_styles() {
    use redactable::{RedactionPolicy, SensitiveDisplay};
    use std::{borrow::Cow, cell::Cell};

    struct Counted;
    impl RedactionPolicy<Cell<u32>> for Counted {
        fn redact(value: &Cell<u32>) -> Cow<'_, str> {
            value.set(value.get() + 1);
            Cow::Borrowed("selected")
        }
    }

    #[derive(SensitiveDisplay)]
    #[error("{0} and {value}")]
    struct Report {
        #[sensitive(Counted)]
        value: Cell<u32>,
    }

    let report = Report {
        value: Cell::new(0),
    };
    assert_eq!(report.redact_as_string(), "selected and selected");
    assert_eq!(report.value.get(), 1);
}
