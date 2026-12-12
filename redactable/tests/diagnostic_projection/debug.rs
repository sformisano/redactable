use super::fixtures::{EmailAddress, Event, Label, PaymentReceived, Trap, expected, payment};
use redactable::{BypassDisplayRedaction, Email, Redactable, RedactedValue, Sensitive};
use serde::Serialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::fmt;

#[test]
fn debug_keeps_typed_context_and_never_asks_an_unknown_child_for_output() {
    #[derive(Serialize, redactable::NotSensitive)]
    struct DeliveryId(&'static str);
    impl fmt::Debug for DeliveryId {
        fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
            panic!("raw public debug")
        }
    }
    struct Unusable;
    impl redactable::RedactionPolicy<u32> for Unusable {
        fn redact(_: &u32) -> std::borrow::Cow<'_, str> {
            panic!("partial policy executed")
        }
    }
    #[derive(Sensitive)]
    struct Delivery<'a> {
        id: DeliveryId,
        details: Option<Vec<PaymentReceived>>,
        map: BTreeMap<Label, EmailAddress>,
        #[sensitive(Unusable)]
        partial: u32,
        manual: Trap,
        erased: &'a dyn Redactable,
        saved: RedactedValue,
        wrapper: redactable::SensitiveValue<String, Email>,
    }
    let event = Event::Received(Delivery {
        id: DeliveryId("public-id"),
        details: Some(vec![payment()]),
        map: [(Label("maplabel"), EmailAddress("alice@example.com".into()))].into(),
        partial: 1234,
        manual: Trap,
        erased: &Trap,
        saved: BypassDisplayRedaction("saved-text").to_redacted(),
        wrapper: redactable::SensitiveValue::from(String::from("alice@example.com")),
    });
    let text = format!("{event:?}");
    assert!(text.contains("Received"));
    assert!(text.contains("public-id"));
    assert!(text.contains(r#""attempt_count":3"#));
    assert_eq!(text.contains("maplabel"), !cfg!(feature = "mask-map-keys"));
    assert_eq!(
        text.contains("[REDACTED-KEY-0]"),
        cfg!(feature = "mask-map-keys")
    );
    for hidden in [
        "al***",
        "129900",
        "example.com",
        "1234",
        "issued",
        "raw-reference",
        "saved-text",
    ] {
        assert!(!text.contains(hidden));
    }
}

#[test]
fn standalone_wrapper_debug_and_pointer_fallbacks() {
    use redactable::SensitiveValue;
    let email = SensitiveValue::<String, Email>::from("alice@example.com".to_owned());
    assert_eq!(format!("{email:?}"), r#"SensitiveValue("[REDACTED]")"#);
    assert_eq!(email.to_redacted().text(), "al***@example.com");
    #[derive(Sensitive)]
    struct Ref<'a> {
        borrowed: &'a PaymentReceived,
        boxed: Box<dyn Redactable>,
    }
    let p = payment();
    let holder = Ref {
        borrowed: &p,
        boxed: Box::new(payment()),
    };
    let text = format!("{holder:?}");
    assert_eq!(
        text,
        r#"Ref({"borrowed":"[REDACTED]","boxed":"[REDACTED]"})"#
    );
    assert_eq!(
        holder.to_redacted().json(),
        json!({"borrowed":expected(),"boxed":expected()})
    );
}
