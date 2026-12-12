use crate::slog_capture::{CapturedValue, CapturingSerializer, serialize_to_capture};
use redactable::slog::SlogRedactedExt;
use redactable::{RedactionPolicy, Sensitive, TextRedactionPolicy};
use serde::Serialize;

#[test]
fn applies_custom_policy() {
    #[derive(Clone, Copy)]
    struct CustomCreditCard;

    impl RedactionPolicy<String> for CustomCreditCard {
        fn redact(value: &String) -> std::borrow::Cow<'_, str> {
            TextRedactionPolicy::keep_last(4)
                .with_mask_char('X')
                .apply_to(value)
                .into()
        }
    }

    #[derive(Clone, Sensitive, Serialize)]
    struct Payment {
        #[sensitive(CustomCreditCard)]
        card_number: String,
        #[not_sensitive]
        amount: f64,
    }

    let payment = Payment {
        card_number: "4111111111111111".into(),
        amount: 99.99,
    };

    let redacted = payment.slog_redacted_json();
    let mut serializer = CapturingSerializer::new();
    serialize_to_capture(&redacted, "payment", &mut serializer);

    if let Some(CapturedValue::Serde(json)) = serializer.get("payment") {
        let card = json["card_number"].as_str().unwrap();
        assert_eq!(card, "XXXXXXXXXXXX1111");
        assert_eq!(json["amount"], 99.99);
    } else {
        panic!("Expected Serde value");
    }
}
