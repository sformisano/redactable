use super::fixtures::{Amount, Event, expected, money, payment};
use redactable::{Redactable, Secret, Sensitive};
use serde::{Serialize, Serializer};
use serde_json::{Value, json, to_value};

#[test]
fn checked_payment_keeps_business_wire_separate() {
    let p = payment();
    assert_eq!(p.amount.redact_as_string(), "[REDACTED]");
    assert_eq!(p.amount.redact_as_json(), json!("[REDACTED]"));
    assert!(serde_json::from_str::<Amount>("0").is_err());
    assert!(serde_json::from_value::<Amount>(p.amount.redact_as_json()).is_err());
    assert_eq!(
        serde_json::from_str::<Amount>("129900").unwrap().get(),
        129900
    );
    let raw = to_value(&p).unwrap();
    assert_eq!(
        raw,
        json!({"amount":129900,"email":"alice@example.com","reference":"raw-reference","attempt_count":3,"active":true})
    );
    assert_eq!(p.reference.to_string(), "raw-reference");
    assert!(format!("{:?}", p.reference).contains("raw-reference"));
    let out = p.to_redacted();
    assert_eq!(out.json(), expected());
    assert_eq!(
        serde_json::from_str::<Value>(&out.text()).unwrap(),
        expected()
    );
    assert_eq!(
        serde_json::from_str::<Value>(&p.redact_as_string()).unwrap(),
        expected()
    );
    assert_eq!(to_value(&p).unwrap(), raw);
    assert_eq!(p.amount.get(), 129900);
    let detail = format!("{p:?}");
    assert!(detail.starts_with("PaymentReceived("));
    assert!(detail.contains(r#""attempt_count":3"#));
    assert_eq!(detail.matches("[REDACTED]").count(), 3);
    for hidden in ["129900", "raw-reference", "issued", "example.com", "al***"] {
        assert!(!detail.contains(hidden));
    }
    let e = Event::Received(p);
    assert_eq!(e.to_redacted().json(), json!({"Received":expected()}));
    assert_eq!(to_value(e).unwrap(), json!({"Received":raw}));
    assert_eq!(Event::Empty::<Amount>.to_redacted().json(), "Empty");
    assert_eq!(
        Event::Named {
            payload: money(4),
            version: 1
        }
        .to_redacted()
        .json(),
        json!({"Named":{"payload":"[REDACTED]","version":1}})
    );
    assert_eq!(
        Event::Pair(money(3), money(4)).to_redacted().json(),
        json!({"Pair":["[REDACTED]","[REDACTED]"]})
    );
}

#[derive(Sensitive)]
struct CustomWire {
    #[sensitive(Secret)]
    token: String,
    #[not_sensitive]
    attempts: u32,
}

impl Serialize for CustomWire {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.token)
    }
}

#[test]
fn never_calls_outer_wire_serializer() {
    let x = CustomWire {
        token: "raw-token".into(),
        attempts: 5,
    };
    assert_eq!(to_value(&x).unwrap(), "raw-token");
    assert_eq!(
        x.to_redacted().json(),
        json!({"token":"[REDACTED]","attempts":5})
    );
}

#[test]
fn serde_input_controls_preserve_diagnostic_selection() {
    #[derive(serde::Deserialize, Sensitive)]
    #[serde(deny_unknown_fields)]
    struct Request {
        #[serde(alias = "tries", default)]
        #[not_sensitive]
        count: u32,
        #[sensitive(Secret)]
        credential: String,
    }

    let request = serde_json::from_str::<Request>(r#"{"tries":2,"credential":"private"}"#).unwrap();
    assert_eq!(
        request.to_redacted().json(),
        json!({"count":2,"credential":"[REDACTED]"})
    );
    assert_eq!(request.credential, "private");
}
