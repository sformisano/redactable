#![cfg(feature = "redaction")]
use redactable::{BypassDisplayRedaction, Redactable, RedactedValue, Sensitive};
#[derive(Debug, serde::Serialize)]
struct Checked(u64);
impl Redactable for Checked {
    fn to_redacted(&self) -> RedactedValue {
        BypassDisplayRedaction("safe").to_redacted()
    }
}
#[derive(Sensitive)]
struct Parent {
    amount: Checked,
}
#[test]
fn parent_uses_only_the_handwritten_child_output() {
    let p = Parent {
        amount: Checked(129900),
    };
    assert!(format!("{p:?}").contains("[REDACTED]"));
    assert!(!format!("{p:?}").contains("129900"));
    assert_eq!(
        p.to_redacted().json(),
        serde_json::json!({"amount":{"message":"safe"}})
    );
}
