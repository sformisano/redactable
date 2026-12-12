#![deny(warnings)]
#![cfg(feature = "redaction")]

use redactable::{Redactable, Sensitive, SensitiveDual};
use serde_json::json;

#[derive(Sensitive)]
struct Named {}

#[derive(Sensitive)]
struct Tuple();

#[derive(SensitiveDual)]
enum Event {
    #[error("named")]
    Named {},
    #[error("tuple")]
    Tuple(),
}

#[test]
fn empty_records_and_variants_keep_their_declared_shape() {
    assert_eq!(Named {}.to_redacted().json(), json!({}));
    assert_eq!(Tuple().to_redacted().json(), json!([]));
    let named = Event::Named {}.to_redacted();
    let tuple = Event::Tuple().to_redacted();
    assert_eq!(named.json(), json!({"Named": {}}));
    assert_eq!(tuple.json(), json!({"Tuple": []}));
    assert_eq!(named.text(), "named");
    assert_eq!(tuple.text(), "tuple");
}
