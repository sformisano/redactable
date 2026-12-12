// A `pub` type deriving `Sensitive` must not leak the visibility of its field
// types. The removed owned-capability hierarchy emitted the derived type's
// field types into a public associated type, so this shape failed to compile
// with `error[E0446]: private type `PrivateDetail` in public interface`. This
// fixture is a real downstream consumer, so the public/private boundary here is
// the one a library author actually hits.
use redactable::{Secret, Sensitive, Redactable};
use serde::Serialize;

#[derive(Clone, Debug, Serialize, redactable::NotSensitive)]
struct PrivateDetail {
    note: String,
}

/// Public named struct holding a private field type.
#[derive(Clone, Sensitive, Serialize)]
pub struct PublicEvent {
    #[sensitive(Secret)]
    pub token: String,
    detail: PrivateDetail,
}

/// Public tuple struct holding a private field type.
#[derive(serde::Serialize, Clone, Sensitive)]
pub struct PublicTuple(#[sensitive(Secret)] pub String, PrivateDetail);

/// Public generic struct holding a private field type.
#[derive(serde::Serialize, Clone, Sensitive)]
pub struct PublicGeneric<T: Serialize> {
    #[not_sensitive]
    pub label: T,
    detail: PrivateDetail,
}

fn detail() -> PrivateDetail {
    PrivateDetail {
        note: "note-canary".to_owned(),
    }
}

pub fn exercise() {
    let event = PublicEvent {
        token: "token-canary".to_owned(),
        detail: detail(),
    };
    assert_eq!(event.to_redacted().json()["detail"]["note"], "note-canary");
    let output = event.to_redacted().json().to_string();
    assert!(output.contains("[REDACTED]"));
    assert!(!output.contains("token-canary"));

    let tuple = PublicTuple("token-canary".to_owned(), detail())
        .to_redacted()
        .json();
    assert_eq!(tuple[0], "[REDACTED]");

    let generic = PublicGeneric {
        label: 7_u8,
        detail: detail(),
    }
    .to_redacted()
    .json();
    assert_eq!(generic["label"], 7);
}
