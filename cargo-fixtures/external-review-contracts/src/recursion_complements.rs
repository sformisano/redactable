// Qualified type paths intentionally exercise derive name resolution.
use redactable::{Redactable, Sensitive, SensitiveDisplay};
use redactable::{Secret, SensitiveValue};

mod other {
    use redactable::{Redactable, Sensitive};

    #[derive(Clone, serde::Serialize, Sensitive)]
    pub struct Node<T: Redactable> {
        pub value: T,
    }
}

#[derive(Clone, serde::Serialize, Sensitive)]
struct Node<T: Redactable> {
    child: crate::recursion_complements::other::Node<T>,
}

fn redact_unrelated<T: Redactable>(value: Node<T>) -> redactable::RedactedValue
where
    crate::recursion_complements::other::Node<T>: Redactable,
{
    value.to_redacted()
}

#[derive(Clone, serde::Serialize, Sensitive)]
struct MutualA {
    next: Option<Box<MutualB>>,
}

#[derive(Clone, serde::Serialize, Sensitive)]
struct MutualB {
    next: Option<Box<MutualA>>,
}

#[derive(SensitiveDisplay)]
#[error("a {next:?}")]
struct DisplayA {
    next: Option<Box<DisplayB>>,
}

#[derive(SensitiveDisplay)]
#[error("b {next:?}")]
struct DisplayB {
    next: Option<Box<DisplayA>>,
}

pub fn exercise() {
    use self::other::Node as OtherNode;

    let projected = redact_unrelated(Node {
        child: OtherNode {
            value: SensitiveValue::<String, Secret>::from(String::from("synthetic-secret")),
        },
    });
    assert_eq!(
        projected.json(),
        serde_json::json!({"child":{"value":"[REDACTED]"}})
    );

    let a = MutualA {
        next: Some(Box::new(MutualB { next: None })),
    };
    assert_eq!(
        a.redact_as_json(),
        serde_json::json!({"next":{"next":null}})
    );
    let b = MutualB {
        next: Some(Box::new(MutualA { next: None })),
    };
    assert_eq!(
        b.redact_as_json(),
        serde_json::json!({"next":{"next":null}})
    );
    assert_eq!(DisplayA { next: None }.redact_as_string(), r#"a "null""#);
    assert_eq!(DisplayB { next: None }.redact_as_string(), r#"b "null""#);
}
