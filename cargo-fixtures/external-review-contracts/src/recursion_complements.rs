// Qualified type paths intentionally exercise derive name resolution.
use redactable::{Secret, SensitiveValue};
use redactable::{Sensitive, SensitiveDisplay, Redactable};

mod other {
    use redactable::{Sensitive, Redactable};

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

    let _ = redact_unrelated(Node {
        child: OtherNode {
            value: SensitiveValue::<String, Secret>::from(String::from("secret")),
        },
    });
    let _ = MutualA { next: None }.to_redacted();
    let _ = MutualB { next: None }.to_redacted();
    let _ = DisplayA { next: None }.redact_as_string();
    let _ = DisplayB { next: None }.redact_as_string();
}
