// Qualified type paths intentionally exercise derive name resolution.
use redactable::{Secret, SensitiveValue};
use redactable::{Sensitive, Redactable};

pub mod other {
    use redactable::{Sensitive, Redactable};
    #[derive(serde::Serialize, Sensitive)]
    pub struct Node<T: Redactable>(pub T);
}

#[derive(serde::Serialize, Sensitive)]
struct Node<T: Redactable> {
    child: other::Node<T>,
}

pub fn exercise() {
    use self::other::Node as OtherNode;

    let _ = Node {
        child: OtherNode(SensitiveValue::<String, Secret>::from(String::from(
            "secret",
        ))),
    }
    .to_redacted();
}
