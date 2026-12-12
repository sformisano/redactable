// Qualified type paths intentionally exercise derive name resolution.
use redactable::{Sensitive, Redactable};

use crate::qualified;

#[derive(serde::Serialize, Sensitive)]
pub struct QualifiedNode<T: Redactable> {
    pub child: qualified::Node<T>,
}

pub type QualifiedAlias<T> = qualified::Node<T>;

#[derive(serde::Serialize, Sensitive)]
pub struct AliasQualifiedNode<T: Redactable> {
    pub child: QualifiedAlias<T>,
}

pub fn exercise() {
    let child = || {
        qualified::Node(redactable::SensitiveValue::<_, redactable::Secret>::from(
            123,
        ))
    };
    let direct = QualifiedNode { child: child() }.to_redacted();
    let alias = AliasQualifiedNode { child: child() }.to_redacted();
    assert_eq!(direct, alias);
    assert_eq!(alias.json()["child"], "[REDACTED]");
}
