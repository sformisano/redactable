// Qualified type paths intentionally exercise derive name resolution.
use redactable::{Secret, SensitiveValue};
use redactable::{Sensitive, SensitiveDisplay, SensitiveDual, Redactable};

#[derive(Clone, serde::Serialize, Sensitive)]
pub struct SelfNode<T: Redactable> {
    value: T,
    next: Option<Box<self::SelfNode<T>>>,
}

#[derive(SensitiveDisplay)]
#[error("self {value:?} {next:?}")]
pub struct SelfDisplayNode<T: Redactable> {
    value: T,
    next: Option<Box<self::SelfDisplayNode<T>>>,
}

#[derive(Clone, serde::Serialize, SensitiveDual)]
#[error("dual {value:?} {next:?}")]
pub struct SelfDualNode<T: Redactable> {
    value: T,
    next: Option<Box<self::SelfDualNode<T>>>,
}

pub mod tree {

    use redactable::{Secret, Sensitive, SensitiveDisplay, SensitiveValue, Redactable};

    #[derive(Clone, serde::Serialize, Sensitive)]
    pub enum Tree<T: Redactable> {
        Branch(T, Box<self::Tree<T>>),
        Leaf(T),
    }

    #[derive(SensitiveDisplay)]
    pub enum DisplayTree<T: Redactable> {
        #[error("branch {0:?} {1:?}")]
        Branch(T, Box<self::DisplayTree<T>>),
        #[error("leaf {0:?}")]
        Leaf(T),
    }

    pub fn exercise() {
        let _ = Tree::Branch(
            SensitiveValue::<String, Secret>::from(String::from("secret")),
            Box::new(Tree::Leaf(SensitiveValue::<String, Secret>::from(
                String::from("secret"),
            ))),
        )
        .to_redacted();
        let _ = DisplayTree::Branch(
            SensitiveValue::<String, Secret>::from(String::from("secret")),
            Box::new(DisplayTree::Leaf(SensitiveValue::<String, Secret>::from(
                String::from("secret"),
            ))),
        )
        .redact_as_string();
    }
}

pub fn exercise() {
    let _ = SelfNode {
        value: SensitiveValue::<String, Secret>::from(String::from("secret")),
        next: None,
    }
    .to_redacted();
    let _ = SelfDisplayNode {
        value: SensitiveValue::<String, Secret>::from(String::from("secret")),
        next: None,
    }
    .redact_as_string();
    let _ = SelfDualNode {
        value: SensitiveValue::<String, Secret>::from(String::from("secret")),
        next: None,
    }
    .to_redacted();
    tree::exercise();
}
