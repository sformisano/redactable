// Qualified type paths intentionally exercise derive name resolution.
use redactable::{Redactable, Sensitive, SensitiveDisplay, SensitiveDual};
use redactable::{Secret, SensitiveValue};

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

    use redactable::{Redactable, Secret, Sensitive, SensitiveDisplay, SensitiveValue};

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
        let secret = || SensitiveValue::<String, Secret>::from(String::from("synthetic-secret"));
        let tree = Tree::Branch(secret(), Box::new(Tree::Leaf(secret())));
        assert_eq!(
            tree.redact_as_json(),
            serde_json::json!({"Branch": ["[REDACTED]", {"Leaf": "[REDACTED]"}]}),
        );
        let display = DisplayTree::Branch(secret(), Box::new(DisplayTree::Leaf(secret())));
        assert_eq!(
            display.redact_as_string(),
            format!("branch {:?} {:?}", "[REDACTED]", r#"leaf "[REDACTED]""#),
        );
    }
}

pub fn exercise() {
    let secret = || SensitiveValue::<String, Secret>::from(String::from("synthetic-secret"));
    let fields = serde_json::json!({"value":"[REDACTED]","next":null});
    assert_eq!(
        SelfNode {
            value: secret(),
            next: None
        }
        .redact_as_json(),
        fields
    );
    assert_eq!(
        SelfDisplayNode {
            value: secret(),
            next: None
        }
        .redact_as_string(),
        r#"self "[REDACTED]" "null""#,
    );
    let dual = SelfDualNode {
        value: secret(),
        next: None,
    }
    .to_redacted();
    assert_eq!(dual.json(), fields);
    assert_eq!(dual.text(), r#"dual "[REDACTED]" "null""#);
    tree::exercise();
}
