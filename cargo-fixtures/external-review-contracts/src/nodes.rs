use redactable::Redactable;
use redactable::{Secret, Sensitive, SensitiveDisplay, SensitiveDual};
use serde::Serialize;

#[derive(Clone, serde::Serialize, Sensitive)]
pub struct Node {
    pub next: Option<Box<Node>>,
}

#[derive(Clone, serde::Serialize, Sensitive)]
pub enum RecursiveEnum {
    Next(Box<RecursiveEnum>),
    End,
}

#[derive(Clone, Sensitive, Serialize)]
pub struct SecretRecursiveNode {
    #[sensitive(Secret)]
    pub secret: String,

    pub next: Option<Box<SecretRecursiveNode>>,
}

#[derive(Clone, serde::Serialize, Sensitive)]
pub enum SecretRecursiveEnum {
    Next(Box<SecretRecursiveEnum>),
    Secret(#[sensitive(Secret)] String),
}

#[derive(Clone, serde::Serialize, Sensitive)]
pub enum LeftEnum {
    Next(Box<RightEnum>),
    End,
}

#[derive(Clone, serde::Serialize, Sensitive)]
pub enum RightEnum {
    Next(Box<LeftEnum>),
    End,
}

#[derive(Clone, serde::Serialize, Sensitive)]
pub struct Left {
    pub right: Option<Box<Right>>,
}

#[derive(Clone, serde::Serialize, Sensitive)]
pub struct Right {
    pub left: Option<Box<Left>>,
}

#[derive(Clone, serde::Serialize, Sensitive)]
pub struct GenericNode<T: Redactable> {
    pub value: T,
    pub next: Option<Box<GenericNode<T>>>,
}

#[derive(SensitiveDisplay)]
#[error("node {next:?}")]
pub struct DisplayNode {
    pub next: Option<Box<DisplayNode>>,
}

#[derive(SensitiveDisplay)]
#[error("left {right:?}")]
pub struct DisplayLeft {
    pub right: Option<Box<DisplayRight>>,
}

#[derive(SensitiveDisplay)]
#[error("right {left:?}")]
pub struct DisplayRight {
    pub left: Option<Box<DisplayLeft>>,
}

#[derive(SensitiveDisplay)]
pub enum DisplayEnum {
    #[error("next {0:?}")]
    Next(Box<DisplayEnum>),
    #[error("end")]
    End,
}

#[derive(SensitiveDisplay)]
pub enum DisplayLeftEnum {
    #[error("next {0:?}")]
    Next(Box<DisplayRightEnum>),
    #[error("end")]
    End,
}

#[derive(SensitiveDisplay)]
pub enum DisplayRightEnum {
    #[error("next {0:?}")]
    Next(Box<DisplayLeftEnum>),
    #[error("end")]
    End,
}

#[derive(Clone, serde::Serialize, SensitiveDual)]
#[error("dual {next:?}")]
pub struct DualNode {
    pub next: Option<Box<DualNode>>,
}

pub fn exercise() {
    let list = Node {
        next: Some(Box::new(Node { next: None })),
    };
    assert_eq!(list.to_redacted().text(), r#"{"next":{"next":null}}"#);
    let list = RecursiveEnum::Next(Box::new(RecursiveEnum::End));
    assert_eq!(list.to_redacted().text(), r#"{"Next":"End"}"#);
    let node = SecretRecursiveNode {
        secret: "private".into(),
        next: None,
    };
    assert_eq!(node.to_redacted().json()["secret"], "[REDACTED]");
    let nested = SecretRecursiveEnum::Next(Box::new(SecretRecursiveEnum::Secret("private".into())));
    assert_eq!(nested.to_redacted().json()["Next"]["Secret"], "[REDACTED]");

    let left = Left {
        right: Some(Box::new(Right { left: None })),
    };
    assert_eq!(left.to_redacted().text(), r#"{"right":{"left":null}}"#);
    let left = LeftEnum::Next(Box::new(RightEnum::End));
    let right = RightEnum::Next(Box::new(LeftEnum::End));
    assert_eq!(left.to_redacted(), right.to_redacted());
    let generic = GenericNode {
        value: right,
        next: None,
    };
    assert_eq!(generic.to_redacted().json()["value"]["Next"], "End");

    let display = DisplayNode { next: None };
    assert_eq!(display.to_redacted().text(), r#"node "null""#);
    let pair = DisplayLeft {
        right: Some(Box::new(DisplayRight { left: None })),
    };
    assert!(pair.to_redacted().text().starts_with("left \"right "));
    let simple = DisplayEnum::Next(Box::new(DisplayEnum::End));
    let left = DisplayLeftEnum::Next(Box::new(DisplayRightEnum::End));
    let right = DisplayRightEnum::Next(Box::new(DisplayLeftEnum::End));
    assert_eq!(simple.to_redacted().text(), r#"next "end""#);
    assert_eq!(simple.to_redacted(), left.to_redacted());
    assert_eq!(simple.to_redacted(), right.to_redacted());
    let dual = DualNode { next: None }.to_redacted();
    assert_eq!(dual.text(), r#"dual "null""#);
    assert_eq!(dual.json()["next"], ().to_redacted().json());
}
