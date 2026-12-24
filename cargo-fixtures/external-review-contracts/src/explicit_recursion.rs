// Qualified type paths intentionally exercise derive name resolution.
use redactable::BypassDisplayRedaction;
use redactable::{Redactable, Sensitive, SensitiveDisplay, SensitiveDual};
use redactable::{Secret, SensitiveValue};

#[derive(Clone, serde::Serialize, Sensitive)]
pub struct QualifiedNode<T: Redactable> {
    value: T,

    next: Option<Box<crate::explicit_recursion::QualifiedNode<T>>>,
}

#[derive(Clone, serde::Serialize, Sensitive)]
pub enum QualifiedEnum<T: Redactable> {
    Next(T, Box<crate::explicit_recursion::QualifiedEnum<T>>),
    End(T),
}

type Alias<T> = AliasNode<T>;

#[derive(Clone, serde::Serialize, Sensitive)]
pub struct AliasNode<T: Redactable> {
    value: T,

    next: Option<Box<Alias<T>>>,
}

#[derive(Clone, serde::Serialize, Sensitive)]
pub struct MutualA<T: Redactable> {
    value: T,

    next: Option<Box<MutualB<T>>>,
}

#[derive(Clone, serde::Serialize, Sensitive)]
pub struct MutualB<T: Redactable> {
    value: T,

    next: Option<Box<MutualA<T>>>,
}

#[derive(SensitiveDisplay)]
#[error("qualified {value:?} {next:?}")]
pub struct QualifiedDisplayNode<T: Redactable> {
    value: T,

    next: Option<Box<crate::explicit_recursion::QualifiedDisplayNode<T>>>,
}

#[derive(SensitiveDisplay)]
pub enum QualifiedDisplayEnum<T: Redactable> {
    #[error("next {0:?} {1:?}")]
    Next(T, Box<crate::explicit_recursion::QualifiedDisplayEnum<T>>),
    #[error("end {0:?}")]
    End(T),
}

type DisplayAlias<T> = AliasDisplayNode<T>;

#[derive(SensitiveDisplay)]
#[error("alias {value:?} {next:?}")]
pub struct AliasDisplayNode<T: Redactable> {
    value: T,

    next: Option<Box<DisplayAlias<T>>>,
}

#[derive(SensitiveDisplay)]
#[error("a {value:?} {next:?}")]
pub struct DisplayMutualA<T: Redactable> {
    value: T,

    next: Option<Box<DisplayMutualB<T>>>,
}

#[derive(SensitiveDisplay)]
#[error("b {value:?} {next:?}")]
pub struct DisplayMutualB<T: Redactable> {
    value: T,

    next: Option<Box<DisplayMutualA<T>>>,
}

#[derive(Clone, serde::Serialize, SensitiveDual)]
#[error("dual {value:?} {next:?}")]
pub struct QualifiedDualNode<T: Redactable> {
    value: T,

    next: Option<Box<crate::explicit_recursion::QualifiedDualNode<T>>>,
}

pub fn exercise() {
    use serde_json::json;

    let secret = || SensitiveValue::<String, Secret>::from(String::from("synthetic-secret"));
    let leaf = json!({"value": "[REDACTED]", "next": null});
    let branch = json!({"value": "[REDACTED]", "next": leaf});

    assert_eq!(
        QualifiedNode {
            value: secret(),
            next: Some(Box::new(QualifiedNode {
                value: secret(),
                next: None
            })),
        }
        .redact_as_json(),
        branch,
    );
    assert_eq!(
        QualifiedEnum::Next(secret(), Box::new(QualifiedEnum::End(secret()))).redact_as_json(),
        json!({"Next": ["[REDACTED]", {"End": "[REDACTED]"}]}),
    );
    assert_eq!(
        AliasNode {
            value: secret(),
            next: Some(Box::new(AliasNode {
                value: secret(),
                next: None
            })),
        }
        .redact_as_json(),
        branch,
    );
    assert_eq!(
        MutualA {
            value: secret(),
            next: None
        }
        .redact_as_json(),
        leaf
    );
    assert_eq!(
        MutualB {
            value: secret(),
            next: None
        }
        .redact_as_json(),
        leaf
    );
    let mutual = MutualA {
        value: BypassDisplayRedaction("west"),
        next: Some(Box::new(MutualB {
            value: BypassDisplayRedaction("east"),
            next: None,
        })),
    };
    assert_eq!(
        mutual.redact_as_json(),
        json!({"value":{"message":"west"},"next":{"value":{"message":"east"},"next":null}}),
    );

    assert_eq!(
        QualifiedDisplayNode {
            value: secret(),
            next: None
        }
        .redact_as_string(),
        r#"qualified "[REDACTED]" "null""#,
    );
    assert_eq!(
        QualifiedDisplayEnum::Next(secret(), Box::new(QualifiedDisplayEnum::End(secret())))
            .redact_as_string(),
        format!("next {:?} {:?}", "[REDACTED]", r#"end "[REDACTED]""#),
    );
    assert_eq!(
        AliasDisplayNode {
            value: secret(),
            next: None
        }
        .redact_as_string(),
        r#"alias "[REDACTED]" "null""#,
    );
    assert_eq!(
        DisplayMutualA {
            value: secret(),
            next: None
        }
        .redact_as_string(),
        r#"a "[REDACTED]" "null""#,
    );
    assert_eq!(
        DisplayMutualB {
            value: secret(),
            next: None
        }
        .redact_as_string(),
        r#"b "[REDACTED]" "null""#,
    );
    let dual = QualifiedDualNode {
        value: secret(),
        next: None,
    }
    .to_redacted();
    assert_eq!(dual.json(), leaf);
    assert_eq!(dual.text(), r#"dual "[REDACTED]" "null""#);
}
