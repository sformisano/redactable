// Qualified type paths intentionally exercise derive name resolution.
use redactable::BypassDisplayRedaction;
use redactable::{Secret, SensitiveValue};
use redactable::{Sensitive, SensitiveDisplay, SensitiveDual, Redactable};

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
    let _ = QualifiedNode {
        value: SensitiveValue::<String, Secret>::from(String::from("secret")),
        next: None,
    }
    .to_redacted();
    let _ = QualifiedEnum::Next(
        SensitiveValue::<String, Secret>::from(String::from("secret")),
        Box::new(QualifiedEnum::End(SensitiveValue::<String, Secret>::from(
            String::from("secret"),
        ))),
    )
    .to_redacted();
    let _ = AliasNode {
        value: SensitiveValue::<String, Secret>::from(String::from("secret")),
        next: None,
    }
    .to_redacted();
    let _ = MutualA {
        value: SensitiveValue::<String, Secret>::from(String::from("secret")),
        next: None,
    }
    .to_redacted();
    let _ = MutualB {
        value: SensitiveValue::<String, Secret>::from(String::from("secret")),
        next: None,
    }
    .to_redacted();
    let _ = MutualA {
        value: BypassDisplayRedaction(String::from("public")),
        next: Some(Box::new(MutualB {
            value: BypassDisplayRedaction(String::from("public")),
            next: None,
        })),
    }
    .to_redacted();
    let _ = QualifiedDisplayNode {
        value: SensitiveValue::<String, Secret>::from(String::from("secret")),
        next: None,
    }
    .redact_as_string();
    let _ = QualifiedDisplayEnum::Next(
        SensitiveValue::<String, Secret>::from(String::from("secret")),
        Box::new(QualifiedDisplayEnum::End(
            SensitiveValue::<String, Secret>::from(String::from("secret")),
        )),
    )
    .redact_as_string();
    let _ = AliasDisplayNode {
        value: SensitiveValue::<String, Secret>::from(String::from("secret")),
        next: None,
    }
    .redact_as_string();
    let _ = DisplayMutualA {
        value: SensitiveValue::<String, Secret>::from(String::from("secret")),
        next: None,
    }
    .redact_as_string();
    let _ = DisplayMutualB {
        value: SensitiveValue::<String, Secret>::from(String::from("secret")),
        next: None,
    }
    .redact_as_string();
    let _ = QualifiedDualNode {
        value: SensitiveValue::<String, Secret>::from(String::from("secret")),
        next: None,
    }
    .to_redacted();
}
