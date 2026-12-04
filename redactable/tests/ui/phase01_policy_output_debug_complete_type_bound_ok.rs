use std::{fmt, marker::PhantomData};

use redactable::{
    PolicyFormat, PolicyFormattingOutput, RedactableMapper,
    RedactableWithFormatter, RedactionPolicy, Secret, SensitiveDisplay, policy::RecursivePolicyKind,
};

#[derive(serde::Serialize)]
struct Opaque<T>(PhantomData<fn() -> T>);

struct DebugOnly;

impl fmt::Debug for DebugOnly {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DEBUG-ONLY")
    }
}

impl<P, T> PolicyFormat<P> for Opaque<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
{
    type Output = DebugOnly;

    fn apply_policy_for_formatting<M: RedactableMapper>(
        &self,
        _mapper: &M,
    ) -> PolicyFormattingOutput<Self::Output> {
        PolicyFormattingOutput::Value(DebugOnly)
    }
}

enum InputWithoutFormattingTraits {}

#[derive(serde::Serialize, SensitiveDisplay)]
#[error("policy {value:?}")]
struct PolicyDebug<T> {
    #[sensitive(Secret)]
    value: Opaque<T>,
}

fn main() {
    let value = PolicyDebug::<InputWithoutFormattingTraits> {
        value: Opaque(PhantomData),
    };
    assert_eq!(value.redacted_display().to_string(), "policy DEBUG-ONLY");
}
