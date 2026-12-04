use redactable::{
    PolicyApplicableRef, RedactableMapper, RedactionPolicy, Secret, SensitiveDisplay,
    policy::RecursivePolicyKind,
};

#[derive(Debug)]
struct CustomLeaf;

impl<P> PolicyApplicableRef<P> for CustomLeaf
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
{
    type Output = String;

    fn apply_policy_ref<M: RedactableMapper>(&self, _mapper: &M) -> Self::Output {
        "[REDACTED]".to_owned()
    }
}

#[derive(SensitiveDisplay)]
#[error("{value}")]
struct MissingCompanion {
    #[sensitive(Secret)]
    value: CustomLeaf,
}

fn main() {
    let _ = MissingCompanion { value: CustomLeaf };
}
