//! Leaf implementations: the base cases of policy traversal.
//!
//! String-like values, opaque JSON, and secret-kind scalars terminate traversal.
//! Owned `String` and `Cow` traversal invokes the mapper; borrowed traversal
//! applies the policy directly. This module contains those implementations,
//! plus the formatting markers that let generated code treat these string-like
//! leaves — and `serde_json::Value` — as directly formattable leaves. Policy application for `serde_json::Value` itself lives
//! in the `json` module of `redaction`, which treats it as an opaque leaf that
//! fully redacts and deliberately ignores the mapper.

use std::borrow::Cow;

use serde_json::Value;

use crate::{
    ScalarRedaction, SecretPolicyKind,
    policy::{RecursivePolicyKind, RedactionPolicy},
};

use super::core::{
    PolicyApplicable, PolicyApplicableRef, PolicyFormat, PolicyFormattingOutput, RedactableMapper,
};

// =============================================================================
// PolicyApplicable: Base case implementations (leaf types)
// =============================================================================

impl<P> PolicyApplicable<P> for String
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
{
    fn apply_policy<M: RedactableMapper>(self, mapper: &M) -> Self {
        mapper.map_sensitive::<_, P>(self)
    }
}

impl<P> PolicyApplicable<P> for Cow<'_, str>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
{
    fn apply_policy<M: RedactableMapper>(self, mapper: &M) -> Self {
        mapper.map_sensitive::<_, P>(self)
    }
}

// =============================================================================
// PolicyApplicableRef: Base case implementations (leaf types)
// =============================================================================

impl<P> PolicyApplicableRef<P> for String
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
{
    type Output = String;

    fn apply_policy_ref<M: RedactableMapper>(&self, _mapper: &M) -> Self::Output {
        let policy = P::policy();
        policy.apply_to(self.as_str())
    }
}

impl<P> PolicyApplicableRef<P> for Cow<'_, str>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
{
    /// Redacted `Cow` output is always owned so it never borrows from the raw input.
    type Output = Cow<'static, str>;

    fn apply_policy_ref<M: RedactableMapper>(&self, _mapper: &M) -> Self::Output {
        let policy = P::policy();
        Cow::Owned(policy.apply_to(self.as_ref()))
    }
}

impl<P> PolicyApplicableRef<P> for &str
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
{
    type Output = String;

    fn apply_policy_ref<M: RedactableMapper>(&self, _mapper: &M) -> Self::Output {
        let policy = P::policy();
        policy.apply_to(self)
    }
}

macro_rules! impl_policy_ref_formatting_leaf {
    ($($ty:ty),+ $(,)?) => {$ (
        impl<P> PolicyFormat<P> for $ty
        where
            P: RedactionPolicy<Kind: RecursivePolicyKind>,
        {
            type Output = <Self as PolicyApplicableRef<P>>::Output;

            fn apply_policy_for_formatting<M: RedactableMapper>(
                &self,
                mapper: &M,
            ) -> PolicyFormattingOutput<Self::Output> {
                PolicyFormattingOutput::Value(PolicyApplicableRef::<P>::apply_policy_ref(self, mapper))
            }
        }
    )+ };
}

impl_policy_ref_formatting_leaf!(String, Cow<'_, str>, &str, Value);

macro_rules! impl_secret_scalar {
    ($($ty:ty),+ $(,)?) => {$(
        impl<P: RedactionPolicy<Kind = SecretPolicyKind>> PolicyApplicable<P> for $ty {
            fn apply_policy<M: RedactableMapper>(self, _mapper: &M) -> Self {
                ScalarRedaction::redact(self)
            }
        }

        impl<P: RedactionPolicy<Kind = SecretPolicyKind>> PolicyApplicableRef<P> for $ty {
            type Output = Self;

            fn apply_policy_ref<M: RedactableMapper>(&self, mapper: &M) -> Self {
                PolicyApplicable::<P>::apply_policy(*self, mapper)
            }
        }

        impl<P: RedactionPolicy<Kind = SecretPolicyKind>> PolicyFormat<P> for $ty {
            type Output = Self;

            fn apply_policy_for_formatting<M: RedactableMapper>(
                &self, mapper: &M,
            ) -> PolicyFormattingOutput<Self> {
                PolicyFormattingOutput::Value(PolicyApplicableRef::<P>::apply_policy_ref(self, mapper))
            }
        }
    )+};
}

impl_secret_scalar!(
    i8, i16, i32, i64, i128, isize, u8, u16, u32, u64, u128, usize, f32, f64, bool, char
);
