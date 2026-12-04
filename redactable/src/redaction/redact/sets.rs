//! Set implementations: `HashSet` and `BTreeSet`.
//!
//! Owned, borrowed, and generated-formatting implementations apply the
//! policy to every element. Because multiple distinct elements can redact to
//! the same value (for example all to `"[REDACTED]"`), a set may shrink when
//! redacted — if cardinality matters, redact a `Vec` instead. Rebuilding a
//! `HashSet` clones its `BuildHasher`, whose `Clone` behavior (including
//! panics) is inherited.

use std::{
    collections::{BTreeSet, HashSet},
    hash::{BuildHasher, Hash},
};

use crate::policy::{RecursivePolicyKind, RedactionPolicy};

use super::core::{
    PolicyApplicable, PolicyApplicableRef, PolicyFormat, PolicyFormattingOutput, RedactableMapper,
    apply_child_policy_ref_for_formatting, collect_policy_formatting,
};

// Sets: apply policy to elements.
//
// **Warning**: Sets may shrink after redaction. If multiple distinct values redact
// to the same string (e.g., all to `"[REDACTED]"`), the resulting set will have
// fewer elements. If cardinality matters, use `Vec` instead.
impl<P, T, S> PolicyApplicable<P> for HashSet<T, S>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyApplicable<P> + Hash + Eq,
    S: BuildHasher + Clone,
{
    fn apply_policy<M: RedactableMapper>(self, mapper: &M) -> Self {
        let hasher = self.hasher().clone();
        let mut result = HashSet::with_capacity_and_hasher(self.len(), hasher);
        result.extend(self.into_iter().map(|v| v.apply_policy(mapper)));
        result
    }
}

impl<P, T> PolicyApplicable<P> for BTreeSet<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyApplicable<P> + Ord,
{
    fn apply_policy<M: RedactableMapper>(self, mapper: &M) -> Self {
        self.into_iter().map(|v| v.apply_policy(mapper)).collect()
    }
}

impl<P, T, S> PolicyApplicableRef<P> for HashSet<T, S>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyApplicableRef<P>,
    T::Output: Hash + Eq,
    S: BuildHasher + Clone,
{
    type Output = HashSet<T::Output, S>;

    fn apply_policy_ref<M: RedactableMapper>(&self, mapper: &M) -> Self::Output {
        let hasher = self.hasher().clone();
        let mut result = HashSet::with_capacity_and_hasher(self.len(), hasher);
        result.extend(self.iter().map(|v| v.apply_policy_ref(mapper)));
        result
    }
}

impl<P, T, S> PolicyFormat<P> for HashSet<T, S>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyFormat<P>,
    T::Output: Hash + Eq,
    S: BuildHasher,
{
    type Output = HashSet<T::Output>;

    fn apply_policy_for_formatting<M: RedactableMapper>(
        &self,
        mapper: &M,
    ) -> PolicyFormattingOutput<Self::Output> {
        let mut result = HashSet::with_capacity(self.len());
        for value in self {
            match apply_child_policy_ref_for_formatting::<P, _, M>(value, mapper) {
                PolicyFormattingOutput::Value(value) => {
                    result.insert(value);
                }
                PolicyFormattingOutput::Borrowed => return PolicyFormattingOutput::Borrowed,
            }
        }
        PolicyFormattingOutput::Value(result)
    }
}

impl<P, T> PolicyApplicableRef<P> for BTreeSet<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyApplicableRef<P>,
    T::Output: Ord,
{
    type Output = BTreeSet<T::Output>;

    fn apply_policy_ref<M: RedactableMapper>(&self, mapper: &M) -> Self::Output {
        self.iter().map(|v| v.apply_policy_ref(mapper)).collect()
    }
}

impl<P, T> PolicyFormat<P> for BTreeSet<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyFormat<P>,
    T::Output: Ord,
{
    type Output = BTreeSet<T::Output>;

    fn apply_policy_for_formatting<M: RedactableMapper>(
        &self,
        mapper: &M,
    ) -> PolicyFormattingOutput<Self::Output> {
        collect_policy_formatting(
            self.iter()
                .map(|value| apply_child_policy_ref_for_formatting::<P, _, M>(value, mapper)),
        )
    }
}
