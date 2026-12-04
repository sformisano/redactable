//! Map implementations: `HashMap` and `BTreeMap`.
//!
//! Owned [`PolicyApplicable`] implementations consume and rebuild the map,
//! applying the policy to the values and retaining their [`PublicMapKey`] keys.
//! Borrowed [`PolicyApplicableRef`] implementations rebuild maps by cloning
//! keys with the same [`PublicMapKey`] requirement. Rebuilding a `HashMap`
//! also clones its `BuildHasher`, inheriting that implementation's behavior,
//! including panics.
//! Generated text/secret formatting instead produces [`PolicyMapOutput`],
//! rendering source keys by reference without cloning keys or hashers.
//! IP-map formatting uses its separate key-cloning projection.

use std::{
    collections::{BTreeMap, HashMap},
    fmt::{Debug, Formatter, Result as FmtResult},
    hash::{BuildHasher, Hash},
};

use crate::{
    PublicMapKey, RedactableWithFormatter,
    policy::{RecursivePolicyKind, RedactionPolicy},
};

use super::core::{
    PolicyApplicable, PolicyApplicableRef, PolicyFormat, PolicyFormattingOutput, RedactableMapper,
    apply_child_policy_ref_for_formatting, collect_policy_formatting,
};

/// Owned generated text/secret formatting output for maps.
///
/// Keys are rendered from the source map by reference, so formatting never
/// clones a borrow-sensitive key. Values remain structurally redacted.
#[doc(hidden)]
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PolicyMapOutput<V> {
    entries: Vec<(PolicyMapKey, V)>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)]
struct PolicyMapKey {
    rendered: String,
}

impl Debug for PolicyMapKey {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        formatter.write_str(&self.rendered)
    }
}

impl<V: Debug> Debug for PolicyMapOutput<V> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        let mut map = formatter.debug_map();
        for (key, value) in &self.entries {
            map.entry(key, value);
        }
        map.finish()
    }
}

impl<V: RedactableWithFormatter> RedactableWithFormatter for PolicyMapOutput<V> {
    fn fmt_redacted(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        let mut map = formatter.debug_map();
        for (key, value) in &self.entries {
            map.entry(key, &value.redacted_display());
        }
        map.finish()
    }
}

// Maps: apply policy to values only (keys unchanged)
impl<P, K, V, S> PolicyApplicable<P> for HashMap<K, V, S>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    K: PublicMapKey + Hash + Eq,
    V: PolicyApplicable<P>,
    S: BuildHasher + Clone,
{
    fn apply_policy<M: RedactableMapper>(self, mapper: &M) -> Self {
        let hasher = self.hasher().clone();
        let mut result = HashMap::with_capacity_and_hasher(self.len(), hasher);
        result.extend(self.into_iter().map(|(k, v)| (k, v.apply_policy(mapper))));
        result
    }
}

impl<P, K, V> PolicyApplicable<P> for BTreeMap<K, V>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    K: PublicMapKey + Ord,
    V: PolicyApplicable<P>,
{
    fn apply_policy<M: RedactableMapper>(self, mapper: &M) -> Self {
        self.into_iter()
            .map(|(k, v)| (k, v.apply_policy(mapper)))
            .collect()
    }
}

impl<P, K, V, S> PolicyApplicableRef<P> for HashMap<K, V, S>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    K: PublicMapKey + Clone + Hash + Eq,
    V: PolicyApplicableRef<P>,
    S: BuildHasher + Clone,
{
    type Output = HashMap<K, V::Output, S>;

    fn apply_policy_ref<M: RedactableMapper>(&self, mapper: &M) -> Self::Output {
        let mut result = HashMap::with_capacity_and_hasher(self.len(), self.hasher().clone());
        result.extend(
            self.iter()
                .map(|(key, value)| (key.clone(), value.apply_policy_ref(mapper))),
        );
        result
    }
}

impl<P, K, V, S> PolicyFormat<P> for HashMap<K, V, S>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    K: Hash + Eq + Debug,
    V: PolicyFormat<P>,
    S: BuildHasher,
{
    type Output = PolicyMapOutput<V::Output>;

    fn apply_policy_for_formatting<M: RedactableMapper>(
        &self,
        mapper: &M,
    ) -> PolicyFormattingOutput<Self::Output> {
        let mut entries = Vec::with_capacity(self.len());
        for (key, value) in self {
            match apply_child_policy_ref_for_formatting::<P, _, M>(value, mapper) {
                PolicyFormattingOutput::Value(value) => {
                    let rendered = if mapper.debug_alternate() {
                        format!("{key:#?}")
                    } else {
                        format!("{key:?}")
                    };
                    entries.push((PolicyMapKey { rendered }, value));
                }
                PolicyFormattingOutput::Borrowed => return PolicyFormattingOutput::Borrowed,
            }
        }
        PolicyFormattingOutput::Value(PolicyMapOutput { entries })
    }
}

impl<P, K, V> PolicyApplicableRef<P> for BTreeMap<K, V>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    K: PublicMapKey + Clone + Ord,
    V: PolicyApplicableRef<P>,
{
    type Output = BTreeMap<K, V::Output>;

    fn apply_policy_ref<M: RedactableMapper>(&self, mapper: &M) -> Self::Output {
        self.iter()
            .map(|(key, value)| (key.clone(), value.apply_policy_ref(mapper)))
            .collect()
    }
}

impl<P, K, V> PolicyFormat<P> for BTreeMap<K, V>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    K: Ord + Debug,
    V: PolicyFormat<P>,
{
    type Output = PolicyMapOutput<V::Output>;

    fn apply_policy_for_formatting<M: RedactableMapper>(
        &self,
        mapper: &M,
    ) -> PolicyFormattingOutput<Self::Output> {
        collect_policy_formatting(self.iter().map(|(key, value)| {
            apply_child_policy_ref_for_formatting::<P, _, M>(value, mapper).map(|value| {
                let rendered = if mapper.debug_alternate() {
                    format!("{key:#?}")
                } else {
                    format!("{key:?}")
                };
                (PolicyMapKey { rendered }, value)
            })
        }))
        .map(|entries| PolicyMapOutput { entries })
    }
}
