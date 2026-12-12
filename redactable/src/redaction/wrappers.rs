use crate::{REDACTED_PLACEHOLDER, RedactionPolicy};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{
    fmt::{Debug, Formatter, Result as FmtResult},
    marker::PhantomData,
};

/// Apply a policy to an individual value, including a collection element.
///
/// Serde and value comparisons use the original input. Debug hides it completely.
/// Use `Redactable` or `redacted()` for the selected diagnostic output.
pub struct SensitiveValue<T, P>(T, PhantomData<P>);

impl<T, P: RedactionPolicy<T>> SensitiveValue<T, P> {
    /// Return the text selected by this value's policy.
    #[must_use]
    pub fn redacted(&self) -> String {
        P::redact(&self.0).into_owned()
    }
}

impl<T, P> Debug for SensitiveValue<T, P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_tuple("SensitiveValue")
            .field(&REDACTED_PLACEHOLDER)
            .finish()
    }
}

impl<T: Clone, P> Clone for SensitiveValue<T, P> {
    fn clone(&self) -> Self {
        Self::from(self.0.clone())
    }
}

impl<T: Default, P> Default for SensitiveValue<T, P> {
    fn default() -> Self {
        Self::from(T::default())
    }
}

impl<T: PartialEq, P> PartialEq for SensitiveValue<T, P> {
    fn eq(&self, rhs: &Self) -> bool {
        self.0.eq(&rhs.0)
    }
}

impl<T: Eq, P> Eq for SensitiveValue<T, P> {}
impl<T: PartialOrd, P> PartialOrd for SensitiveValue<T, P> {
    fn partial_cmp(&self, rhs: &Self) -> Option<std::cmp::Ordering> {
        self.0.partial_cmp(&rhs.0)
    }
}

impl<T: Ord, P> Ord for SensitiveValue<T, P> {
    fn cmp(&self, rhs: &Self) -> std::cmp::Ordering {
        self.0.cmp(&rhs.0)
    }
}

impl<T: std::hash::Hash, P> std::hash::Hash for SensitiveValue<T, P> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl<T, P> From<T> for SensitiveValue<T, P> {
    fn from(value: T) -> Self {
        Self(value, PhantomData)
    }
}

impl<T, P> SensitiveValue<T, P> {
    /// Explicitly access the inner value.
    ///
    /// This method makes it clear in your code that you are intentionally
    /// accessing the raw sensitive value. Use with care.
    #[must_use]
    pub fn expose(&self) -> &T {
        &self.0
    }

    /// Explicitly access the inner value mutably.
    ///
    /// This method makes it clear in your code that you are intentionally
    /// accessing the raw sensitive value. Use with care.
    pub fn expose_mut(&mut self) -> &mut T {
        &mut self.0
    }

    /// Consume the wrapper and return the inner value.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T, P> Serialize for SensitiveValue<T, P>
where
    T: Serialize,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.0.serialize(serializer)
    }
}

impl<'de, T, P> Deserialize<'de> for SensitiveValue<T, P>
where
    T: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        T::deserialize(deserializer).map(Self::from)
    }
}
