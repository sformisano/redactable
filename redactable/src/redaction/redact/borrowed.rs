//! Borrowed and formatting container implementations.
//!
//! [`PolicyApplicableRef`] implementations apply a policy through `&self`,
//! producing owned redacted output without consuming the source container.
//! [`PolicyFormat`] implementations render the
//! same container family for generated `Display`/`Debug` output, using
//! [`PolicyFormattingOutput`] to distinguish rendered values from
//! borrow conflicts. Both families are written out explicitly per
//! container — never blanket — so unsupported borrowed shapes are rejected
//! at compile time rather than silently passed through.

use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    rc::Rc,
    sync::Arc,
};

use crate::policy::{RecursivePolicyKind, RedactionPolicy};

use super::core::{
    PolicyApplicableRef, PolicyFormat, PolicyFormattingOutput, RedactableMapper,
    apply_child_policy_ref_for_formatting, collect_policy_formatting,
};

// =============================================================================
// PolicyApplicableRef: Recursive implementations (wrapper types)
// =============================================================================

impl<P, T> PolicyApplicableRef<P> for Option<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyApplicableRef<P>,
{
    type Output = Option<T::Output>;

    fn apply_policy_ref<M: RedactableMapper>(&self, mapper: &M) -> Self::Output {
        self.as_ref().map(|v| v.apply_policy_ref(mapper))
    }
}

impl<P, T> PolicyFormat<P> for Option<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyFormat<P>,
{
    type Output = Option<T::Output>;

    fn apply_policy_for_formatting<M: RedactableMapper>(
        &self,
        mapper: &M,
    ) -> PolicyFormattingOutput<Self::Output> {
        self.as_ref().map_or_else(
            || PolicyFormattingOutput::Value(None),
            |value| apply_child_policy_ref_for_formatting::<P, _, M>(value, mapper).map(Some),
        )
    }
}

impl<P, T> PolicyApplicableRef<P> for Vec<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyApplicableRef<P>,
{
    type Output = Vec<T::Output>;

    fn apply_policy_ref<M: RedactableMapper>(&self, mapper: &M) -> Self::Output {
        self.iter().map(|v| v.apply_policy_ref(mapper)).collect()
    }
}

impl<P, T> PolicyFormat<P> for Vec<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyFormat<P>,
{
    type Output = Vec<T::Output>;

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

impl<P, T> PolicyApplicableRef<P> for VecDeque<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyApplicableRef<P>,
{
    type Output = VecDeque<T::Output>;

    fn apply_policy_ref<M: RedactableMapper>(&self, mapper: &M) -> Self::Output {
        self.iter().map(|v| v.apply_policy_ref(mapper)).collect()
    }
}

impl<P, T> PolicyFormat<P> for VecDeque<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyFormat<P>,
{
    type Output = VecDeque<T::Output>;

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

impl<P, T, const N: usize> PolicyApplicableRef<P> for [T; N]
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyApplicableRef<P>,
{
    type Output = [T::Output; N];

    fn apply_policy_ref<M: RedactableMapper>(&self, mapper: &M) -> Self::Output {
        self.each_ref().map(|v| v.apply_policy_ref(mapper))
    }
}

impl<P, T, const N: usize> PolicyFormat<P> for [T; N]
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyFormat<P>,
{
    type Output = [T::Output; N];

    fn apply_policy_for_formatting<M: RedactableMapper>(
        &self,
        mapper: &M,
    ) -> PolicyFormattingOutput<Self::Output> {
        let values = self
            .each_ref()
            .map(|value| apply_child_policy_ref_for_formatting::<P, _, M>(value, mapper));
        if values
            .iter()
            .any(|value| matches!(value, PolicyFormattingOutput::Borrowed))
        {
            return PolicyFormattingOutput::Borrowed;
        }
        PolicyFormattingOutput::Value(values.map(|value| match value {
            PolicyFormattingOutput::Value(value) => value,
            PolicyFormattingOutput::Borrowed => unreachable!("borrow conflicts returned above"),
        }))
    }
}

impl<P, T> PolicyApplicableRef<P> for Box<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyApplicableRef<P>,
{
    type Output = Box<T::Output>;

    fn apply_policy_ref<M: RedactableMapper>(&self, mapper: &M) -> Self::Output {
        Box::new((**self).apply_policy_ref(mapper))
    }
}

impl<P, T> PolicyFormat<P> for Box<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyFormat<P>,
{
    type Output = Box<T::Output>;

    fn apply_policy_for_formatting<M: RedactableMapper>(
        &self,
        mapper: &M,
    ) -> PolicyFormattingOutput<Self::Output> {
        apply_child_policy_ref_for_formatting::<P, _, M>(&**self, mapper).map(Box::new)
    }
}

impl<P, T> PolicyApplicableRef<P> for Arc<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyApplicableRef<P>,
{
    type Output = Arc<T::Output>;

    fn apply_policy_ref<M: RedactableMapper>(&self, mapper: &M) -> Self::Output {
        Arc::new((**self).apply_policy_ref(mapper))
    }
}

impl<P, T> PolicyFormat<P> for Arc<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyFormat<P>,
{
    type Output = Arc<T::Output>;

    fn apply_policy_for_formatting<M: RedactableMapper>(
        &self,
        mapper: &M,
    ) -> PolicyFormattingOutput<Self::Output> {
        apply_child_policy_ref_for_formatting::<P, _, M>(&**self, mapper).map(Arc::new)
    }
}

impl<P, T> PolicyApplicableRef<P> for Rc<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyApplicableRef<P>,
{
    type Output = Rc<T::Output>;

    fn apply_policy_ref<M: RedactableMapper>(&self, mapper: &M) -> Self::Output {
        Rc::new((**self).apply_policy_ref(mapper))
    }
}

impl<P, T> PolicyFormat<P> for Rc<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyFormat<P>,
{
    type Output = Rc<T::Output>;

    fn apply_policy_for_formatting<M: RedactableMapper>(
        &self,
        mapper: &M,
    ) -> PolicyFormattingOutput<Self::Output> {
        apply_child_policy_ref_for_formatting::<P, _, M>(&**self, mapper).map(Rc::new)
    }
}

impl<P, T> PolicyApplicableRef<P> for RefCell<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyApplicableRef<P>,
{
    type Output = RefCell<T::Output>;

    fn apply_policy_ref<M: RedactableMapper>(&self, mapper: &M) -> Self::Output {
        RefCell::new(self.borrow().apply_policy_ref(mapper))
    }
}

impl<P, T> PolicyFormat<P> for RefCell<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyFormat<P>,
{
    type Output = RefCell<T::Output>;

    fn apply_policy_for_formatting<M: RedactableMapper>(
        &self,
        mapper: &M,
    ) -> PolicyFormattingOutput<Self::Output> {
        self.try_borrow().map_or_else(
            |_| PolicyFormattingOutput::Borrowed,
            |value| {
                apply_child_policy_ref_for_formatting::<P, _, M>(&*value, mapper).map(RefCell::new)
            },
        )
    }
}

impl<P, T> PolicyApplicableRef<P> for Cell<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyApplicableRef<P> + Copy,
    T::Output: Copy,
{
    type Output = Cell<T::Output>;

    fn apply_policy_ref<M: RedactableMapper>(&self, mapper: &M) -> Self::Output {
        let value = self.get();
        Cell::new(value.apply_policy_ref(mapper))
    }
}

impl<P, T> PolicyFormat<P> for Cell<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyFormat<P> + Copy,
    T::Output: Copy,
{
    type Output = Cell<T::Output>;

    fn apply_policy_for_formatting<M: RedactableMapper>(
        &self,
        mapper: &M,
    ) -> PolicyFormattingOutput<Self::Output> {
        apply_child_policy_ref_for_formatting::<P, _, M>(&self.get(), mapper).map(Cell::new)
    }
}

impl<P, T, E> PolicyApplicableRef<P> for Result<T, E>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyApplicableRef<P>,
    E: PolicyApplicableRef<P>,
{
    type Output = Result<T::Output, E::Output>;

    fn apply_policy_ref<M: RedactableMapper>(&self, mapper: &M) -> Self::Output {
        match self {
            Ok(v) => Ok(v.apply_policy_ref(mapper)),
            Err(e) => Err(e.apply_policy_ref(mapper)),
        }
    }
}

impl<P, T, E> PolicyFormat<P> for Result<T, E>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyFormat<P>,
    E: PolicyFormat<P>,
{
    type Output = Result<T::Output, E::Output>;

    fn apply_policy_for_formatting<M: RedactableMapper>(
        &self,
        mapper: &M,
    ) -> PolicyFormattingOutput<Self::Output> {
        match self {
            Ok(value) => apply_child_policy_ref_for_formatting::<P, _, M>(value, mapper).map(Ok),
            Err(error) => apply_child_policy_ref_for_formatting::<P, _, M>(error, mapper).map(Err),
        }
    }
}
