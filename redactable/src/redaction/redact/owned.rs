//! Owned container implementations of [`PolicyApplicable`].
//!
//! Each implementation consumes the container, applies the policy to every
//! element by value, and rebuilds the same container shape. Traversal through
//! `Arc`/`Rc` clones the shared referent because other owners may still hold
//! it — and only such cloning (or otherwise borrowing) paths can observe a
//! `RefCell` borrow panic: owned `RefCell` traversal consumes the cell with
//! `into_inner()` and never inspects the borrow flag, so it survives even a
//! stuck borrow. Implementations are written out explicitly per container —
//! never blanket — so unsupported owned shapes fail closed at compile time.

use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    rc::Rc,
    sync::Arc,
};

use crate::policy::{RecursivePolicyKind, RedactionPolicy};

use super::core::{PolicyApplicable, RedactableMapper};

// =============================================================================
// PolicyApplicable: Recursive implementations (wrapper types)
// =============================================================================

impl<P, T: PolicyApplicable<P>> PolicyApplicable<P> for Option<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
{
    fn apply_policy<M: RedactableMapper>(self, mapper: &M) -> Self {
        self.map(|v| v.apply_policy(mapper))
    }
}

impl<P, T: PolicyApplicable<P>> PolicyApplicable<P> for Vec<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
{
    fn apply_policy<M: RedactableMapper>(self, mapper: &M) -> Self {
        self.into_iter().map(|v| v.apply_policy(mapper)).collect()
    }
}

impl<P, T: PolicyApplicable<P>> PolicyApplicable<P> for VecDeque<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
{
    fn apply_policy<M: RedactableMapper>(self, mapper: &M) -> Self {
        self.into_iter().map(|v| v.apply_policy(mapper)).collect()
    }
}

impl<P, T: PolicyApplicable<P>, const N: usize> PolicyApplicable<P> for [T; N]
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
{
    fn apply_policy<M: RedactableMapper>(self, mapper: &M) -> Self {
        self.map(|v| v.apply_policy(mapper))
    }
}

impl<P, T: PolicyApplicable<P>> PolicyApplicable<P> for Box<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
{
    fn apply_policy<M: RedactableMapper>(self, mapper: &M) -> Self {
        Box::new((*self).apply_policy(mapper))
    }
}

impl<P, T> PolicyApplicable<P> for Arc<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyApplicable<P> + Clone,
{
    fn apply_policy<M: RedactableMapper>(self, mapper: &M) -> Self {
        Arc::new((*self).clone().apply_policy(mapper))
    }
}

impl<P, T> PolicyApplicable<P> for Rc<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyApplicable<P> + Clone,
{
    fn apply_policy<M: RedactableMapper>(self, mapper: &M) -> Self {
        Rc::new((*self).clone().apply_policy(mapper))
    }
}

impl<P, T> PolicyApplicable<P> for RefCell<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyApplicable<P>,
{
    fn apply_policy<M: RedactableMapper>(self, mapper: &M) -> Self {
        RefCell::new(self.into_inner().apply_policy(mapper))
    }
}

impl<P, T> PolicyApplicable<P> for Cell<T>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyApplicable<P> + Copy,
{
    fn apply_policy<M: RedactableMapper>(self, mapper: &M) -> Self {
        Cell::new(self.get().apply_policy(mapper))
    }
}

impl<P, T, E> PolicyApplicable<P> for Result<T, E>
where
    P: RedactionPolicy<Kind: RecursivePolicyKind>,
    T: PolicyApplicable<P>,
    E: PolicyApplicable<P>,
{
    fn apply_policy<M: RedactableMapper>(self, mapper: &M) -> Self {
        match self {
            Ok(v) => Ok(v.apply_policy(mapper)),
            Err(e) => Err(e.apply_policy(mapper)),
        }
    }
}
