use super::fixtures::{Amount, Hidden, Label, Trap, money};
use redactable::{Redactable, Secret, Sensitive};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

#[derive(Sensitive)]
struct Pair<A: Redactable, B: Redactable>(A, B);
#[derive(Sensitive)]
struct LegacyAmount(#[sensitive(Secret)] u64);
#[derive(Sensitive)]
struct Retained<T: Redactable> {
    amount: T,
}

#[test]
fn retained_versions_use_their_own_amount_type() {
    assert_eq!(
        Retained {
            amount: LegacyAmount(0)
        }
        .to_redacted()
        .json(),
        Retained { amount: money(7) }.to_redacted().json()
    );
}

#[test]
fn pointers_and_nested_results_delegate_to_the_amount() {
    let a = money(2);
    let d: &dyn Redactable = &a;
    assert_eq!(
        Pair(d, Arc::new(money(4))).to_redacted().json(),
        json!(["[REDACTED]", "[REDACTED]"])
    );
    let mut m = money(5);
    let borrowed = &mut m;
    assert_eq!(Redactable::to_redacted(&borrowed).text(), "[REDACTED]");
    type Batch = Vec<Result<[Box<Amount>; 1], Rc<Amount>>>;
    let data: Option<Batch> = Some(vec![Ok([Box::new(money(9))]), Err(Rc::new(money(6)))]);
    assert_eq!(
        data.to_redacted().json(),
        json!([{"Ok":["[REDACTED]"]},{"Err":"[REDACTED]"}])
    );
}

#[test]
fn sets_preserve_cardinality_after_concealment() {
    let set = BTreeSet::from([money(1), money(2)]);
    let hash = HashSet::from([money(1), money(2)]);
    for j in [set.to_redacted().json(), hash.to_redacted().json()] {
        assert_eq!(j, json!(["[REDACTED]", "[REDACTED]"]));
    }
}

#[test]
fn approved_map_keys_are_independent_of_value_policies() {
    let key = if cfg!(feature = "mask-map-keys") {
        "[REDACTED-KEY-0]"
    } else {
        "public"
    };
    #[derive(Serialize, Eq, PartialEq, Hash, redactable::NotSensitive)]
    struct Kind(&'static str);
    let map = HashMap::from([(Kind("public"), Some(money(4)))]);
    assert_eq!(map.to_redacted().json(), json!({key:"[REDACTED]"}));
    #[derive(Sensitive)]
    struct Group(BTreeMap<Label, Hidden<Vec<Trap>>>);
    assert_eq!(
        Group([(Label("public"), Hidden(vec![Trap]))].into())
            .to_redacted()
            .json(),
        json!({key:"[REDACTED]"})
    );
}

#[test]
fn missing_amount_and_borrowed_slice_keep_their_shapes() {
    assert_eq!(None::<Amount>.to_redacted().json(), Value::Null);
    let slice = &[money(2), money(5)][..];
    assert_eq!(
        slice.to_redacted().json(),
        json!(["[REDACTED]", "[REDACTED]"])
    );
}

#[test]
fn tree_and_alias_compile_without_clone_or_serialize() {
    type HiddenPolicy = Secret;
    #[derive(Sensitive)]
    struct Node<T: Redactable> {
        next: Option<Box<Self>>,
        child: T,
        #[sensitive(HiddenPolicy)]
        opaque: Trap,
    }
    let leaf = Node {
        next: None,
        child: money(1),
        opaque: Trap,
    };
    let tree = Node {
        next: Some(Box::new(leaf)),
        child: money(2),
        opaque: Trap,
    };
    let expected = json!({"next":{"next":null,"child":"[REDACTED]","opaque":"[REDACTED]"},"child":"[REDACTED]","opaque":"[REDACTED]"});
    assert_eq!(tree.to_redacted().json(), expected);
}

#[test]
fn producers_compose_through_owned_and_borrowed_slices() {
    let mut batch = vec![money(7)].into_boxed_slice();
    let expected = json!(["[REDACTED]"]);
    assert_eq!(batch.to_redacted().json(), expected);
    assert_eq!(Redactable::to_redacted(&batch.as_mut()).json(), expected);
    assert_eq!(Rc::<[Amount]>::from(batch).to_redacted().json(), expected);
    assert_eq!(
        Arc::<[Amount]>::from([money(8)]).to_redacted().json(),
        expected
    );
}

#[test]
fn standard_phantom_markers_do_not_require_a_producer_for_the_type_parameter() {
    use std::marker::PhantomData as Marker;

    #[derive(Sensitive)]
    struct Artifact<T: ?Sized> {
        #[not_sensitive]
        serial: u32,
        kind: Marker<T>,
    }
    let item = Artifact::<[Trap]> {
        serial: 7,
        kind: Marker,
    };
    assert_eq!(item.to_redacted().json(), json!({"serial":7, "kind":null}));
    assert_eq!(item.kind.to_redacted().text(), "null");
    assert!(format!("{item:?}").contains("\"kind\":null"));
}
