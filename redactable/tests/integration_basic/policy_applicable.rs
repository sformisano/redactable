use redactable::{Redactable, Secret, Sensitive};
use std::collections::HashMap;

#[test]
fn applies_policy_to_option_vec() {
    #[derive(Clone, Sensitive, serde::Serialize)]
    struct NestedWrappers {
        #[sensitive(Secret)]
        addresses: Option<Vec<String>>,
    }

    let n = NestedWrappers {
        addresses: Some(vec!["123 Main St".into(), "456 Oak Ave".into()]),
    };
    let redacted = n.redact();

    let addrs = redacted.addresses.unwrap();
    assert_eq!(addrs[0], "[REDACTED]");
    assert_eq!(addrs[1], "[REDACTED]");
}

#[test]
fn applies_policy_to_vec_option() {
    #[derive(Clone, Sensitive, serde::Serialize)]
    struct NestedWrappers {
        #[sensitive(Secret)]
        values: Vec<Option<String>>,
    }

    let n = NestedWrappers {
        values: vec![Some("secret1".into()), None, Some("secret2".into())],
    };
    let redacted = n.redact();

    assert_eq!(redacted.values[0], Some("[REDACTED]".into()));
    assert_eq!(redacted.values[1], None);
    assert_eq!(redacted.values[2], Some("[REDACTED]".into()));
}

#[test]
fn applies_policy_to_deeply_nested_containers() {
    #[derive(Clone, Sensitive, serde::Serialize)]
    struct DeepNest {
        #[sensitive(Secret)]
        values: Option<Vec<Option<String>>>,
    }

    let n = DeepNest {
        values: Some(vec![Some("secret".into()), None]),
    };
    let redacted = n.redact();

    let values = redacted.values.unwrap();
    assert_eq!(values[0], Some("[REDACTED]".into()));
    assert_eq!(values[1], None);
}

#[test]
fn applies_policy_to_hashmap_vec() {
    #[derive(Clone, Sensitive, serde::Serialize)]
    struct MapWithVec {
        #[sensitive(Secret)]
        data: HashMap<String, Vec<String>>,
    }

    let mut data = HashMap::new();
    data.insert("secrets".into(), vec!["secret1".into(), "secret2".into()]);

    let n = MapWithVec { data };
    let redacted = n.redact();

    assert_eq!(
        redacted.data.get("secrets"),
        Some(&vec!["[REDACTED]".to_string(), "[REDACTED]".to_string()])
    );
}

#[test]
fn secret_scalar_containers_preserve_variants_keys_and_sequence_length() {
    use redactable::{ToRedacted, apply_policy, apply_policy_ref};
    use serde_json::{json, to_value};
    use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

    #[derive(Clone, Sensitive, serde::Serialize)]
    struct Credentials {
        #[sensitive(Secret)]
        codes: HashMap<String, Option<Vec<[u8; 2]>>>,
        #[sensitive(Secret)]
        choices: BTreeMap<u8, Result<HashSet<char>, BTreeSet<i32>>>,
    }

    let source = Credentials {
        codes: HashMap::from([("service".into(), Some(vec![[41, 42], [43, 44]]))]),
        choices: BTreeMap::from([
            (1, Ok(HashSet::from(['a', 'b']))),
            (2, Err(BTreeSet::from([-7, 42]))),
        ]),
    };
    let masked = source.clone().redact();
    assert_eq!(masked.codes["service"], Some(vec![[0, 0]; 2]));
    assert_eq!(masked.choices[&1], Ok(HashSet::from(['*'])));
    assert_eq!(masked.choices[&2], Err(BTreeSet::from([0])));
    assert_eq!(
        apply_policy_ref::<Secret, _>(&source.choices),
        masked.choices
    );
    assert_eq!(apply_policy_ref::<Secret, _>(&source.codes), masked.codes);
    assert_eq!(
        to_value(&source).unwrap()["codes"]["service"],
        json!([[41, 42], [43, 44]])
    );

    let view = source.to_redacted().json();
    let code_key = if cfg!(feature = "mask-map-keys") {
        "[REDACTED-KEY-0]"
    } else {
        "service"
    };
    assert_eq!(view["codes"][code_key], json!([[0, 0], [0, 0]]));

    let input = VecDeque::from([None, Some(vec![]), Some(vec![true, false])]);
    let expected = VecDeque::from([None, Some(vec![]), Some(vec![false, false])]);
    assert_eq!(apply_policy_ref::<Secret, _>(&input), expected);
    assert_eq!(apply_policy::<Secret, _>(input), expected);
}

#[test]
fn scalar_policy_templates_and_wrappers_borrow_the_source() {
    use redactable::{
        RedactableWithFormatter, SensitiveDisplay, ToRedacted, apply_policy, apply_policy_ref,
    };
    use std::{
        cell::{Cell, RefCell},
        collections::BTreeSet,
        rc::Rc,
        sync::Arc,
    };

    #[derive(SensitiveDisplay)]
    #[error("{data} | {data:?}")]
    struct Message {
        #[sensitive(Secret)]
        data: HashMap<String, BTreeSet<u16>>,
    }
    let message = Message {
        data: HashMap::from([("public".into(), BTreeSet::from([12, 34]))]),
    };
    let expected = r#"{"public": {0}} | {"public": {0}}"#;
    assert_eq!(message.redacted_display().to_string(), expected);
    assert_eq!(format!("{message:?}"), expected);
    assert_eq!(message.to_redacted().text(), expected);
    assert_eq!(message.data["public"].len(), 2);

    #[derive(SensitiveDisplay)]
    #[error("{number} | {number:?}")]
    struct Shared {
        #[sensitive(Secret)]
        number: Rc<RefCell<Box<f64>>>,
    }
    let shared = Shared {
        number: Rc::new(RefCell::new(Box::new(2.5))),
    };
    let guard = shared.number.borrow_mut();
    assert_eq!(
        shared.redacted_display().to_string(),
        "<borrowed> | <borrowed>"
    );
    drop(guard);
    assert_eq!(
        **apply_policy_ref::<Secret, _>(&shared.number).borrow(),
        0.0
    );
    assert_eq!(
        **apply_policy::<Secret, _>(shared.number.clone()).borrow(),
        0.0
    );
    assert_eq!(**shared.number.borrow(), 2.5);
    let flag = Cell::new(true);
    assert!(!apply_policy_ref::<Secret, _>(&flag).get());
    assert!(!apply_policy::<Secret, _>(flag.clone()).get());
    assert!(flag.get());
    let token = Arc::new(42_u128);
    assert_eq!(*apply_policy::<Secret, _>(token.clone()), 0);
    assert_eq!(*token, 42);
}
