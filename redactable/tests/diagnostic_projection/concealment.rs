use super::fixtures::{Hidden, Label, Trap};
use redactable::{Redactable, Secret, Sensitive};
use serde::Serialize;
use serde_json::{json, to_value};
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Sensitive)]
struct ByItem<T>(Vec<Hidden<T>>);
#[derive(Sensitive)]
struct Nested(Vec<Vec<Hidden<u8>>>);

#[test]
fn secret_stops_at_its_field_and_typed_children_preserve_count() {
    fn check<T>(t: T) {
        let x = Hidden(t);
        assert_eq!(x.to_redacted().json(), json!("[REDACTED]"));
        assert_eq!(x.to_redacted().text(), "[REDACTED]");
        assert_eq!(x.redact_as_string(), "[REDACTED]");
        assert_eq!(format!("{x:?}"), r#"Hidden("[REDACTED]")"#);
        assert_eq!(Some(x).to_redacted().text(), "[REDACTED]");
    }
    macro_rules! cases {($($arg:expr),*)=>{$(check($arg);)*}}
    cases!(
        -1i8,
        -2i16,
        -3i32,
        -4i64,
        i128::MIN,
        -1isize,
        1u8,
        2u16,
        3u32,
        4u64,
        u128::MAX,
        6usize,
        42.75f32,
        f64::NAN,
        true,
        false,
        'A',
        "",
        String::from("anything"),
        std::borrow::Cow::Borrowed("test"),
        std::num::NonZeroU64::new(1).unwrap(),
        Trap,
        None::<Trap>,
        Some(Trap),
        Err::<Trap, _>(Trap),
        Ok::<_, Trap>(Trap),
        vec![1u8; 32],
        Vec::<u8>::new(),
        BTreeSet::from([5, 6]),
        BTreeMap::from([("private", Trap)]),
        HashMap::<Trap, u8>::new(),
        std::sync::Mutex::new(Trap),
        json!({"secret":123})
    );
    assert_eq!(
        ByItem(vec![Hidden(Trap), Hidden(Trap)])
            .to_redacted()
            .json(),
        json!(["[REDACTED]", "[REDACTED]"])
    );
    assert_eq!(
        ByItem(vec![Hidden(vec![1, 2]), Hidden(vec![])])
            .to_redacted()
            .json(),
        json!(["[REDACTED]", "[REDACTED]"])
    );
    assert_eq!(
        Nested(vec![vec![Hidden(1), Hidden(2)], vec![]])
            .to_redacted()
            .json(),
        json!([["[REDACTED]", "[REDACTED]"], []])
    );
    assert_eq!(ByItem::<Trap>(Vec::new()).to_redacted().json(), json!([]));
}

#[test]
fn composing_hidden_children_reveals_only_the_selected_layer() {
    #[derive(Sensitive)]
    struct Visible {
        optional: Option<Hidden<Vec<Trap>>>,
        outcome: Result<Hidden<Trap>, Hidden<Vec<Trap>>>,
    }
    let a = Visible {
        optional: Some(Hidden(vec![])),
        outcome: Err(Hidden(vec![Trap, Trap])),
    };
    let b = Visible {
        optional: None,
        outcome: Ok(Hidden(Trap)),
    };
    assert_eq!(
        a.to_redacted().json(),
        json!({"optional":"[REDACTED]","outcome":{"Err":"[REDACTED]"}})
    );
    assert_eq!(
        b.to_redacted().json(),
        json!({"optional":null,"outcome":{"Ok":"[REDACTED]"}})
    );
    assert_eq!(
        Hidden(a).to_redacted().json(),
        Hidden(b).to_redacted().json()
    );
}

#[test]
fn public_zero_and_false_stay_distinct_from_concealed_scalars() {
    #[derive(Sensitive)]
    struct Values {
        #[not_sensitive]
        count: u64,
        #[not_sensitive]
        paused: bool,
        #[sensitive(Secret)]
        amount: u64,
        #[sensitive(Secret)]
        approved: bool,
    }
    let v = Values {
        count: 0,
        paused: false,
        amount: 129900,
        approved: true,
    };
    assert_eq!(
        v.to_redacted().json(),
        json!({"count":0,"paused":false,"amount":"[REDACTED]","approved":"[REDACTED]"})
    );
}

#[test]
fn same_storage_and_element_type_set_the_traversal_boundary() {
    use redactable::SensitiveValue;
    type Balance = SensitiveValue<u64, Secret>;
    #[derive(Sensitive, Serialize)]
    struct Report {
        #[sensitive(Secret)]
        whole: Vec<u64>,
        per_item: Vec<Balance>,
        by_currency: BTreeMap<Label, Balance>,
    }
    let report = Report {
        whole: vec![10, 20],
        per_item: vec![Balance::from(10), Balance::from(20)],
        by_currency: BTreeMap::from([(Label("EUR"), Balance::from(10))]),
    };
    assert_eq!(
        to_value(&report).unwrap(),
        json!({"whole":[10,20],"per_item":[10,20],"by_currency":{"EUR":10}})
    );
    let key = if cfg!(feature = "mask-map-keys") {
        "[REDACTED-KEY-0]"
    } else {
        "EUR"
    };
    assert_eq!(
        report.to_redacted().json(),
        json!({
            "whole":"[REDACTED]","per_item":["[REDACTED]","[REDACTED]"],"by_currency":{key:"[REDACTED]"}
        })
    );
    assert_eq!(report.per_item[0].to_redacted().text(), "[REDACTED]");
    let raw = [10_u64, 20];
    let borrowed: Vec<_> = raw.iter().map(SensitiveValue::<_, Secret>::from).collect();
    assert_eq!(
        borrowed.to_redacted().json(),
        report.per_item.to_redacted().json()
    );
}
