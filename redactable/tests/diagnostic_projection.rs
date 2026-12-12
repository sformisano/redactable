#![cfg(feature = "redaction")]
use redactable::BypassDisplayRedaction;
use redactable::RedactedValue;
use redactable::{Email, Redactable, Secret, Sensitive};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{Value, json, to_value};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fmt,
    rc::Rc,
    sync::Arc,
};

#[derive(Serialize, Eq, PartialEq, Ord, PartialOrd, redactable::NotSensitive)]
struct Label(&'static str);
mod money {
    use super::*;
    #[derive(Serialize, Sensitive, Deserialize, Eq, PartialEq, Ord, PartialOrd, Hash)]
    #[serde(try_from = "u64")]
    pub struct PositiveAmountMinor(#[sensitive(Secret)] u64);
    impl TryFrom<u64> for PositiveAmountMinor {
        type Error = &'static str;
        fn try_from(value: u64) -> Result<Self, Self::Error> {
            if value == 0 {
                return Err("zero");
            }
            Ok(Self(value))
        }
    }
    impl PositiveAmountMinor {
        pub fn get(&self) -> u64 {
            self.0
        }
    }
    impl Drop for PositiveAmountMinor {
        fn drop(&mut self) {
            assert_ne!(self.0, 0, "invalid amount constructed")
        }
    }
}
use money::PositiveAmountMinor as Amount;
fn money(n: u64) -> Amount {
    Amount::try_from(n).unwrap()
}
#[derive(Serialize, Sensitive)]
struct EmailAddress(#[sensitive(Email)] String);

#[derive(Debug, Serialize)]
struct Reference(&'static str);
impl fmt::Display for Reference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl Redactable for Reference {
    fn to_redacted(&self) -> RedactedValue {
        BypassDisplayRedaction("issued").to_redacted()
    }
}
#[derive(Serialize, Sensitive)]
struct PaymentReceived {
    amount: Amount,
    email: EmailAddress,
    reference: Reference,
    #[not_sensitive]
    attempt_count: u32,
    #[not_sensitive]
    active: bool,
}
fn payment() -> PaymentReceived {
    PaymentReceived {
        amount: money(129900),
        email: EmailAddress("alice@example.com".into()),
        reference: Reference("raw-reference"),
        attempt_count: 3,
        active: true,
    }
}
fn expected() -> Value {
    let msg = "message";
    json!({"amount":"[REDACTED]","email":"al***@example.com","reference":{msg:"issued"},"attempt_count":3,"active":true})
}
#[derive(Serialize, Sensitive)]
enum Event<T: Redactable> {
    Received(T),
    Empty,
    Named {
        payload: T,
        #[not_sensitive]
        version: u32,
    },
    Pair(T, T),
}
#[test]
fn json_is_traversable_through_records_arrays_and_erased_children() {
    #[derive(Sensitive)]
    struct Batch {
        events: Vec<Option<Event<Box<dyn Redactable>>>>,
    }
    let batch = Batch {
        events: vec![Some(Event::Received(Box::new(payment()))), None],
    };
    let source: &dyn Redactable = &batch;
    let document: Value = source.redact_as_json();
    let received = &document["events"][0]["Received"];
    assert_eq!(received["reference"]["message"], "issued");
    assert_eq!(received["attempt_count"].as_u64(), Some(3));
    assert_eq!(received["active"].as_bool(), Some(true));
    assert_eq!(received["amount"], "[REDACTED]");
    assert_eq!(
        document,
        json!({"events": [{"Received": expected()}, null]})
    );
    let text: String = source.redact_as_string();
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), document);
    let saved = source.to_redacted();
    assert_eq!(saved.redact_as_json(), document);
    assert_eq!(to_value(&saved).unwrap(), document);
}

#[test]
fn direct_outputs_select_only_the_requested_dual_channel() {
    use std::cell::Cell;

    struct Attempt {
        displays: Cell<usize>,
        serializations: Cell<usize>,
    }

    impl Serialize for Attempt {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            self.serializations.set(self.serializations.get() + 1);
            serializer.serialize_u32(3)
        }
    }

    impl fmt::Display for Attempt {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.displays.set(self.displays.get() + 1);
            f.write_str("3")
        }
    }

    #[derive(redactable::SensitiveDual)]
    #[error("attempt {attempt}")]
    struct Retry {
        #[not_sensitive]
        attempt: Attempt,
        #[sensitive(Secret)]
        token: String,
    }

    let retry = Retry {
        attempt: Attempt {
            displays: Cell::new(0),
            serializations: Cell::new(0),
        },
        token: "private".into(),
    };
    let view: &dyn Redactable = &retry;
    assert_eq!(
        Some(view).redact_as_json(),
        json!({"attempt": 3, "token": "[REDACTED]"})
    );
    assert_eq!(retry.attempt.displays.get(), 0);
    assert_eq!(view.redact_as_string(), "attempt 3");
    assert_eq!(retry.attempt.displays.get(), 1);
    assert_eq!(retry.attempt.serializations.get(), 1);
}

#[test]
fn checked_payment_keeps_business_wire_separate() {
    let p = payment();
    assert_eq!(p.amount.redact_as_string(), "[REDACTED]");
    assert_eq!(p.amount.redact_as_json(), json!("[REDACTED]"));
    assert!(serde_json::from_str::<Amount>("0").is_err());
    assert!(serde_json::from_value::<Amount>(p.amount.redact_as_json()).is_err());
    assert_eq!(
        serde_json::from_str::<Amount>("129900").unwrap().get(),
        129900
    );
    let raw = to_value(&p).unwrap();
    assert_eq!(
        raw,
        json!({"amount":129900,"email":"alice@example.com","reference":"raw-reference","attempt_count":3,"active":true})
    );
    assert_eq!(p.reference.to_string(), "raw-reference");
    assert!(format!("{:?}", p.reference).contains("raw-reference"));
    let out = p.to_redacted();
    assert_eq!(out.json(), expected());
    assert_eq!(
        serde_json::from_str::<Value>(&out.text()).unwrap(),
        expected()
    );
    assert_eq!(
        serde_json::from_str::<Value>(&p.redact_as_string()).unwrap(),
        expected()
    );
    assert_eq!(to_value(&p).unwrap(), raw);
    assert_eq!(p.amount.get(), 129900);
    let detail = format!("{p:?}");
    assert!(detail.starts_with("PaymentReceived("));
    assert!(detail.contains(r#""attempt_count":3"#));
    assert_eq!(detail.matches("[REDACTED]").count(), 3);
    for hidden in ["129900", "raw-reference", "issued", "example.com", "al***"] {
        assert!(!detail.contains(hidden));
    }
    let e = Event::Received(p);
    assert_eq!(e.to_redacted().json(), json!({"Received":expected()}));
    assert_eq!(to_value(e).unwrap(), json!({"Received":raw}));
    assert_eq!(Event::Empty::<Amount>.to_redacted().json(), "Empty");
    assert_eq!(
        Event::Named {
            payload: money(4),
            version: 1
        }
        .to_redacted()
        .json(),
        json!({"Named":{"payload":"[REDACTED]","version":1}})
    );
    assert_eq!(
        Event::Pair(money(3), money(4)).to_redacted().json(),
        json!({"Pair":["[REDACTED]","[REDACTED]"]})
    );
}
#[derive(Sensitive)]
struct Hidden<T>(#[sensitive(Secret)] T);
#[derive(Sensitive)]
struct ByItem<T>(Vec<Hidden<T>>);
#[derive(Sensitive)]
struct Nested(Vec<Vec<Hidden<u8>>>);
struct Trap;
impl fmt::Debug for Trap {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        panic!("debug")
    }
}
impl fmt::Display for Trap {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        panic!("display")
    }
}
impl Serialize for Trap {
    fn serialize<S: Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
        panic!("serde")
    }
}
impl Redactable for Trap {
    fn to_redacted(&self) -> RedactedValue {
        panic!("producer")
    }
}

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
#[derive(Sensitive)]
struct Pair<A: Redactable, B: Redactable>(A, B);
#[derive(Sensitive)]
struct LegacyAmount(#[sensitive(Secret)] u64);
#[derive(Sensitive)]
struct Retained<T: Redactable> {
    amount: T,
}
#[test]
fn history_and_containers() {
    assert_eq!(
        Retained {
            amount: LegacyAmount(0)
        }
        .to_redacted()
        .json(),
        Retained { amount: money(7) }.to_redacted().json()
    );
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
    let set = BTreeSet::from([money(1), money(2)]);
    let hash = HashSet::from([money(1), money(2)]);
    for j in [set.to_redacted().json(), hash.to_redacted().json()] {
        assert_eq!(j, json!(["[REDACTED]", "[REDACTED]"]));
    }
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
    assert_eq!(None::<Amount>.to_redacted().json(), Value::Null);
    let slice = &[money(2), money(5)][..];
    assert_eq!(
        slice.to_redacted().json(),
        json!(["[REDACTED]", "[REDACTED]"])
    );
}
#[derive(Sensitive)]
struct CustomWire {
    #[sensitive(Secret)]
    token: String,
    #[not_sensitive]
    attempts: u32,
}
impl Serialize for CustomWire {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.token)
    }
}
#[test]
fn never_calls_outer_wire_serializer() {
    let x = CustomWire {
        token: "raw-token".into(),
        attempts: 5,
    };
    assert_eq!(to_value(&x).unwrap(), "raw-token");
    assert_eq!(
        x.to_redacted().json(),
        json!({"token":"[REDACTED]","attempts":5})
    );
}

#[test]
fn raw_json_key_masking_and_marker_collision() {
    #[derive(Sensitive)]
    struct Entry {
        #[not_sensitive]
        body: Box<serde_json::value::RawValue>,
        #[not_sensitive]
        literal: String,
        #[sensitive(Secret)]
        secret: u64,
    }
    let v = Entry {
        body: serde_json::from_str(r#"[{"actual-key":1}]"#).unwrap(),
        literal: "[REDACTED]".into(),
        secret: 2,
    };
    let key = if cfg!(feature = "mask-map-keys") {
        "[REDACTED-KEY-0]"
    } else {
        "actual-key"
    };
    let j = v.to_redacted().json();
    assert_eq!(
        j,
        json!({"body":[{key:1}],"literal":"[REDACTED]","secret":"[REDACTED]"})
    );
    assert_eq!(j["literal"], j["secret"]);
}

#[test]
fn failures_discard_partial_output() {
    #[derive(redactable::NotSensitive)]
    struct Bad;
    impl Serialize for Bad {
        fn serialize<S: Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("raw-error"))
        }
    }
    impl fmt::Display for Bad {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("partial-canary")?;
            Err(fmt::Error)
        }
    }
    #[derive(Sensitive)]
    struct Record {
        #[not_sensitive]
        first: &'static str,
        #[not_sensitive]
        bad: Bad,
    }
    let x = Record {
        first: "public",
        bad: Bad,
    };
    assert_eq!(x.to_redacted().json(), json!("[REDACTED]"));
    assert_eq!(x.to_redacted().text(), "[REDACTED]");
    assert_eq!(x.redact_as_json(), json!("[REDACTED]"));
    assert_eq!(x.redact_as_string(), "[REDACTED]");
    assert_eq!(format!("{x:?}"), "[REDACTED]");
    for output in [
        Bad.to_redacted(),
        redactable::BypassJsonRedaction(&Bad).to_redacted(),
    ] {
        assert_eq!(output.text(), "[REDACTED]");
        assert_eq!(output.json(), json!("[REDACTED]"));
    }
    assert_eq!(
        redactable::BypassDisplayRedaction(Bad).to_redacted().text(),
        "[REDACTED]"
    );
    {
        let mut bytes = vec![];
        redactable::__private::projection::buffered(&x, &mut bytes);
        assert_eq!(bytes, br#""[REDACTED]""#);
    }
}
#[test]
#[cfg(feature = "log")]
fn checked_log_receives_both_views() {
    use log::{LevelFilter, Log, Metadata, Record};
    use std::sync::Mutex;
    struct Capture(Mutex<Option<(Value, String)>>);
    impl Log for Capture {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn log(&self, record: &Record<'_>) {
            let j = serde_json::to_value(record.key_values().get("event".into()).unwrap()).unwrap();
            *self.0.lock().unwrap() = Some((j, record.args().to_string()));
        }
        fn flush(&self) {}
    }
    static LOG: Capture = Capture(Mutex::new(None));
    log::set_logger(&LOG).unwrap();
    log::set_max_level(LevelFilter::Info);
    let p = payment();
    let event = &p;
    let amount = &p.amount;
    redactable::info!(event; "received {}",amount);
    assert_eq!(
        *LOG.0.lock().unwrap(),
        Some((expected(), "received [REDACTED]".to_string()))
    );
}
#[test]
fn masking_keeps_protected_subtrees_and_hides_public_object_keys() {
    #[derive(Sensitive)]
    struct Container {
        saved: RedactedValue,
        opaque: RedactedValue,
        by_label: BTreeMap<Label, Amount>,
    }
    let raw = json!({"[REDACTED-KEY-7]":[{"actual-key":1}]});
    let opaque = redactable::BypassJsonRedaction(&raw).to_redacted();
    assert_eq!(
        opaque.json(),
        if cfg!(feature = "mask-map-keys") {
            json!({"[REDACTED-KEY-0]":[{"[REDACTED-KEY-0]":1}]})
        } else {
            raw.clone()
        }
    );
    let value = Container {
        saved: payment().to_redacted(),
        opaque,
        by_label: [(Label("public"), money(2))].into(),
    };
    let selected = if cfg!(feature = "mask-map-keys") {
        json!({"[REDACTED-KEY-0]":[{"[REDACTED-KEY-0]":1}]})
    } else {
        raw
    };
    let label = if cfg!(feature = "mask-map-keys") {
        "[REDACTED-KEY-0]"
    } else {
        "public"
    };
    let wanted = json!({"saved":expected(),"opaque":selected,"by_label":{label:"[REDACTED]"}});
    assert_eq!(value.to_redacted().json(), wanted);
    let mut buffer = vec![];
    redactable::__private::projection::buffered(&value, &mut buffer);
    assert_eq!(serde_json::from_slice::<Value>(&buffer).unwrap(), wanted);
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
fn erased_and_public_snapshots_inside_transparent_types_keep_the_key_rule() {
    #[derive(Sensitive)]
    struct Identity<T: Redactable>(T);
    let json = json!({"canary":true});
    let raw = redactable::BypassJsonRedaction(&json).to_redacted();
    let erased: &dyn Redactable = &raw;
    let wanted = if cfg!(feature = "mask-map-keys") {
        json!({"[REDACTED-KEY-0]":true})
    } else {
        json.clone()
    };
    assert_eq!(Identity(erased).to_redacted().json(), wanted);
    assert_eq!(vec![raw].to_redacted().json(), json!([wanted]));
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

#[test]
#[cfg(feature = "slog")]
fn mixed_saved_outputs_keep_typed_labels_without_trusting_map_keys() {
    use redactable::{RedactedList, SlogRedactedExt};
    #[derive(Serialize, redactable::NotSensitive)]
    struct PublicRecord {
        data: BTreeMap<String, u32>,
    }
    let original = PublicRecord {
        data: BTreeMap::from([("raw-key".into(), 5)]),
    };
    let public = original.to_redacted();
    let raw = json!({"message":{"[REDACTED-KEY-7]":4}});
    let declared = redactable::BypassJsonRedaction(&raw).to_redacted();
    let fields = [
        public,
        declared,
        payment().to_redacted(),
        BypassDisplayRedaction("text").to_redacted(),
    ];
    let list = RedactedList::new(&fields, std::num::NonZeroUsize::new(4).unwrap());
    let saved = list.slog_redacted_json();
    let out: &dyn Redactable = &saved;
    let items = if cfg!(feature = "mask-map-keys") {
        json!([{"data":{"[REDACTED-KEY-0]":5}}, {"[REDACTED-KEY-0]":{"[REDACTED-KEY-0]":4}}, expected(),{"message":"text"}])
    } else {
        json!([{"data":{"raw-key":5}},raw,expected(),{"message":"text"}])
    };
    assert_eq!(
        out.to_redacted_cow().json(),
        json!({"items":items,"omitted":0})
    );
    assert_eq!(fields.to_redacted().json(), items);
    assert_eq!(to_value(&original).unwrap(), json!({"data":{"raw-key":5}}));
}

#[test]
fn collisions_cannot_silently_drop_entries_or_publish_partial_data() {
    #[derive(redactable::NotSensitive, Ord, PartialOrd, Eq, PartialEq)]
    struct Colliding(u32);
    impl Serialize for Colliding {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_str("one")
        }
    }
    #[derive(Sensitive)]
    struct Map {
        labels: BTreeMap<Colliding, Amount>,
    }
    let m = Map {
        labels: BTreeMap::from([(Colliding(1), money(1)), (Colliding(2), money(2))]),
    };
    let expected = if cfg!(feature = "mask-map-keys") {
        json!({"labels":{"[REDACTED-KEY-0]":"[REDACTED]","[REDACTED-KEY-1]":"[REDACTED]"}})
    } else {
        json!("[REDACTED]")
    };
    assert_eq!(m.to_redacted().json(), expected);
    let mut buf = vec![];
    redactable::__private::projection::buffered(&m, &mut buf);
    assert_eq!(serde_json::from_slice::<Value>(&buf).unwrap(), expected);
}

#[test]
fn one_leaf_policy_supplies_text_and_structured_output() {
    use redactable::RedactionPolicy as Policy;
    use std::borrow::Cow;
    struct FirstPart;
    impl Policy<String> for FirstPart {
        fn redact(value: &String) -> Cow<'_, str> {
            Cow::Borrowed(value.split_once('/').map_or("[REDACTED]", |(kind, _)| kind))
        }
    }
    #[derive(Sensitive)]
    struct Kind(#[sensitive(FirstPart)] String);
    let kind = Kind("invoice/1234".into());
    assert_eq!(kind.to_redacted().json(), json!("invoice"));
    assert_eq!(kind.redact_as_string(), "invoice");
    assert_eq!(
        EmailAddress("alice@example.com".into())
            .to_redacted()
            .text(),
        "al***@example.com"
    );
    assert_eq!(Hidden(Trap).redact_as_string(), "[REDACTED]");
}

#[test]
fn public_shapes_match_between_writers_and_snapshots() {
    #[derive(Sensitive)]
    struct Public<T: Serialize>(#[not_sensitive] T);
    let public = Public(u128::MAX);
    let mut buffer = Vec::new();
    redactable::__private::projection::buffered(&public, &mut buffer);
    assert_eq!(
        std::str::from_utf8(&buffer).unwrap(),
        public.to_redacted().json().to_string()
    );
    let literal = Public("[REDACTED]");
    assert_eq!(literal.to_redacted().text(), r#""[REDACTED]""#);
    assert_eq!(Hidden(Trap).to_redacted().text(), "[REDACTED]");
}

#[test]
fn debug_keeps_typed_context_and_never_asks_an_unknown_child_for_output() {
    #[derive(Serialize, redactable::NotSensitive)]
    struct DeliveryId(&'static str);
    impl fmt::Debug for DeliveryId {
        fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
            panic!("raw public debug")
        }
    }
    struct Unusable;
    impl redactable::RedactionPolicy<u32> for Unusable {
        fn redact(_: &u32) -> std::borrow::Cow<'_, str> {
            panic!("partial policy executed")
        }
    }
    #[derive(Sensitive)]
    struct Delivery<'a> {
        id: DeliveryId,
        details: Option<Vec<PaymentReceived>>,
        map: BTreeMap<Label, EmailAddress>,
        #[sensitive(Unusable)]
        partial: u32,
        manual: Trap,
        erased: &'a dyn Redactable,
        saved: RedactedValue,
        wrapper: redactable::SensitiveValue<String, Email>,
    }
    let event = Event::Received(Delivery {
        id: DeliveryId("public-id"),
        details: Some(vec![payment()]),
        map: [(Label("maplabel"), EmailAddress("alice@example.com".into()))].into(),
        partial: 1234,
        manual: Trap,
        erased: &Trap,
        saved: BypassDisplayRedaction("saved-text").to_redacted(),
        wrapper: redactable::SensitiveValue::from(String::from("alice@example.com")),
    });
    let text = format!("{event:?}");
    assert!(text.contains("Received"));
    assert!(text.contains("public-id"));
    assert!(text.contains(r#""attempt_count":3"#));
    assert_eq!(text.contains("maplabel"), !cfg!(feature = "mask-map-keys"));
    assert_eq!(
        text.contains("[REDACTED-KEY-0]"),
        cfg!(feature = "mask-map-keys")
    );
    for hidden in [
        "al***",
        "129900",
        "example.com",
        "1234",
        "issued",
        "raw-reference",
        "saved-text",
    ] {
        assert!(!text.contains(hidden));
    }
}

#[test]
fn acme_optional_reference_and_partial_lists_preserve_selected_output() {
    use redactable::{Pii, SensitiveValue};
    #[derive(Sensitive, Serialize)]
    struct RequestReference(#[sensitive(Pii)] String);
    #[derive(Sensitive, Serialize)]
    struct Request {
        request_reference: Option<RequestReference>,
    }
    let empty = Request {
        request_reference: None,
    };
    assert_eq!(
        empty.to_redacted().json(),
        json!({"request_reference":null})
    );
    let full = Request {
        request_reference: Some(RequestReference("order-89".into())),
    };
    assert_eq!(
        full.to_redacted().json(),
        json!({"request_reference":"******89"})
    );
    assert_eq!(
        to_value(&full).unwrap(),
        json!({"request_reference":"order-89"})
    );
    assert!(!format!("{full:?}").contains("89"));
    let addresses: Vec<SensitiveValue<String, Email>> = ["alice@example.com", "al@example.com"]
        .into_iter()
        .map(|s| SensitiveValue::from(s.to_owned()))
        .collect();
    assert_eq!(
        addresses.to_redacted().json(),
        json!(["al***@example.com", "**@example.com"])
    );
    assert_eq!(
        to_value(&addresses).unwrap(),
        json!(["alice@example.com", "al@example.com"])
    );
    assert_eq!(
        Some(EmailAddress("alice@example.com".into()))
            .to_redacted()
            .text(),
        "al***@example.com"
    );
    assert_eq!(None::<EmailAddress>.to_redacted().json(), Value::Null);
}

#[test]
fn standalone_wrapper_debug_and_pointer_fallbacks() {
    use redactable::SensitiveValue;
    let email = SensitiveValue::<String, Email>::from("alice@example.com".to_owned());
    assert_eq!(format!("{email:?}"), r#"SensitiveValue("[REDACTED]")"#);
    assert_eq!(email.to_redacted().text(), "al***@example.com");
    #[derive(Sensitive)]
    struct Ref<'a> {
        borrowed: &'a PaymentReceived,
        boxed: Box<dyn Redactable>,
    }
    let p = payment();
    let holder = Ref {
        borrowed: &p,
        boxed: Box::new(payment()),
    };
    let text = format!("{holder:?}");
    assert_eq!(
        text,
        r#"Ref({"borrowed":"[REDACTED]","boxed":"[REDACTED]"})"#
    );
    assert_eq!(
        holder.to_redacted().json(),
        json!({"borrowed":expected(),"boxed":expected()})
    );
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
fn serde_input_controls_preserve_diagnostic_selection() {
    #[derive(serde::Deserialize, Sensitive)]
    #[serde(deny_unknown_fields)]
    struct Request {
        #[serde(alias = "tries", default)]
        #[not_sensitive]
        count: u32,
        #[sensitive(Secret)]
        credential: String,
    }

    let request = serde_json::from_str::<Request>(r#"{"tries":2,"credential":"private"}"#).unwrap();
    assert_eq!(
        request.to_redacted().json(),
        json!({"count":2,"credential":"[REDACTED]"})
    );
    assert_eq!(request.credential, "private");
}

#[cfg(feature = "extras")]
#[test]
fn public_foreign_scalars_use_their_approved_wire_serializers() {
    #[derive(Sensitive, Serialize)]
    struct Audit {
        #[not_sensitive]
        event_id: uuid::Uuid,
        #[not_sensitive]
        created: chrono::DateTime<chrono::Utc>,
        #[not_sensitive]
        updated: time::OffsetDateTime,
    }

    let audit = Audit {
        event_id: uuid::Uuid::nil(),
        created: chrono::DateTime::UNIX_EPOCH,
        updated: time::OffsetDateTime::UNIX_EPOCH,
    };
    assert_eq!(
        audit.to_redacted().json(),
        serde_json::to_value(&audit).unwrap()
    );
}

#[cfg(feature = "ip-address")]
#[test]
fn typed_ip_aliases_and_qualified_policies_compose_through_a_list() {
    type Peer = std::net::SocketAddr;
    #[derive(Sensitive)]
    struct Socket(#[sensitive(redactable::IpAddress)] Peer);

    let sockets = [Socket("[::ffff:192.0.2.19]:443".parse().unwrap())];
    assert_eq!(
        sockets.to_redacted().json(),
        json!(["[::ffff:0.0.0.19]:443"])
    );
    assert!(!format!("{sockets:?}").contains("443"));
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
