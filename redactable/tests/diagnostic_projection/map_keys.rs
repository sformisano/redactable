use super::fixtures::{Amount, Label, expected, money, payment};
use redactable::{Redactable, RedactedValue, Secret, Sensitive};
use serde::{Serialize, Serializer};
use serde_json::{Value, json};
use std::collections::BTreeMap;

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
#[cfg(feature = "slog")]
fn mixed_saved_outputs_keep_typed_labels_without_trusting_map_keys() {
    use redactable::{BypassDisplayRedaction, RedactedList, SlogRedactedExt};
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
    assert_eq!(
        serde_json::to_value(&original).unwrap(),
        json!({"data":{"raw-key":5}})
    );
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
fn masking_keeps_producer_key_validation() {
    #[derive(Eq, PartialEq, Ord, PartialOrd)]
    enum InvalidKey {
        Failing,
        NonScalar,
    }

    impl redactable::PublicMapKey for InvalidKey {}
    impl Serialize for InvalidKey {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            match self {
                Self::Failing => Err(serde::ser::Error::custom("synthetic key error")),
                Self::NonScalar => [1_u8, 2].serialize(serializer),
            }
        }
    }

    #[derive(Sensitive)]
    struct Report {
        #[not_sensitive]
        attempt: u32,
        entries: BTreeMap<InvalidKey, Amount>,
    }

    #[derive(redactable::SensitiveDisplay)]
    #[error("entries: {0}")]
    struct Summary<T: Redactable>(T);

    for key in [InvalidKey::Failing, InvalidKey::NonScalar] {
        let report = Report {
            attempt: 9,
            entries: BTreeMap::from([(key, money(1))]),
        };
        assert_eq!(report.redact_as_json(), json!("[REDACTED]"));
        assert_eq!(report.redact_as_string(), "[REDACTED]");
        assert_eq!(report.to_redacted().json(), json!("[REDACTED]"));
        assert_eq!(Summary(&report.entries).redact_as_string(), "[REDACTED]");
    }
}
