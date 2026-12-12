use redactable::{Redactable, slog::SlogRedactedExt};
use slog::{Level, Record, RecordStatic, Value as SlogValue};
use std::{
    collections::{BTreeMap, HashMap},
    sync::atomic::{AtomicUsize, Ordering},
};

static RAW_SERIALIZATIONS: AtomicUsize = AtomicUsize::new(0);
static RAW_CLONES: AtomicUsize = AtomicUsize::new(0);
static RAW_DEBUGS: AtomicUsize = AtomicUsize::new(0);
static RAW_DISPLAYS: AtomicUsize = AtomicUsize::new(0);
static RAW_REDACTIONS: AtomicUsize = AtomicUsize::new(0);
static COMPACT_KEY_DEBUGS: AtomicUsize = AtomicUsize::new(0);
static ALTERNATE_KEY_DEBUGS: AtomicUsize = AtomicUsize::new(0);

mod explicit_recursion;

mod generic_policy;
mod key_formatting;

mod nodes;
mod non_clone;
mod observed;
mod public_api_boundary;
mod qualified;
mod qualified_nodes;
mod qualified_recursion;
mod qualified_same_name;
mod recursion_complements;

use key_formatting::{AlternateMap, CompactMap, FlagKey};
use non_clone::{NonCloneBuildHasher, NonCloneKey, NonCloneMap};
use observed::*;
fn main() {
    nodes::exercise();
    qualified_nodes::exercise();
    key_formatting::exercise();
    non_clone::exercise();
    generic_policy::exercise();
    explicit_recursion::exercise();
    qualified_recursion::exercise();
    qualified_same_name::exercise();
    recursion_complements::exercise();
    public_api_boundary::exercise();
    let mut records = HashMap::with_hasher(NonCloneBuildHasher);
    records.insert(NonCloneKey("private-key"), String::from("private-value"));
    let opaque = NonCloneMap { records };
    assert_eq!(opaque.to_redacted().text(), r#""[REDACTED]""#);
    let records = || BTreeMap::from([(FlagKey, String::from("private-value"))]);
    assert_eq!(
        CompactMap { records: records() }.to_redacted().text(),
        r#""[REDACTED]""#
    );
    assert_eq!(
        AlternateMap { records: records() }.to_redacted().text(),
        r#""[REDACTED]""#
    );
    assert_eq!(COMPACT_KEY_DEBUGS.load(Ordering::SeqCst), 0);
    assert_eq!(ALTERNATE_KEY_DEBUGS.load(Ordering::SeqCst), 0);
    let event = ObservedEvent {
        value: Observed(String::from("raw-canary")),
    };
    static RECORD_STATIC: RecordStatic<'static> = slog::record_static!(Level::Info, "msg");
    let args = format_args!("msg");
    let record = Record::new(&RECORD_STATIC, &args, slog::b!());
    SlogValue::serialize(&event, &record, "event", &mut CapturingSerializer).unwrap();
    assert_eq!(event.to_redacted().json()["value"], "[REDACTED]");
    assert_eq!(event.slog_redacted_json().json()["value"], "[REDACTED]");
    assert!(!format!("{event:?}").contains("raw-canary"));
    assert_eq!(
        (
            RAW_CLONES.load(Ordering::SeqCst),
            RAW_DEBUGS.load(Ordering::SeqCst),
            RAW_DISPLAYS.load(Ordering::SeqCst),
            RAW_REDACTIONS.load(Ordering::SeqCst),
            RAW_SERIALIZATIONS.load(Ordering::SeqCst),
        ),
        (0, 0, 0, 0, 0)
    );
}
