#![cfg(feature = "redaction")]
use redactable::{Email, Redactable, Sensitive, SensitiveValue};
use serde::Serialize;
use serde_json::{json, to_value};
use std::collections::{BTreeSet, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};

#[derive(Sensitive, Serialize, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Contact {
    email: SensitiveValue<String, Email>,
}
fn contact(s: &str) -> Contact {
    Contact {
        email: s.to_string().into(),
    }
}
fn digest(value: &impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}
#[test]
fn value_traits_keep_distinct_members_with_identical_partial_output() {
    let a = contact("alice@example.com");
    let b = contact("alina@example.com");
    assert_ne!(a, b);
    assert!(a < b);
    assert_eq!(a.to_redacted(), b.to_redacted());
    assert_eq!(digest(&a.email), digest(a.email.expose()));
    let tree = BTreeSet::from([a.clone(), b.clone(), a.clone()]);
    let hash = HashSet::from([a.clone(), b, a]);
    assert_eq!(tree.len(), 2);
    assert_eq!(hash.len(), 2);
    let output = json!([{"email":"al***@example.com"},{"email":"al***@example.com"}]);
    assert_eq!(tree.to_redacted().json(), output);
    assert_eq!(hash.to_redacted().json(), output);
    assert_eq!(
        to_value(&tree).unwrap(),
        json!([{"email":"alice@example.com"},{"email":"alina@example.com"}])
    );
    assert_eq!(Contact::default().email.expose(), "");
}

#[test]
fn custom_policy_needs_no_value_traits() {
    struct Custom;
    impl redactable::RedactionPolicy<String> for Custom {
        fn redact(_: &String) -> std::borrow::Cow<'_, str> {
            std::borrow::Cow::Borrowed("hidden")
        }
    }
    fn needs<T: Clone + Default + Eq + Ord + Hash>() {}
    type Label = SensitiveValue<String, Custom>;
    needs::<Label>();
    let original = Label::from("business".to_string());
    assert_eq!(original.clone(), original);
    assert_eq!(original.to_redacted().json(), "hidden");
}
