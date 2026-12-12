//! Generic, qualified and aliased type parameters use the actual trait bound.
use redactable::{IpAddress, RedactionPolicy, Secret, SensitiveDual, Redactable};
use std::marker::PhantomData;

#[derive(SensitiveDual)]
#[error("{value} {value:?}")]
struct Record<T, P: RedactionPolicy<T>> {
    #[sensitive(P)]
    value: T,
    #[not_sensitive]
    marker: PhantomData<P>,
}
type Peer = std::net::Ipv4Addr;
type Alias<T> = Box<T>;
struct LocalLeaf(String);
struct Last;
impl RedactionPolicy<LocalLeaf> for Last {
    fn redact(value: &LocalLeaf) -> std::borrow::Cow<'_, str> {
        redactable::TextRedactionPolicy::keep_last(2)
            .apply_to(&value.0)
            .into()
    }
}
fn check<T, P: RedactionPolicy<T>>(value: T, expected: &str) {
    let sample = Record::<_, P> {
        value,
        marker: PhantomData,
    };
    let saved = sample.to_redacted();
    assert_eq!(saved.json()["value"], expected);
    assert_eq!(saved.text(), format!("{expected} {expected:?}"));
    assert_eq!(sample.redact_as_string(), saved.text());
}
pub fn exercise() {
    check::<Peer, IpAddress>(Peer::new(192, 168, 10, 99), "0.0.0.99");
    check::<u32, Secret>(42, "[REDACTED]");
    check::<Alias<String>, Secret>(Box::new("hidden".into()), "[REDACTED]");
    check::<LocalLeaf, Last>(LocalLeaf("secret".into()), "****et");
}
