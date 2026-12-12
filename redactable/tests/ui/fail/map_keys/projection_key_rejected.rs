#[derive(serde::Serialize)]
struct Private(String);
#[derive(redactable::Sensitive)]
struct Child(#[sensitive(redactable::Secret)] u8);
#[derive(redactable::Sensitive)]
struct Outer(std::collections::BTreeMap<Private, Child>);
fn main() {}
