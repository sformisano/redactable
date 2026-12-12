#[derive(serde::Serialize)]
struct Private(String);
#[derive(redactable::Sensitive)]
struct Child(#[sensitive(redactable::Secret)] u8);
#[derive(redactable::Sensitive)]
struct Outer {
    value: Option<std::collections::HashMap<Private, Child>>,
}
fn main() {}
