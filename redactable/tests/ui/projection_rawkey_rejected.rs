#[derive(redactable::Sensitive)]
struct Child(#[sensitive(redactable::Secret)] u64);
#[derive(redactable::Sensitive)]
struct Bad {
    accounts: std::collections::BTreeMap<String, Child>,
}
fn main() {}
