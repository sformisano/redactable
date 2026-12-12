#[derive(redactable::Sensitive)]
struct Bad(std::collections::BTreeMap<u32, ()>);
fn main() {}
