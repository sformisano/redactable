#[derive(redactable::Sensitive)]
struct Inner(#[sensitive(redactable::Secret)] u64);
#[derive(redactable::Sensitive)]
struct Bad(std::sync::Mutex<Inner>);
fn main() {}
