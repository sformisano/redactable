#[derive(redactable::Sensitive)]
struct Emails(#[sensitive(redactable::Email)] Vec<String>);
fn main() {}
