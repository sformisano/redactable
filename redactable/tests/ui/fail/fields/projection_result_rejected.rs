#[derive(redactable::Sensitive)]
struct Good(#[not_sensitive] u32);
#[derive(redactable::Sensitive)]
struct Bad(Result<Good, String>);
fn main() {}
