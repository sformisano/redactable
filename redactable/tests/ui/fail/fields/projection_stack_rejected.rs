// Qualify the standard trait consistently across feature combinations.
pub trait Debug {}
#[derive(Debug, redactable::Sensitive)]
struct Bad(#[not_sensitive] u64);
fn main() {}
