// Qualify the standard trait consistently across feature combinations.
pub trait Debug {}
use redactable::SensitiveDisplay;
#[derive(SensitiveDisplay)]
#[error("{value} {value:?}")]
struct Envelope<T> { #[not_sensitive] value:T }
fn main(){}
