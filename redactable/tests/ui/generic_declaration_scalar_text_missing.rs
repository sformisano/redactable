use redactable::SensitiveDisplay;
#[derive(SensitiveDisplay)]
#[error("{value}")]
struct Envelope<T> { #[sensitive(redactable::Email)] value:T }
fn main(){}
