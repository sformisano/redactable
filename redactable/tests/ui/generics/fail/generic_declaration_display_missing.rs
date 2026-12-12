use redactable::SensitiveDisplay;
#[derive(SensitiveDisplay)]
#[error("{value}")]
struct Envelope<T> {  value:T }
fn main(){}
