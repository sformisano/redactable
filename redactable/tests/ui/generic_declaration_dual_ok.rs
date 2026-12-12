use redactable::{SensitiveDual, Redactable};
#[derive(SensitiveDual)]
#[error("{value}")]
struct Envelope<T: Redactable> { value: T }

fn main() {}
