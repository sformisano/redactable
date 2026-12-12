use redactable::{SensitiveDual};
#[derive(SensitiveDual)]
#[error("{value}")]
struct Envelope<T> { value: T }

fn main() {}
