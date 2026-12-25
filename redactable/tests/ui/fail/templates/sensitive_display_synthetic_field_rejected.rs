use redactable::SensitiveDisplay;

#[derive(SensitiveDisplay)]
#[error("{field_0}")]
struct Tuple(#[not_sensitive] u32);

fn main() {}
