use redactable::SensitiveDisplay;

#[derive(SensitiveDisplay)]
#[error("first")]
#[error(19)]
struct Duplicate;

fn main() {}
