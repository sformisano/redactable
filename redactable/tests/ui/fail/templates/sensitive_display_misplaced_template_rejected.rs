use redactable::SensitiveDisplay;

#[derive(SensitiveDisplay)]
#[error("put this on a variant")]
enum InvalidEnum {
    #[error("ready")]
    Ready,
}

#[derive(SensitiveDisplay)]
#[error("selected")]
struct InvalidField {
    #[error(19)]
    value: u32,
}

fn main() {}
