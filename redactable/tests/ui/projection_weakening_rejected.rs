#[derive(redactable::Sensitive)]
struct Bad {
    #[sensitive(redactable::Email)]
    value: redactable::SensitiveValue<String, redactable::Secret>,
}
fn main() {}
