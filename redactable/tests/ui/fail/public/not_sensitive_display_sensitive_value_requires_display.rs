use redactable::{BypassDisplayRedaction, Secret, SensitiveValue, Redactable};

fn require_output<T: Redactable>(_: &T) {}

fn main() {
    let sensitive = SensitiveValue::<String, Secret>::from(String::from("secret"));
    require_output(&BypassDisplayRedaction(sensitive));
}
