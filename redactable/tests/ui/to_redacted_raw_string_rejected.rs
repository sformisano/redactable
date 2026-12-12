use redactable::Redactable;

fn assert_redacted_output<T: Redactable>(_: &T) {}

fn main() {
    let raw = String::from("secret");
    assert_redacted_output(&raw);
}
