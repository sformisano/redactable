use redactable::Redactable;

fn require_output<T: Redactable>(_: &T) {}

fn main() {
    require_output(&42_u64);
}
