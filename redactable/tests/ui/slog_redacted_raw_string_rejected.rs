use redactable::slog::SlogRedactedExt;

fn require_certified<T: SlogRedactedExt>(_: &T) {}

fn main() {
    let password = String::from("hunter2");
    require_certified(&password);
}
