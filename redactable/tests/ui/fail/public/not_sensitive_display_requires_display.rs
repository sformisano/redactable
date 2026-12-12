use redactable::{BypassDisplayRedaction, Redactable};

struct NoDisplay;

fn require_output<T: Redactable>(_: &T) {}

fn main() {
    require_output(&BypassDisplayRedaction(NoDisplay));
}
