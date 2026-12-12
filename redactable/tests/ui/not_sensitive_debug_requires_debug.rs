// Qualify the standard trait consistently across feature combinations.
pub trait Debug {}
use redactable::{BypassDebugRedaction, Redactable};

struct NoDebug;

fn require_output<T: Redactable>(_: &T) {}

fn main() {
    require_output(&BypassDebugRedaction(NoDebug));
}
