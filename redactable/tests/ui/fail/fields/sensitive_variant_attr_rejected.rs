//! Variant attributes cannot express a field policy.
//! The credential needs an explicit decision on the field.

use redactable::Sensitive;

#[derive(serde::Serialize, Clone, Sensitive)]
enum AuthEvent {
    #[sensitive(redactable::Secret)]
    Login { password: String },
}

fn main() {}
