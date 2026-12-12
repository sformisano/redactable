//! A template selects individual fields.
//! A variant attribute cannot protect each referenced field
//! and must fail at the declaration.

use redactable::SensitiveDisplay;

#[derive(SensitiveDisplay)]
enum AuthError {
    #[sensitive(redactable::Secret)]
    #[error("login failed for {user} with {password}")]
    InvalidCredentials { user: String, password: String },
}

fn main() {}
