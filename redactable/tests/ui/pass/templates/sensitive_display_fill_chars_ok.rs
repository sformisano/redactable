use redactable::{Redactable, Secret, SensitiveDisplay};

#[derive(SensitiveDisplay)]
#[error("token {token:*>12} mirror {token:$<12} brace {token:}<12}")]
struct FillChars {
    #[sensitive(Secret)]
    token: String,
}

fn main() {
    let value = FillChars {
        token: "secret".to_string(),
    };
    assert_eq!(
        value.redact_as_string(),
        "token **[REDACTED] mirror [REDACTED]$$ brace [REDACTED]}}"
    );
}
