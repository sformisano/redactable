use redactable::Redactable;

fn main() {
    let _ = String::from("private").redact_as_json();
    let _ = 42_u64.redact_as_string();
    let _ = serde_json::json!({"token": "private"}).redact_as_json();
}
