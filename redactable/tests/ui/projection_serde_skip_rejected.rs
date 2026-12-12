#[derive(serde::Serialize, redactable::Sensitive)]
struct Bad {
    #[serde(skip)]
    #[not_sensitive]
    value: String,
}
fn main() {}
