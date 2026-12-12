#[derive(redactable::Sensitive, serde::Serialize)]
enum Bad {
    #[serde(skip)]
    Internal(#[not_sensitive] u64),
    Public,
}
fn main() {}
