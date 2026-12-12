type Alias = serde_json::Value;
#[derive(redactable::Sensitive)]
struct Outer {
    value: Option<Vec<Box<Alias>>>,
}
fn main() {}
