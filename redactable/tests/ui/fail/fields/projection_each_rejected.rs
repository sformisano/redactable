#[derive(redactable::Sensitive)]
struct Bad {
    bytes: Vec<u8>,
}
fn main() {}
