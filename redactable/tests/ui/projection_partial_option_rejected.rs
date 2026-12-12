#[derive(redactable::Sensitive)]
struct Request {
    #[sensitive(redactable::Pii)]
    request_reference: Option<String>,
}
fn main() {}
