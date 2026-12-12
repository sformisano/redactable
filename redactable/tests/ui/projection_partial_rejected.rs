#[derive(redactable::Sensitive)]
struct Outer {
    #[sensitive(redactable::Email)]
    salary: u64,
}
fn main() {}
