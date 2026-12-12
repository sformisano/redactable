#[derive(redactable::Sensitive)]
struct Bad(
    #[sensitive(redactable::Secret)]
    #[not_sensitive]
    u64,
);
fn main() {}
