struct Secret;
#[derive(redactable::Sensitive)]
struct Bad(#[sensitive(Secret)] u64);
fn main() {}
