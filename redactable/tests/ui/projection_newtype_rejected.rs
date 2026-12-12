#[derive(redactable::Sensitive)]
struct Checked(#[sensitive(redactable::Secret)] u64);
fn main() {
    let _ = Checked(129900).redact();
}
