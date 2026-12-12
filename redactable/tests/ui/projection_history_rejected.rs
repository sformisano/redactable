#[derive(redactable::Sensitive)]
struct Stored<T: redactable::Redactable> {
    amount: T,
}
#[derive(redactable::Sensitive)]
struct Positive(#[sensitive(redactable::Secret)] u64);
fn main() {
    let _now = Stored {
        amount: Positive(2),
    };
    let _then = Stored { amount: 0_u64 };
}
