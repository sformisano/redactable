#[derive(redactable::Sensitive)]
struct Public<T>{#[not_sensitive] field:T}
fn main(){}
