use redactable::{Secret,SensitiveDisplay, SensitiveDual};
#[derive(SensitiveDisplay)]
#[error("{value} {value:?}")]
struct SecretField<T>{ #[sensitive(Secret)] value:T }
#[derive(SensitiveDual)]
#[error("{value}")]
struct Dual<T>{ #[sensitive(Secret)] value:T }
fn main(){}
