use redactable::{Secret,SensitiveDual,Redactable};
#[derive(SensitiveDual)]
#[error("{value}")]
struct Checked { #[sensitive(Secret)] value:std::num::NonZeroU8 }
fn main(){
    let value=Checked{value:std::num::NonZeroU8::new(1).unwrap()};
    assert_eq!(value.to_redacted().text(),"[REDACTED]");
    assert_eq!(value.value.get(),1);
}
