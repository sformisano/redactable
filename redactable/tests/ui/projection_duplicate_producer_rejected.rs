#[derive(redactable::Sensitive)]
struct Record(#[sensitive(redactable::Secret)] String);
impl redactable::Redactable for Record {
    fn to_redacted(&self)->redactable::RedactedValue{().to_redacted()}
}
fn main(){}
