use redactable::SensitiveDisplay;
#[derive(SensitiveDisplay)]
#[sensitive(dual)]
struct ApiKey(#[sensitive(redactable::Secret)] String);
fn main(){}
