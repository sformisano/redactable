#[derive(Clone, Debug, redactable::Sensitive, serde::Serialize)]
#[sensitive(dual)]
struct ApiKey(#[sensitive(redactable::Token)] String);
fn main(){}
