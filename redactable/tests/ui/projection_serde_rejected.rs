use redactable::Sensitive;
use serde::Serialize;
#[derive(Serialize,Sensitive)]
struct Renamed { #[serde(rename="wire")] #[sensitive(redactable::Secret)] item:u32 }
#[derive(Serialize,Sensitive)]
#[serde(tag="type")]
enum Tagged { Item }
#[derive(Serialize,Sensitive)]
struct Skipped { #[serde(skip_serializing_if="Option::is_none")] #[sensitive(redactable::Secret)] item:Option<u32> }
#[derive(Serialize,Sensitive)]
struct Flatten { #[serde(flatten)] #[sensitive(redactable::Secret)] other:std::collections::BTreeMap<String,String> }
#[derive(Serialize,Sensitive)]
struct Hook { #[serde(serialize_with="serde::Serialize::serialize")] #[sensitive(redactable::Secret)] item:u32 }
fn main(){}
