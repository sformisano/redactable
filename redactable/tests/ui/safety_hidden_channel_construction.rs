use redactable::__private::{projection::snapshot,declared_json,dual,template};
fn main(){
    let raw = serde_json::json!({"key":"private"});
    let _=snapshot(&raw);
    let _=declared_json(&raw);
    let _=template("private");
    let _=dual(&String::from("private"));
}
