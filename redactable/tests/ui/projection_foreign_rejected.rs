#[derive(Debug, serde::Serialize)]
struct Raw(String);
impl std::fmt::Display for Raw {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
#[derive(redactable::Sensitive)]
struct Outer {
    value: Raw,
}
fn main() {}
