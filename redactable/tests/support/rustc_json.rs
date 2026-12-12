//! Cargo writes one JSON record per line, including build events and warnings.
use serde_json::Value;

pub(super) fn errors(stdout: &[u8]) -> impl Iterator<Item = Value> + '_ {
    std::str::from_utf8(stdout)
        .expect("Cargo emitted non-UTF-8 diagnostics")
        .lines()
        .filter_map(|line| {
            let mut record: Value = serde_json::from_str(line).expect("Cargo diagnostic JSON");
            (record["reason"] == "compiler-message" && record["message"]["level"] == "error")
                .then(|| record["message"].take())
        })
}
