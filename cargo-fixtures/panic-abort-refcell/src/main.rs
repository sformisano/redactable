use redactable::{
    Secret, SensitiveDual, Redactable, slog::SlogRedactedExt, tracing::TracingRedactedExt,
};
use std::{cell::RefCell, rc::Rc};
#[derive(SensitiveDual)]
#[error("cell={cell}")]
struct Guard<T> {
    #[sensitive(Secret)]
    cell: T,
}

fn verify<T>(guard: &Guard<T>) {
    let expected = serde_json::json!({"cell":"[REDACTED]"});
    assert_eq!(guard.to_redacted().json(), expected);
    assert_eq!(guard.slog_redacted_json().json(), expected);
    assert_eq!(format!("{guard:?}"), "cell=[REDACTED]");
    assert_eq!(guard.redact_as_string(), "cell=[REDACTED]");
    assert_eq!(format!("{:?}", guard.tracing_redacted()), "cell=[REDACTED]");
}

fn main() {
    let value = Rc::new(RefCell::new("borrowed-adapter-panic-abort-canary"));
    let borrow = value.borrow_mut();
    verify(&Guard { cell: &value });
    verify(&Guard {
        cell: Some(vec![value.clone()]),
    });
    std::mem::forget(borrow);
    verify(&Guard { cell: value });
}
