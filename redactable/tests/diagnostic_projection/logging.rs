use super::fixtures::{expected, payment};
use serde_json::Value;

#[test]
fn checked_log_receives_both_views() {
    use log::{LevelFilter, Log, Metadata, Record};
    use std::sync::Mutex;
    struct Capture(Mutex<Option<(Value, String)>>);
    impl Log for Capture {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn log(&self, record: &Record<'_>) {
            let j = serde_json::to_value(record.key_values().get("event".into()).unwrap()).unwrap();
            *self.0.lock().unwrap() = Some((j, record.args().to_string()));
        }
        fn flush(&self) {}
    }
    static LOG: Capture = Capture(Mutex::new(None));
    log::set_logger(&LOG).unwrap();
    log::set_max_level(LevelFilter::Info);
    let p = payment();
    let event = &p;
    let amount = &p.amount;
    redactable::info!(event; "received {}",amount);
    assert_eq!(
        *LOG.0.lock().unwrap(),
        Some((expected(), "received [REDACTED]".to_string()))
    );
}
