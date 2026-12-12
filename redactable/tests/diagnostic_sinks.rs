#![cfg(all(feature = "log", feature = "slog", feature = "tracing"))]
use redactable::logging::Sink;
use redactable::{Email, Secret, Sensitive};
use serde_json::{Value, json};
use slog::{Drain, KV, Key, Logger, Never, OwnedKVList, Record, SerdeValue, Serializer};
use std::fmt;
use std::sync::{Arc, Mutex};
use tracing::{
    Event, Metadata, Subscriber,
    field::{Field, Visit},
    span,
};

#[derive(Sensitive)]
struct Payment {
    #[sensitive(Secret)]
    amount: u64,
    #[sensitive(Email)]
    email: String,
    #[not_sensitive]
    attempt: u32,
}
#[derive(Sensitive)]
struct Amount(#[sensitive(Secret)] u64);

fn emit(sink: Sink) {
    let event = Payment {
        amount: 129900,
        email: "alice@example.com".into(),
        attempt: 2,
    };
    let amount = Amount(129900);
    redactable::info!(sink: &sink, payment=event; "received {}",amount);
}

#[derive(Default, Clone)]
struct Capture(Arc<Mutex<Value>>);
impl Capture {
    fn check(&self) {
        assert_eq!(
            *self.0.lock().unwrap(),
            json!({"payment":{"amount":"[REDACTED]","email":"al***@example.com","attempt":2},"message":"received [REDACTED]"})
        );
    }
}
impl Serializer for Capture {
    fn emit_arguments(&mut self, key: Key, v: &fmt::Arguments<'_>) -> slog::Result {
        self.0.lock().unwrap()[key] = json!(v.to_string());
        Ok(())
    }
    fn emit_serde(&mut self, key: Key, v: &dyn SerdeValue) -> slog::Result {
        let live = serde_json::to_value(v.as_serde()).unwrap();
        assert_eq!(
            serde_json::to_value(v.to_sendable().as_serde()).unwrap(),
            live
        );
        self.0.lock().unwrap()[key] = live;
        Ok(())
    }
}
impl Drain for Capture {
    type Ok = ();
    type Err = Never;
    fn log(&self, record: &Record<'_>, _: &OwnedKVList) -> Result<(), Never> {
        self.0.lock().unwrap()["message"] = json!(record.msg().to_string());
        record.kv().serialize(record, &mut self.clone()).unwrap();
        Ok(())
    }
}
impl Visit for Capture {
    fn record_debug(&mut self, f: &Field, v: &dyn fmt::Debug) {
        self.0.lock().unwrap()[f.name()] = json!(format!("{v:?}"));
    }
    fn record_str(&mut self, f: &Field, v: &str) {
        self.0.lock().unwrap()[f.name()] = if f.name() == "payment" {
            serde_json::from_str(v).unwrap()
        } else {
            json!(v)
        };
    }
}
impl Subscriber for Capture {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }
    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
    fn event(&self, v: &Event<'_>) {
        v.record(&mut self.clone())
    }
    fn enter(&self, _: &span::Id) {}
    fn exit(&self, _: &span::Id) {}
}
#[test]
fn checked_slog_serializes_structured_and_queued_fields() {
    let capture = Capture::default();
    emit(Sink::Slog(Logger::root(capture.clone(), slog::o!())));
    capture.check();
}
#[test]
fn stable_tracing_delivers_compact_json_text() {
    let capture = Capture::default();
    tracing::subscriber::with_default(capture.clone(), || emit(Sink::Tracing));
    capture.check();
}
