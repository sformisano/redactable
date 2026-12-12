# Redactable

Use Redactable to choose what a Rust value reveals in logs, error reports and
diagnostic JSON. Declare the policy on the type. Enclosing records reuse it.
Your application keeps the original value and its wire format.

## Getting started

Import `redactable::Redactable` to call `value.redact_as_json()` for a
`serde_json::Value` or `value.redact_as_string()` for a `String`.
Both methods borrow the original value.

Use Rust 1.97 or later. The examples use Serde to check the wire format.

```toml
[dependencies]
redactable = "0.19"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
```

## Choose what diagnostics retain

Start with the question the observer needs to answer. A support engineer may
need an attempt count and the domain of a failed delivery. An exact payment
amount or the length of a credential may be confidential.

| Decision | Declaration | Result |
| --- | --- | --- |
| The type already decides | `amount: Amount` | Use the type's diagnostic output |
| The entire field is public | `#[not_sensitive]` | Use its Serde output in records |
| Some information is useful | `#[sensitive(Email)]` | Apply that policy to the field |
| Withhold the entire field | `#[sensitive(Secret)]` | Emit one `[REDACTED]` marker |

An unannotated field must implement `Redactable`. A raw number, string or
JSON value needs an explicit choice. Review the combination of public fields
too. Two public balances can reveal a hidden payment by subtraction.

Use `#[not_sensitive]` only when the entire selected representation is
safe to publish. Applying it to a nested record selects the record's raw
serializer and can expose a child that has its own policy.

## Structured diagnostics

A checked amount must stay positive. Its diagnostic output can be a string.

```rust
use std::num::NonZeroU64;
use redactable::{Email, Redactable, Secret, Sensitive};
use serde::Serialize;
use serde_json::json;

#[derive(Sensitive, Serialize)]
struct Amount(#[sensitive(Secret)] NonZeroU64);

#[derive(Sensitive, Serialize)]
struct Address(#[sensitive(Email)] String);

#[derive(Sensitive, Serialize)]
struct PaymentReceived {
    amount: Amount,
    email: Address,
    #[not_sensitive]
    attempt: u32,
}

let event = PaymentReceived {
    amount: Amount(NonZeroU64::new(129900).unwrap()),
    email: Address("alice@example.com".into()),
    attempt: 2,
};
let record: serde_json::Value = event.redact_as_json();
assert_eq!(record, json!({
    "amount": "[REDACTED]", "email": "al***@example.com", "attempt": 2
}));
assert_eq!(event.amount.redact_as_string(), "[REDACTED]");
assert_eq!(serde_json::to_value(&event).unwrap(), json!({
    "amount": 129900, "email": "alice@example.com", "attempt": 2
}));
assert_eq!(event.amount.0.get(), 129900);

#[derive(Sensitive)]
struct Batch {
    payments: Vec<PaymentReceived>,
}

let batch = Batch { payments: vec![event] };
let report = batch.redact_as_json();
assert_eq!(report["payments"][0]["attempt"].as_u64(), Some(2));
assert_eq!(report["payments"][0]["amount"], "[REDACTED]");
```

You can index the array and its nested objects directly. Leave `payments`
unannotated so each payment contributes its own JSON. Inserting a formatted
string instead would leave the reader with text to parse.

`Sensitive` needs neither `Clone` nor `Serialize` on the enclosing type.
Use `to_redacted()` to save a snapshot for a queue or several sinks.
Keep the event type in your persistence API. Both an event and its diagnostic
snapshot may implement `Serialize`.

### Decide whether the shape is public

`Secret` stops at the annotated field. It reveals no length, presence, variant,
key or element. The enclosing field name remains visible.

```rust
use redactable::{Redactable, Secret, Sensitive, SensitiveValue};
use serde_json::json;

#[derive(Sensitive)]
struct Batch {
    #[sensitive(Secret)]
    credential: Vec<u8>,
    #[sensitive(Secret)]
    recovery_code: Option<String>,
    amounts: Vec<SensitiveValue<u64, Secret>>,
}

let batch = Batch {
    credential: vec![1, 2, 3, 4],
    recovery_code: None,
    amounts: vec![17.into(), 25.into()],
};
assert_eq!(batch.redact_as_json(), json!({
    "credential": "[REDACTED]",
    "recovery_code": "[REDACTED]",
    "amounts": ["[REDACTED]", "[REDACTED]"]
}));
```

Here the number of payments is public. To hide it, put `#[sensitive(Secret)]`
on `amounts`. Producing one marker requires no work per element.
Showing each position requires visiting each element. Sets also keep
one position per original member, even when the markers are identical.

Map keys can reveal identities. An unannotated map needs public key types
and values with a diagnostic representation. See [map keys](docs/reference.md#map-key-output)
for a working example.

To show whether a partially disclosed email exists, use
`Option<Address>`. To keep an existing wire type unchanged, select fields in
a [borrowed view](docs/reference.md#borrowed-views).

The following declaration fails because `String` has no diagnostic policy.

```compile_fail
#[derive(redactable::Sensitive)]
struct Batch {
    recipients: Option<Vec<String>>,
}
```

## Formatted diagnostics

Use `SensitiveDisplay` for a text summary. Only the fields the template uses
need disclosure declarations. A library error can remain available to the
application without appearing in the summary.

```rust
use redactable::{Redactable, Secret, SensitiveDisplay};

#[derive(SensitiveDisplay)]
#[error("delivery attempt {attempt} failed for {recipient}")]
struct DeliveryError {
    #[not_sensitive]
    attempt: u32,
    #[sensitive(Secret)]
    recipient: String,
    source: std::io::Error,
}

let error = DeliveryError {
    attempt: 3,
    recipient: "alice@example.com".into(),
    source: std::io::Error::other("private server response"),
};
assert_eq!(error.redact_as_string(),
           "delivery attempt 3 failed for [REDACTED]");
```

The derive supplies `Debug` and `Redactable`. An independent `Display` or
error source can still expose details. Use `redact_as_string()` when you
report the error.

## Text and structured fields together

Use `SensitiveDual` when the same value needs a short message and a structured
record. The record checks every field, including those omitted from the text.

```rust
use redactable::{Redactable, Secret, SensitiveDual};

#[derive(SensitiveDual)]
#[error("retry {attempt}")]
struct Retry {
    #[not_sensitive]
    attempt: u32,
    #[sensitive(Secret)]
    credential: String,
}

let retry = Retry { attempt: 3, credential: "private".into() };
assert_eq!(retry.redact_as_string(), "retry 3");
assert_eq!(retry.redact_as_json(), serde_json::json!({
    "attempt": 3, "credential": "[REDACTED]"
}));
```

Plain `Sensitive` has stricter `Debug` output. It keeps public context and
replaces even partially disclosed fields with the marker.
[Template and Debug rules](docs/reference.md#text-and-debug) explain how
nested producers behave.

## Custom policies

A policy receives one borrowed field. For example, support staff may need to
know which queue handled a request while the exact private latency stays hidden.

```rust
use std::borrow::Cow;
use redactable::{Redactable, RedactionPolicy, Sensitive};

struct LatencyBand;
impl RedactionPolicy<u64> for LatencyBand {
    fn redact(ms: &u64) -> Cow<'_, str> {
        Cow::Borrowed(if *ms < 100 { "under 100 ms" } else { "100 ms or more" })
    }
}

#[derive(Sensitive)]
struct Request {
    #[not_sensitive]
    queue: String,
    #[sensitive(LatencyBand)]
    latency_ms: u64,
}

let request = Request { queue: "mail".into(), latency_ms: 725 };
assert_eq!(request.redact_as_json()["latency_ms"], "100 ms or more");
```

You choose the intervals and accept the disclosure. For a policy reused
throughout an application, put the annotation once on a newtype. See
[custom policy formatting](docs/reference.md#custom-policy-formatting)
for string masking, aliases and generic bounds.

## Logging

Enable at least one of `log`, `slog` and `tracing`. This example uses the
application's installed `log` logger.

```toml
[dependencies]
redactable = { version = "0.19", features = ["log"] }
```

Checked macros require a producer for each message argument and field.
A plain field selects JSON. Use `:%` or `:?` to request the selected text.

```rust
use redactable::{Redactable, Secret, SensitiveDual, info};

#[derive(SensitiveDual)]
#[error("job {id}")]
struct Job {
    #[not_sensitive]
    id: u64,
    #[sensitive(Secret)]
    token: String,
}

let job = Job { id: 8, token: "private".into() };
let selected = job.to_redacted();
assert_eq!(selected.text(), "job 8");
assert_eq!(selected.json()["token"], "[REDACTED]");
info!(record = selected, summary:% = selected; "queued {}", selected);
```

Each argument uses the saved output. A logger with Serde support can record
`record` as an object, `summary` as `job 8` and the message as `queued job 8`.
A checked macro cannot protect raw data inserted into a literal message.

Configure your logger and select the sink as described in
[logging backends](docs/reference.md#logging-backends). Plain native slog
fields for `Sensitive` and `SensitiveDual` emit only a placeholder. Use
`slog_redacted_json()` or a checked macro for structured data.

## Further reading

- [Reference](docs/reference.md) covers producer composition, public keys,
  Serde attributes, feature flags, failures and limits.
- [Changelog](CHANGELOG.md) records changes by release.
- [Contributing](CONTRIBUTING.md) explains how to check the examples.
- [Application skills](https://github.com/sformisano/redactable/blob/main/.skillcatalog/README.md)
  guide design and review in a consuming project.

## License

[MIT](LICENSE.md)
