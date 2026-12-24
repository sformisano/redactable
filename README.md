# Redactable

`redactable` is a redaction library for Rust. It lets you mark sensitive data
in your structs and enums and decide how much of it to show in logs, error
messages and diagnostic reports.

Suppose you're sending a receipt by email. You want to know which domains
keep rejecting mail, how often you retried and which deliveries succeeded.
You probably don't want a copy of the receipt in your logs.

With `redactable` you make those decisions where you define your types. Ask
for JSON to inspect individual fields or a string to include in a message.
You can also log a value directly with `log`, `slog` or `tracing`.

## Table of contents

- [Getting started](#getting-started)
  - [Quick examples](#quick-examples)
  - [What each derive generates](#what-each-derive-generates)
- [Design principles](#design-principles)
- [Choose what diagnostics retain](#choose-what-diagnostics-retain)
- [How Sensitive works](#how-sensitive-works)
  - [What if a field doesn't implement Redactable?](#what-if-a-field-doesnt-implement-redactable)
  - [How do nested types work?](#how-do-nested-types-work)
  - [What happens to the original value?](#what-happens-to-the-original-value)
  - [Decide whether the shape is public](#decide-whether-the-shape-is-public)
  - [What about map keys?](#what-about-map-keys)
- [How SensitiveDisplay works](#how-sensitivedisplay-works)
- [Text and structured fields together](#text-and-structured-fields-together)
- [NotSensitive and NotSensitiveDisplay](#notsensitive-and-notsensitivedisplay)
- [Wrapper types](#wrapper-types)
- [Custom policies](#custom-policies)
- [Logging](#logging)
  - [log](#log)
  - [slog](#slog)
  - [tracing](#tracing)
- [Choosing what to use](#choosing-what-to-use)
- [Further reading](#further-reading)

## Getting started

Add `redactable` to your `Cargo.toml`. You'll need Rust 1.97 or later.
The examples also use `serde_json` to inspect the output and `serde` to
show what gets written to storage.

```toml
[dependencies]
redactable = "0.19"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
```

### Quick examples

#### Structured diagnostics

Use `Sensitive` when you want to keep the fields of a struct or enum.
Here we keep the attempt number, show part of the email address and hide
the entire message body.

```rust
use redactable::{Email, Redactable, Secret, Sensitive};
use serde_json::json;

#[derive(Sensitive)]
struct Delivery {
    #[not_sensitive]
    attempt: u32,
    #[sensitive(Email)]
    recipient: String,
    #[sensitive(Secret)]
    body: String,
}

let delivery = Delivery {
    attempt: 2,
    recipient: "alice@example.com".into(),
    body: "Your receipt for order 123".into(),
};

assert_eq!(delivery.redact_as_json(), json!({
    "attempt": 2,
    "recipient": "al***@example.com",
    "body": "[REDACTED]"
}));
```

What if your logger only accepts strings? You can call
`delivery.redact_as_string()` on the same struct. It gives you the record
as compact JSON. You don't need to write a formatter for it.

#### Formatted diagnostics

Use `SensitiveDisplay` when you want to write the message yourself.
For instance, you might want a delivery error to tell you which attempt
failed, with no mention of the body at all.

```rust
use redactable::{Email, Redactable, SensitiveDisplay};

#[derive(SensitiveDisplay)]
enum DeliveryError {
    #[error("attempt {attempt} to {recipient} timed out")]
    Timeout {
        #[not_sensitive]
        attempt: u32,
        #[sensitive(Email)]
        recipient: String,
    },
    #[error("mail service unavailable")]
    Unavailable,
}

let error = DeliveryError::Timeout {
    attempt: 2,
    recipient: "alice@example.com".into(),
};

assert_eq!(error.redact_as_string(), "attempt 2 to al***@example.com timed out");
```

### What each derive generates

All five derives implement the `Redactable` trait. Import it to call
`redact_as_json()` and `redact_as_string()`. Both methods take `&self`.

| Derive | `redact_as_json()` | `redact_as_string()` |
| --- | --- | --- |
| `Sensitive` | The selected fields | Compact JSON for a record |
| `SensitiveDisplay` | An object with a `message` field | The formatted message |
| `SensitiveDual` | The selected fields | The formatted message |
| `NotSensitive` | The type's ordinary Serde output | Compact JSON |
| `NotSensitiveDisplay` | An object with a `message` field | The type's ordinary `Display` output |

Pick one derive per type. The three sensitive derives also implement `Debug`.
If you're unsure which one to use, start with `Sensitive`. You can already
get both JSON and a string from it. The reason to choose `SensitiveDual`
is to give that string a different format.

## Design principles

1. **Every field you show needs a decision.** A `u64` could be a retry count,
   an account number or a salary. Rust knows how to print all three.
   Only you know which ones belong in the log.
2. **Make the decision once.** If your `EmailAddress` type knows how much
   of an address to reveal, a `Delivery` containing an `EmailAddress` can
   use it directly. So can a `Vec<Delivery>`.
3. **Redact where you use the output.** A mailer needs the complete address
   to send the receipt. The code reporting a failed delivery can borrow the
   very same value and ask for its redacted representation.

## Choose what diagnostics retain

Imagine that deliveries to a particular domain are timing out. Seeing the
domain would help you recognize the pattern. Seeing the exact amount the
customer paid would tell you very little about the timeout.

`Email` lets you keep the domain and up to two characters of the local part.
That's a real disclosure. If the domain itself identifies a customer, or
if all you need is the attempt number, use `Secret` for the address too.

The same applies to numbers. Mark an attempt count `#[not_sensitive]` and
you can query it as a number. Mark a private amount `#[sensitive(Secret)]`
and you get `"[REDACTED]"`. The marker tells the reader that the amount
was withheld. A reader seeing `0` could reasonably conclude that the
customer paid nothing.

### What redaction protects

Redactable controls the representations you ask it to produce. A call to
`serde_json::to_value(&delivery)` still uses the ordinary `Serialize`
implementation, if you supplied one. The same applies to your own `Display`
implementation, to data you put in a log message yourself and to any context
your logger adds.

Read the whole record when you review it. For instance, hiding a payment
amount does little good if the record gives both the balance before the
payment and the balance afterwards.

## How Sensitive works

For each field, `Sensitive` generates code that borrows the field and
chooses one of three ways to write it.

| Field declaration | What happens |
| --- | --- |
| `recipient: EmailAddress` | Delegate to the `Redactable` implementation for `EmailAddress`. |
| `#[sensitive(Email)] recipient: String` | Apply `Email` to the entire field. You can use any compatible policy here, including `Secret`. |
| `#[not_sensitive] attempt: u32` | Serialize the entire field with Serde. |

The distinction between the first and last rows is important. If you mark
`recipient: EmailAddress` as `#[not_sensitive]`, you ask for its ordinary
Serde output, which may contain the **complete address**. Leave the field
unannotated to use the policy on `EmailAddress`.

### What if a field doesn't implement Redactable?

The following example fails to compile, even if you never log a `Delivery`.

```compile_fail
use redactable::Sensitive;

#[derive(Sensitive)]
struct Delivery {
    recipient: String,
}
```

`String` implements `Serialize`, `Display` and `Debug`. None of those traits
says whether it's safe to show the string. If this is the only place you
handle an address, you can put `#[sensitive(Email)]` on the field as in the
[first example](#quick-examples).

If you use addresses throughout your application, put the policy on the
address type instead.

```rust
use redactable::{Email, Redactable, Sensitive};

#[derive(Sensitive)]
struct EmailAddress(#[sensitive(Email)] String);

#[derive(Sensitive)]
struct Delivery {
    recipient: EmailAddress,
}

let address = EmailAddress("alice@example.com".into());
assert_eq!(address.redact_as_string(), "al***@example.com");

let delivery = Delivery { recipient: address };
assert_eq!(delivery.redact_as_json()["recipient"], "al***@example.com");
```

`EmailAddress` is a newtype. Its diagnostic JSON is the selected string
itself. There is no extra object around it, and its text has no surrounding
JSON quotes.

### How do nested types work?

Suppose you send receipts in batches. You'd like to see which deliveries
failed and whether the mailer scheduled a retry.

```rust
use redactable::{Email, Redactable, Sensitive};
use serde_json::{Value, json};

#[derive(Sensitive)]
struct EmailAddress(#[sensitive(Email)] String);

#[derive(Sensitive)]
enum Outcome {
    Sent,
    Failed {
        recipient: EmailAddress,
        #[not_sensitive]
        retry: bool,
    },
}

#[derive(Sensitive)]
struct Batch {
    outcomes: Vec<Outcome>,
}

let batch = Batch {
    outcomes: vec![
        Outcome::Sent,
        Outcome::Failed {
            recipient: EmailAddress("alice@example.com".into()),
            retry: true,
        },
    ],
};

let report = batch.redact_as_json();
assert_eq!(report, json!({
    "outcomes": [
        "Sent",
        {"Failed": {"recipient": "al***@example.com", "retry": true}}
    ]
}));

assert_eq!(report["outcomes"][1]["Failed"]["retry"].as_bool(), Some(true));
assert_eq!(serde_json::from_str::<Value>(&batch.redact_as_string()).unwrap(), report);
```

`Batch` delegates to `Vec<Outcome>`. The vector visits each `Outcome`, and
the `Failed` variant delegates to `EmailAddress`. That's all the enclosing
types need to know about addresses.

Notice that you can index straight into the result. `redact_as_json()`
returns a `serde_json::Value` with real arrays, objects and booleans. The
last assertion checks that a text log can carry the same data as compact JSON.

### What happens to the original value?

An amount on a receipt may have to be strictly positive. Let's use
`NonZeroU64` to enforce that rule and `Secret` to hide the amount.

```rust
use std::num::NonZeroU64;

use redactable::{Redactable, Secret, Sensitive};
use serde::Serialize;
use serde_json::json;

#[derive(Serialize, Sensitive)]
struct Amount(#[sensitive(Secret)] NonZeroU64);

#[derive(Serialize, Sensitive)]
struct Receipt {
    #[not_sensitive]
    transaction_id: String,
    amount: Amount,
}

let receipt = Receipt {
    transaction_id: "tx_123".into(),
    amount: Amount(NonZeroU64::new(129900).unwrap()),
};

assert_eq!(receipt.redact_as_json(), json!({
    "transaction_id": "tx_123",
    "amount": "[REDACTED]"
}));
assert_eq!(receipt.amount.redact_as_string(), "[REDACTED]");

assert_eq!(receipt.amount.0.get(), 129900);
assert_eq!(serde_json::to_value(&receipt).unwrap(), json!({
    "transaction_id": "tx_123",
    "amount": 129900
}));
```

The amount on this receipt has two representations. In storage it's a
positive integer. In the log it's a string. How can the same Rust type
produce both?

`Sensitive` borrows the `Amount` and writes the marker directly into the
diagnostic output. It never has to construct another `Amount`, so the
same approach works for a type with a private constructor. You can derive
`Sensitive` without implementing `Clone` or `Serialize`.

We derived `Serialize` separately so we can store the original receipt
and recover the exact amount later. If your storage format needs different
field names or a different layout, see
[wire attributes](docs/reference.md#wire-attributes) and
[borrowed views](docs/reference.md#borrowed-views).

### Decide whether the shape is public

How much can you tell about a list of payments if every amount is hidden?
You can still count the payments.

Here's the difference between putting `Secret` on the list and putting
it on each amount.

```rust
use redactable::{Redactable, Secret, Sensitive, SensitiveValue};
use serde_json::json;

#[derive(Sensitive)]
struct PrivateBatch {
    #[sensitive(Secret)]
    amounts: Vec<u64>,
}

#[derive(Sensitive)]
struct CountableBatch {
    amounts: Vec<SensitiveValue<u64, Secret>>,
}

let amounts = vec![500, 300, 900];
let counted = CountableBatch {
    amounts: amounts.iter().copied().map(SensitiveValue::from).collect(),
};
let private = PrivateBatch { amounts };

assert_eq!(private.redact_as_json(), json!({"amounts": "[REDACTED]"}));
assert_eq!(counted.redact_as_json(), json!({
    "amounts": ["[REDACTED]", "[REDACTED]", "[REDACTED]"]
}));

let empty = PrivateBatch { amounts: vec![] };
assert_eq!(empty.redact_as_json(), private.redact_as_json());
```

A policy always applies to **the field you put it on**. `Secret` needs
nothing from that field. Even a `Vec<u8>` containing a credential reveals
no length. The field name itself remains visible.

| You have | `Secret` on the field | `Secret` on the inner value |
| --- | --- | --- |
| `Some(value)` | `"[REDACTED]"` | `"[REDACTED]"` |
| `None` | `"[REDACTED]"` | `null` |
| `Err(value)` | `"[REDACTED]"` | `{"Err":"[REDACTED]"}` |
| An empty collection | `"[REDACTED]"` | `[]` for a sequence or set, `{}` for a map |
| A set of two distinct amounts | `"[REDACTED]"` | `["[REDACTED]","[REDACTED]"]` |

Both arms of a visible `Result` need a diagnostic representation. A visible
set writes one entry per member, even if the redacted entries are identical.
If all you need from a large collection is a sample, see
[`RedactedList`](docs/reference.md#producer-composition). It also reports
how many entries it left out.

### What about map keys?

An email address used as a map key is just as revealing as one used as a
value. Redacting every value in `HashMap<String, Amount>` could still leave
every key in plain sight.

For a map you want to show, give public keys a type of their own.
For example, you might group deliveries by a small, published set of
regions. A `Region` that derives `NotSensitive` can be used as a public key.
An arbitrary `String` can't.

If the keys are private, you can hide the entire map with `Secret` or
report a list of entries with a separate policy for each key. The optional
`mask-map-keys` feature replaces map keys with numbered labels. You still
need to decide whether the keys are public when you declare the map.
See [map key output](docs/reference.md#map-key-output) for a working example.

## How SensitiveDisplay works

A delivery error often ends up in a sentence. You might want to say
`couldn't deliver to al***@example.com` and leave it at that. The error
itself can carry quite a bit more information, including a reply from a
remote server that may have echoed the entire address.

```rust
use redactable::{Email, Redactable, Sensitive, SensitiveDisplay};
use serde_json::json;

#[derive(Sensitive)]
struct EmailAddress(#[sensitive(Email)] String);

#[derive(SensitiveDisplay)]
#[error("couldn't deliver to {recipient}")]
struct Rejected {
    recipient: EmailAddress,
    server_reply: String,
}

let error = Rejected {
    recipient: EmailAddress("alice@example.com".into()),
    server_reply: "550 <alice@example.com> mailbox unavailable".into(),
};

assert_eq!(error.redact_as_string(), "couldn't deliver to al***@example.com");
assert_eq!(error.redact_as_json(), json!({
    "message": "couldn't deliver to al***@example.com"
}));
```

Why does `server_reply: String` compile here? `SensitiveDisplay` only needs
the fields you use in the template. The reply never appears in the message.
If you add `{server_reply}` to the template, you'll have to make a decision
about the field.

### Template syntax

Put `#[error("...")]` on a struct or on each variant of an enum. You can
also use a doc comment as the template. When both are present, the
`#[error]` attribute wins.

```rust
use redactable::{Redactable, SensitiveDisplay};

/// delivery attempt {0} failed
#[derive(SensitiveDisplay)]
struct AttemptFailed(#[not_sensitive] u32);

assert_eq!(AttemptFailed(3).redact_as_string(), "delivery attempt 3 failed");
```

The same field declarations work in a template as in a record. What
changes is how the selected value gets written.

| Field in a template | What gets formatted |
| --- | --- |
| `{recipient}` with no field attribute | The recipient's own redacted text |
| `{recipient}` with `#[sensitive(Email)]` | The text returned by `Email` |
| `{attempt}` with `#[not_sensitive]` | The attempt's ordinary `Display` output |
| `{attempt:?}` with `#[not_sensitive]` | The attempt's ordinary `Debug` output |

`SensitiveDisplay` implements `Redactable` and `Debug`. You're free to
implement `Display` or `std::error::Error` separately. If your `Display`
prints the full server reply, `format!("{error}")` will print it too.

## Text and structured fields together

What if the person reading the log wants a short message, and the person
querying it wants to group failures by SMTP status code?

Use `SensitiveDual`. Write the template just as you would for
`SensitiveDisplay`, and declare every field just as you would for
`Sensitive`.

```rust
use redactable::{Email, Redactable, Secret, SensitiveDual};
use serde_json::json;

#[derive(SensitiveDual)]
#[error("couldn't deliver to {recipient}")]
struct Rejected {
    #[sensitive(Email)]
    recipient: String,
    #[not_sensitive]
    smtp_code: u16,
    #[sensitive(Secret)]
    server_reply: String,
}

let error = Rejected {
    recipient: "alice@example.com".into(),
    smtp_code: 550,
    server_reply: "550 <alice@example.com> mailbox unavailable".into(),
};

assert_eq!(error.redact_as_string(), "couldn't deliver to al***@example.com");
assert_eq!(error.redact_as_json(), json!({
    "recipient": "al***@example.com",
    "smtp_code": 550,
    "server_reply": "[REDACTED]"
}));
```

Notice that `smtp_code` is a number in the JSON even though it doesn't
appear in the template. And this time `server_reply` needs a policy.
Leaving a field out of the sentence has no effect on the structured record.

### What does Debug print?

`SensitiveDisplay` and `SensitiveDual` use their templates for `Debug`.
In the last example, `format!("{error:?}")` includes the partially masked
address.

Plain `Sensitive` takes a more conservative approach. You can still see
the type and public fields when an assertion fails, but every field with
a policy prints the full marker, even if the policy is `Email`. For details
on nested types and pointers see [Text and Debug](docs/reference.md#text-and-debug).

## NotSensitive and NotSensitiveDisplay

Sometimes the representation you already have is exactly the one you'd
like to log. A good example is a small enum of public delivery states.

```rust
use redactable::{NotSensitive, Redactable, Sensitive};
use serde::Serialize;

#[derive(Serialize, NotSensitive)]
enum Status {
    Queued,
    Sent,
}

#[derive(Sensitive)]
struct Report {
    status: Status,
    #[not_sensitive]
    attempts: u32,
}

let report = Report { status: Status::Sent, attempts: 2 };
assert_eq!(report.redact_as_json()["status"], "Sent");
```

`NotSensitive` approves the type's entire Serde representation. You can
now use `Status` in any number of reports without annotating each field.

`NotSensitiveDisplay` does the same for `Display`. You might use it for an
error that already prints a public description.

```rust
use std::fmt;
use redactable::{NotSensitiveDisplay, Redactable};

#[derive(NotSensitiveDisplay)]
struct QueueFull;

impl fmt::Display for QueueFull {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("outgoing mail queue is full")
    }
}

assert_eq!(QueueFull.redact_as_json()["message"], "outgoing mail queue is full");
```

Neither derive examines the fields for you. If you add a `Rejected(String)`
variant to `Status`, think about what that string can contain before you
keep the derive. The compiler has already taken your word that every
variant is public.

## Wrapper types

### What if I don't own the type?

You don't need a new domain type every time you want to apply a policy.
`SensitiveValue<T, P>` pairs a value of type `T` with a policy `P`.
It's particularly useful when the place where you'd like to put a field
attribute is inside an `Option` or a collection.

```rust
use redactable::{Email, Redactable, Sensitive, SensitiveValue};
use serde_json::json;

#[derive(Sensitive)]
struct Envelope {
    reply_to: Option<SensitiveValue<String, Email>>,
    copies: Vec<SensitiveValue<String, Email>>,
}

let envelope = Envelope {
    reply_to: None,
    copies: vec![SensitiveValue::from(String::from("alice@example.com"))],
};

assert_eq!(envelope.redact_as_json(), json!({
    "reply_to": null,
    "copies": ["al***@example.com"]
}));
assert_eq!(envelope.copies[0].expose(), "alice@example.com");
```

`Email` knows how to mask a string. Putting `#[sensitive(Email)]` on
`copies: Vec<String>` would ask it to mask a vector in one go, which
doesn't compile. Wrapping the elements lets you keep the list and apply
`Email` to each address.

`SensitiveValue` keeps the original value. Serde still writes the complete
address, and equality compares the original strings. Two addresses that
look the same in a log can be different keys in your application.

If you need to pick several fields from a third-party type, a small
[borrowed view](docs/reference.md#borrowed-views) lets you apply a different
decision to each field without copying the original object.

### What if I just want to log a public value once?

You can approve the output at the call site. For instance, suppose a mail
library returns the number of messages still in its queue.

```rust
use redactable::{BypassRedactionExt, Redactable};

let pending = 27_u32;
assert_eq!(pending.bypass_json().redact_as_json(), 27);
assert_eq!(pending.bypass_display().redact_as_string(), "27");
```

`bypass_json()` approves the complete serialized value. `bypass_display()`
approves whatever `Display` prints. That can be a much bigger decision
than it looks if you call either method on an entire request. See
[wrapper contracts](docs/reference.md#wrapper-contracts) for the corresponding
wrapper types and the explicit `Debug` bypass.

## Custom policies

`Email` and `Secret` are policies supplied by the library. You can write
your own by implementing `RedactionPolicy<T>` for the type of field you
want to handle.

Suppose a mail provider charges different rates for small and large
campaigns. You need to know which rate applied to a delivery, but the
exact mailing list size is commercially sensitive.

```rust
use std::borrow::Cow;
use redactable::{Redactable, RedactionPolicy, Sensitive};

struct RateBand;

impl RedactionPolicy<u32> for RateBand {
    fn redact(recipients: &u32) -> Cow<'_, str> {
        if *recipients < 1_000 {
            Cow::Borrowed("standard")
        } else {
            Cow::Borrowed("bulk")
        }
    }
}

#[derive(Sensitive)]
struct Campaign {
    #[sensitive(RateBand)]
    recipients: u32,
}

assert_eq!(Campaign { recipients: 999 }.redact_as_json()["recipients"], "standard");
assert_eq!(Campaign { recipients: 1_000 }.redact_as_json()["recipients"], "bulk");
```

The rule belongs to your application. Anyone reading `"bulk"` now knows
that the campaign had at least a thousand recipients. If even that is
too much information, use `Secret`.

A policy borrows the field and returns text. Use `Cow::Borrowed` for a
fixed label or a slice of the input and `Cow::Owned` if you build a new
string. The result is a string in JSON too. To return a record or a
number, give the type a `Redactable` implementation instead.

Before writing a text mask, check the built-in policies. `CreditCard`,
`PhoneNumber`, `Token` and `IpAddress` on text keep up to four trailing
characters. `Pii` keeps up to two and `BlockchainAddress` up to six.
The [policy reference](docs/reference.md#custom-policy-formatting) explains
how they handle short inputs and how to customize a mask.

## Logging

You can use the redaction methods directly with any logger. If you also
want the compiler to check what you pass to the logger, enable the `log`,
`slog` or `tracing` feature and use `redactable::trace!`, `debug!`,
`info!`, `warn!` or `error!`.

The checked macros require `Redactable` for each field and message
argument. For example, passing a raw email address as a `String` fails to
compile. Passing the `EmailAddress` we defined earlier uses its policy.

### log

Enable the `log` feature to use the logger your application has installed.

```toml
[dependencies]
redactable = { version = "0.19", features = ["log"] }
```

You can send both a structured field and a short description of the same
failure to the logger.

```rust
use redactable::{Email, Redactable, SensitiveDual, warn};

#[derive(SensitiveDual)]
#[error("couldn't deliver to {recipient}")]
struct Rejected {
    #[sensitive(Email)]
    recipient: String,
    #[not_sensitive]
    smtp_code: u16,
}

let error = Rejected { recipient: "alice@example.com".into(), smtp_code: 550 };
let report = error.to_redacted();

assert_eq!(report.json()["smtp_code"], 550);
assert_eq!(report.text(), "couldn't deliver to al***@example.com");

warn!(delivery = report, summary:% = report; "{}", report);
```

`to_redacted()` saves the output in a `RedactedValue`. Here we reuse it
three times. A logger that supports Serde can record `delivery` as an
object. The `:%` on `summary` selects the text, and the message uses that
same text. If you only need one field, you can pass `error` directly.

### slog

To see what actually reaches a JSON log, let's write a record with
`slog-json` and read it back. This example uses the `slog` feature of
`redactable`, `slog` 2, `slog-json` 2 with `nested-values` and `tempfile` 3.

```rust
use std::io::{Read, Seek};
use std::sync::Mutex;

use redactable::{Secret, Sensitive, logging::Sink};
use slog::{Drain, Logger};

#[derive(Sensitive)]
struct Delivery {
    #[not_sensitive]
    attempt: u32,
    #[sensitive(Secret)]
    body: String,
}

let delivery = Delivery { attempt: 2, body: "Your receipt".into() };
let mut file = tempfile::tempfile().unwrap();

{
    let drain = slog_json::Json::default(file.try_clone().unwrap());
    let logger = Logger::root(Mutex::new(drain).fuse(), slog::o!());
    let sink = Sink::Slog(logger);
    redactable::info!(sink: &sink, delivery; "sending receipt");
}

file.rewind().unwrap();
let mut line = String::new();
file.read_to_string(&mut line).unwrap();
let record: serde_json::Value = serde_json::from_str(&line).unwrap();
assert_eq!(record["delivery"]["attempt"], 2);
assert_eq!(record["delivery"]["body"], "[REDACTED]");
assert!(!line.contains("Your receipt"));
```

Give event fields names distinct from the drain's `msg`, `level` and `ts` fields.
Also avoid names already used by the logger's context, such as a request ID.
Duplicate JSON keys can cause a reader to discard the message or context value.

If you're using `slog::info!` directly, select `slog_redacted_json()`
through `SlogRedactedExt` for a structured field. Passing a `Sensitive` or
`SensitiveDual` value straight to the native macro gives you a single
placeholder for the entire value.

### tracing

Does every type need a separate text format for tracing? A `Sensitive`
record already gives you compact JSON. This example checks the record and
shows how to send it to tracing. Enable the `tracing` feature and install
a subscriber in your application to see the event.

```rust
use redactable::{Email, Redactable, Sensitive, logging::Sink};

#[derive(Sensitive)]
struct Delivery {
    #[sensitive(Email)]
    recipient: String,
    #[not_sensitive]
    attempt: u32,
}

let delivery = Delivery { recipient: "alice@example.com".into(), attempt: 2 };
let record = delivery.redact_as_json();
assert_eq!(record["recipient"], "al***@example.com");
assert_eq!(record["attempt"].as_u64(), Some(2));

let sink = Sink::Tracing;
redactable::info!(sink: &sink, delivery; "sending receipt");
```

The difference is in what the subscriber receives. On stable tracing,
`delivery` is a string containing the JSON for the whole record. If the
subscriber writes that string into a JSON event, the inner quotes appear
escaped. The object returned by `redact_as_json()` still contains a
masked address and a numeric attempt count.

For a subscriber that understands `valuable`, enable `tracing-valuable`
and build with `--cfg tracing_unstable` to send nested values. See
[logging backends](docs/reference.md#logging-backends) for sink selection,
native adapters and feature requirements.

## Choosing what to use

| I want to… | Use |
| --- | --- |
| Inspect the fields of a redacted record | `Sensitive` and `redact_as_json()` |
| Send that record to a text log | `Sensitive` and `redact_as_string()` |
| Write a message using only a few fields | `SensitiveDisplay` |
| Keep the fields and write a separate message | `SensitiveDual` |
| Approve an existing serializer or formatter for a whole type | `NotSensitive` or `NotSensitiveDisplay` |
| Apply a policy inside a collection | A domain type or `SensitiveValue<T, P>` |
| Hide the collection, including its length | `#[sensitive(Secret)]` on the collection |
| Reuse one result across several destinations | `to_redacted()` |
| Have the compiler check the arguments to a logging call | A checked macro such as `redactable::info!` |

## Further reading

- [Reference](docs/reference.md) covers supported types, field rules, feature flags and output formats.
- [Contributing](CONTRIBUTING.md) explains how to work on the library and run the examples.
- [Application skills](https://github.com/sformisano/redactable/blob/main/.skillcatalog/README.md) help you apply and review Redactable in your project.
- [Changelog](CHANGELOG.md) covers releases and upgrades.

## License

[MIT](LICENSE.md)
