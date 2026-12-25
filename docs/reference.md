# Redactable reference

The [guide](../README.md) walks through a delivery, a receipt and the logs
they produce. Use this reference to check what a declaration requires and
what each destination receives.

| Question | See |
| --- | --- |
| Which trait bounds does my type need? | [Derives](#what-each-derive-generates) and [generic declarations](#generic-declarations) |
| What does a nested value look like? | [Producer composition](#producer-composition) and [wrapper contracts](#wrapper-contracts) |
| What does a policy reveal? | [Supported types](#supported-types), [custom policy formatting](#custom-policy-formatting) and [map keys](#map-key-output) |
| Can I use a different format for storage? | [Wire attributes](#wire-attributes) and [borrowed views](#borrowed-views) |
| What gets printed or logged? | [Text and Debug](#text-and-debug), [logging backends](#logging-backends) and [output and adapter contracts](#output-and-adapter-contracts) |
| How do I enable and verify an integration? | [Features](#features) and [testing redacted output](#testing-redacted-output) |

## What each derive generates

Each derive implements `Redactable`. Choose one per type. Rust permits only
one implementation of the trait for that type. The three sensitive derives
also implement `Debug`. None of the five implements `Serialize` for you.

| Derive | Diagnostic JSON | Text | Requirements |
| --- | --- | --- | --- |
| `Sensitive` | Selected fields | Compact JSON, with the single-field rules below | Every field has a decision |
| `SensitiveDisplay` | `{"message":text}` | Selected template | Referenced fields have decisions |
| `SensitiveDual` | Selected fields | Selected template | All fields, plus the template requirements |
| `NotSensitive` | Approved Serde output | Compact JSON | `Self: Serialize` |
| `NotSensitiveDisplay` | `{"message":text}` | Approved `Display` output | `Self: Display` |

`NotSensitive` and `NotSensitiveDisplay` reject field policies and leave
`Debug` to you. `NotSensitive` also implements `PublicMapKey`. Review the
whole output when you change a field, variant or formatter on either type.

### Field requirements

| Declaration | In a structured record | In a template |
| --- | --- | --- |
| `field: T` | `T: Redactable` supplies JSON | `T: Redactable` supplies text |
| `#[sensitive(P)] field: T` | `P: RedactionPolicy<T>` supplies a JSON string | The same policy supplies text |
| `#[not_sensitive] field: T` | `T: Serialize` supplies the entire value | `T: Display` for `{field}`, `T: Debug` for `{field:?}` |

For `SensitiveDual`, use the record column for every field and the template
column for each placeholder. A public field in both places needs both
capabilities. Check both outputs, since the serializer and formatter can
reveal different information.

`Sensitive` and `SensitiveDual` borrow the fields directly. They never call
the enclosing type's `Serialize`, `Clone`, constructor or validation code.
Marking a field `#[not_sensitive]` bypasses any policy on the child.
An undeclared raw field has no fallback to `Display`, `Debug` or `Serialize`.

## Producer composition

A producer is any type that implements `Redactable`. Import that trait to
call either method. Both take `&self` and work on `&dyn Redactable`.

- `redact_as_json()` returns an owned `serde_json::Value`. A structured child
  contributes its object or array directly. Access nested records with
  expressions such as `report["payments"][0]["amount"]`. Policy results
  and concealed fields are JSON strings.
- `redact_as_string()` returns an owned `String` with the selected template,
  policy text or compact JSON.

To reuse the selection across sinks, save a `RedactedValue` with `to_redacted()`.
A handwritten implementation needs only `fn to_redacted(&self) -> RedactedValue`.
The default methods select from that snapshot. Keep any overrides consistent
with the snapshot. Object key order can differ between renderings.

### JSON shapes

When you embed a child in a record, the parent uses the child's JSON.
A `SensitiveDisplay` child contributes `{"message":text}`. A `SensitiveDual`
child contributes its fields. A string containing serialized JSON stays a
string, even if its contents could be parsed as an object.

| Type | Diagnostic shape |
| --- | --- |
| Named struct | Object with Rust field names |
| Single-field tuple struct, simple transparent struct | The field's JSON |
| Multi-field or empty tuple struct | Array |
| Empty named struct | Empty object |
| Unit struct, `()`, `std::marker::PhantomData<T>` | JSON null |
| Enum | Unit variant name or one externally tagged object |
| `Option<T>` | `None` becomes null. `Some` forwards both channels |
| `Result<T, E>` | `{"Ok":...}` or `{"Err":...}`. Both types must be producers |
| `&T`, `&mut T`, `Box<T>`, `Rc<T>`, `Arc<T>` | The inner producer |
| `Vec`, `VecDeque`, arrays, borrowed and boxed slices, tuples of arity 1 to 4 | Arrays of producer outputs |
| `HashSet`, `BTreeSet` | One array entry per original member, even when outputs compare equal |
| `HashMap`, `BTreeMap` | Objects with [approved keys](#map-key-output) and producer values |

A single-field tuple struct or transparent struct delegates its text to
the field as well. A policy supplies unquoted text. A public string uses
compact JSON, including the surrounding quotes.

```rust
use redactable::{Redactable, Secret, Sensitive};

#[derive(Sensitive)]
struct Password(#[sensitive(Secret)] String);

#[derive(Sensitive)]
struct Label(#[not_sensitive] String);

assert_eq!(Password("private".into()).redact_as_string(), "[REDACTED]");
assert_eq!(Label("west".into()).redact_as_string(), r#""west""#);
```

### Collections and limits

A visible container can reveal structure, count, order, optional presence
and variant names. `Some(())`, `Some(None::<()>)` and `None::<()>`
all produce null. Use an explicit enum if the distinction matters. Hash
iteration order and JSON key order are unspecified. Compare parsed records.

Logging a collection directly includes every item. Use `RedactedList` to
visit only the first few. The result still discloses the number omitted.

```rust
use std::num::NonZeroUsize;
use redactable::{Redactable, RedactedList, Secret, SensitiveValue};

let items = [10, 20, 30].map(SensitiveValue::<u32, Secret>::from);
let sample = RedactedList::new(&items, NonZeroUsize::new(1).unwrap());
assert_eq!(sample.redact_as_json(), serde_json::json!({
    "items": ["[REDACTED]"],
    "omitted": 2
}));
```

An item limit leaves the number of bytes, depth and work per item unbounded.
Use a bounded summary for cyclic graphs. Cells and locks have no implicit producer.
Take an application-controlled snapshot or use whole-field `Secret`.

### Generic declarations

The derive uses the declaration's bounds. A missing bound fails at the
definition even if the application never requests output. Use `T: Redactable`
for delegation, `T: Serialize` for public structured fields and
`P: RedactionPolicy<T>` for a generic policy. A `Secret` field requires no
capability of its inner type. The compiler resolves aliases and qualified
paths. Recursive types need ordinary indirection. A standard `PhantomData<T>`
marker carries no value and requires no bound on `T`. A type with the same
name from another module must supply its own diagnostic representation.

```rust
use redactable::{Redactable, Secret, Sensitive, SensitiveValue};

#[derive(Sensitive)]
struct Node<T: Redactable> {
    item: T,
    next: Option<Box<Node<T>>>,
}

let node = Node { item: SensitiveValue::<_, Secret>::from(42), next: None };
assert_eq!(node.redact_as_json(),
           serde_json::json!({"item": "[REDACTED]", "next": null}));
```

### Borrowed views

When storage fixes the shape or an audience only needs a subset, select the
fields on a temporary view. Store the original business type. A saved
`RedactedValue` owns its selected output and has no deserializer or mutable
view. Its `Serialize` implementation emits diagnostic JSON.

```rust
use redactable::{Redactable, RedactedValue, Secret, Sensitive};

struct Session {
    bearer: Vec<u8>,
    region: String,
}

impl Redactable for Session {
    fn to_redacted(&self) -> RedactedValue {
        #[derive(Sensitive)]
        struct Summary<'a> {
            #[not_sensitive]
            region: &'a str,
            #[sensitive(Secret)]
            bearer: &'a [u8],
        }
        Summary { region: &self.region, bearer: &self.bearer }.to_redacted()
    }
}

let session = Session { bearer: vec![1, 2, 3], region: "west".into() };
assert_eq!(session.redact_as_json(),
           serde_json::json!({"region":"west","bearer":"[REDACTED]"}));
```

A view can omit the bearer entirely if observers should not learn its name.
A manual producer, policy or explicitly approved serializer can disclose any
information it can access. Audit these boundaries in application code.

## Supported types

`Secret` accepts every field type. Signed and unsigned integers of every
width, floats, booleans, characters, strings, JSON values, collections,
references and user-defined values all produce one string, `[REDACTED]`.
The policy never inspects the input. This includes `false`, zero, an empty
collection, `None` or an error. A public string containing the marker has
the same spelling. A placeholder carries no evidence of what produced it.
Use typed application metadata if the distinction is important.

Public structured values follow Serde JSON semantics. Ordinary numbers and
booleans retain their kinds. Non-finite floats can become null and very large
integers can fail conversion, depending on the serializer and enabled features.
A public character is a JSON string. Review field types in search indexes,
dashboards and schema validators before deploying a change.

### Custom policy formatting

Implement `RedactionPolicy<T>` for your local policy. Its
`fn redact(value: &T) -> Cow<'_, str>` returns the complete selected text.
A policy result is a JSON string with unquoted root text. Use a producer for
objects or typed numeric results. See the [policy example](../README.md#custom-policies).

The built-in partial text policies support `String`, `str`, `&str` and
`Cow<str>`. Their `policy()` functions return a `TextRedactionPolicy` for
direct use with `apply_to`.

| Policy | Visible portion for long text |
| --- | --- |
| `Email` | Up to two local characters and the domain after the last `@` |
| `Pii` | Last two characters |
| `BlockchainAddress` | Last six characters |
| `CreditCard`, `PhoneNumber`, `Token`, `IpAddress` on text | Last four characters |

A short input that fits entirely inside the keep window is fully masked.
For `Email` the window applies to the local part only. For example,
`ab@example.com` becomes `**@example.com`. The domain remains visible.
An empty input produces the placeholder. Positions count Unicode scalar values.
`Email` treats an input without `@` as a prefix selection. These algorithms
do not validate syntax. A domain, suffix or masked string length can itself
identify a person. Choose `Secret` whenever that disclosure is unnecessary.

For custom text use `TextRedactionPolicy::keep_first`, `keep_last`,
`mask_first`, `mask_last`, `email_local` or `full_with`. You can also use
the `KeepConfig`, `MaskConfig` and `EmailConfig` builders. Review any custom
placeholder for information it might reveal.

With `ip-address`, `IpAddress` also accepts `Ipv4Addr`, `Ipv6Addr`, `IpAddr`
and `SocketAddr`. It retains the final IPv4 octet or final native IPv6 segment.
IPv4-mapped IPv6 uses the IPv4 rule. Socket formatting retains the port and
may expose the IPv6 scope. Use `Secret` to hide all address metadata.

A partial leaf policy does not distribute over containers. For a visible list
use `Vec<SensitiveValue<String, Email>>` or a domain newtype. A custom policy
can deliberately implement the exact container type and takes responsibility
for the whole output, including keys.

## Map key output

An implicit map requires `K: PublicMapKey + Serialize` and `V: Redactable`.
Raw strings and integers do not qualify. Review keys even when values are
redacted. A key can be a private account ID. Use a reviewed key newtype,
hide the entire map or project an entry sequence with separate decisions.

```rust
use redactable::{NotSensitive, Redactable, Secret, SensitiveValue};
use std::collections::BTreeMap;

#[derive(Eq, PartialEq, Ord, PartialOrd, serde::Serialize, NotSensitive)]
struct Region(String);

let counts = BTreeMap::from([
    (Region("west".into()), SensitiveValue::<_, Secret>::from(35))
]);
let output = counts.redact_as_json();
assert_eq!(output.as_object().unwrap().values().next().unwrap(), "[REDACTED]");
```

Producer maps accept strings, booleans and JSON integers representable as
`i64` or `u64`. Invalid keys discard the staged record in both configurations.
Without masking, duplicate rendered keys also discard the record.
With `mask-map-keys`, producer maps assign distinct `[REDACTED-KEY-0]`,
`[REDACTED-KEY-1]` and subsequent labels by iteration position.
Never use these labels for correlation.

The feature also masks map keys wherever raw Serde enters structured output,
including public fields, `NotSensitive` and `BypassJsonRedaction`. Typed
struct and variant labels remain visible. JSON objects, raw JSON fragments
and flattened fields emitted as map entries lose their original keys.
Strings containing JSON are ordinary text. Values remain subject to the
original field decision. A masking feature cannot make a raw JSON value
safe to publish.

Embed a child producer or a saved snapshot directly to preserve its labels.
Converting a snapshot into a generic JSON object and publishing it again
creates a fresh raw boundary. The feature can mask those keys again. Cargo
feature unification can enable masking throughout a dependency graph.

## Wire attributes

The structured sensitive derives accept `#[serde(transparent)]` only on a
one-field struct. They accept `crate`, `default`, `alias`, `from`, `try_from`,
`deny_unknown_fields`, `skip_deserializing`, `deserialize_with`, `borrow`
and `expecting`. Serde validates its own declarations.

Other Serde settings on these types are rejected, including renaming, tags,
flattening, skipping, conditional omission and serialization hooks. A silent
shape change can reveal an omitted field. Put wire-specific settings on the
wire type and derive a separate diagnostic view when necessary.
A manual owner serializer can use any format. Sensitive diagnostics never
invoke it. Review this distinction when a manual serializer omits fields.

## Text and Debug

`SensitiveDisplay` and `SensitiveDual` read `#[error("...")]` or a doc comment
on a struct or on each enum variant. The explicit template wins. Use field
names or contiguous positional indices starting at zero. Use ordinary
Display or Debug formatting, including fixed width and precision. Dynamic
formatting parameters and numeric format traits are rejected.

A template uses delegated text, the policy string, or the explicitly public
field's own `Display` or `Debug` as requested. Debug formatting can quote
selected strings. Both template derives use the selected template for their
standalone `Debug`. They do not generate raw `Display`.

```rust
use redactable::{Email, Redactable, Sensitive, SensitiveDisplay};

#[derive(Sensitive)]
struct EmailAddress(#[sensitive(Email)] String);

#[derive(SensitiveDisplay)]
#[error("delivery to {0}")]
struct Delivery(EmailAddress);

let delivery = Delivery(EmailAddress("alice@example.com".into()));
assert_eq!(delivery.redact_as_string(), "delivery to al***@example.com");
assert_eq!(delivery.redact_as_json(),
           serde_json::json!({"message":"delivery to al***@example.com"}));
```

Plain `Sensitive` uses conservative `Debug`. It includes the type and selected
structure, uses the approved serializer for public fields, and hides every
policy result including partial ones. It recurses into typed structured
children and producer collections. A saved value, manual producer, erased
producer or pointer without a conservative implementation becomes a marker.
This path never falls back to a child's raw formatter. Review the full public
serializer even if the field's own `Debug` hides data.

## Wrapper contracts

- `SensitiveValue<T, P>` applies `P` to a value or container element. Its
  standalone `Debug` hides the entire value. Comparisons, ordering, hashing,
  cloning, default construction and Serde operate on `T`. The policy type
  needs none of those traits. `expose`, `expose_mut` and `into_inner`
  deliberately access the original input.
- `BypassDisplayRedaction` and `BypassDebugRedaction` explicitly authorize
  the corresponding formatter. Their wire Serde delegates to the original
  data. `BypassJsonRedaction(&value)` authorizes its serializer. Use
  `BypassRedactionExt` for `bypass_display()` and `bypass_json()`.
  Avoid bypasses on an enclosing object just to make a field compile.
- `RedactedValue` reuses saved output. `text()` and `json()` return owned
  results. Text-only JSON uses a `message` envelope. JSON-only text is
  compact JSON, including quotes around public strings.

## Logging backends

Configure the backend, then use `trace!`, `debug!`, `info!`, `warn!` or
`error!` from Redactable. The default route is the installed `log` logger
when the feature is present. Otherwise logging remains disabled until a sink
is selected. Call `logging::set_sink` once at startup for a process default,
or pass `sink: &sink` for one call. A second call to `set_sink` returns
`SetSinkError`. The example uses the `tracing` feature. Install a subscriber
to observe the event.

```rust
use redactable::{BypassRedactionExt, info, logging::Sink};
let sink = Sink::Tracing;
let attempts = 3_u32;
info!(sink: &sink, count = attempts.bypass_json(); "retry scheduled");
```

Use unique field names. `message` is reserved. Name message arguments
explicitly instead of relying on implicit captures.

| Argument to a checked macro | What the macro selects |
| --- | --- |
| `delivery` or `record = delivery` | Diagnostic JSON |
| `record:% = delivery` or `record:? = delivery` | Diagnostic text |
| `"sending {}", delivery` | Diagnostic text formatted as a string |

The backend determines how a subscriber or drain receives that selection.

| Destination | Structured field | Text |
| --- | --- | --- |
| `log` | Checked fields or `LogRedactedExt::log_redacted_json` with a Serde-aware logger | Checked message or text selector |
| `slog` | Checked fields or `SlogRedactedExt::slog_redacted_json` with a nested-value drain | `slog_redacted()` |
| `tracing` | Checked fields use compact JSON strings on stable tracing, nested values with `tracing-valuable` and `--cfg tracing_unstable` | `tracing::TracingRedactedExt::tracing_redacted` |

A direct native slog field for `Sensitive` or `SensitiveDual` emits a fixed
placeholder. Native `NotSensitive` uses its approved JSON with key protection.
Native display derives emit their selected text. A text-only snapshot used
directly with slog emits a string. Use `slog_redacted_json()` for its
`message` object. With Valuable, numbers beyond the supported numeric range
travel as strings so the subscriber can retain every digit.
Do not pass the original value to unchecked backend macros when you need the
declared diagnostic representation.

### Output and adapter contracts

`redact_as_string()` can render a structured record into a private string
without building an entire JSON tree. Public Serde fields use the JSON
value model. A manual or erased child can produce a snapshot during
formatting. For a `SensitiveDual` record, `redact_as_json()` skips the
record's template and `redact_as_string()` selects the template.

References, `Box`, `Rc` and `Arc` forward direct calls to the inner producer.
When nested in structured records, they request the inner producer's JSON.
A long chain of boxed nodes can repeatedly copy each subtree.
Use a bounded view for deep trees.
These pointers appear as a marker in a containing record's `Debug`.
Pointers to slices use the collection implementation and visit each item.

Checked macros select from `to_redacted_cow()` for each argument. Use a
snapshot to avoid repeating work across fields or sinks. A dual producer
can evaluate a policy separately for text and JSON. Keep policies
deterministic and free of side effects.

### What happens if output fails?

If a serializer or formatter returns an error, Redactable discards the
partial output and substitutes `[REDACTED]`. It also discards the error
description, which can include private input. A failure while writing a
record can therefore hide the entire record. A `SensitiveDual` value can
still supply a successful message if its structured output fails, or vice
versa. Panics, independent logging, hostile serializers, error sources
and failures in the receiving backend remain outside the guarantee.

## Features

| Feature | Effect |
| --- | --- |
| `policy` | Built-in text policies and policy trait |
| `redaction` | Derives, producers, adapters and field policies. Enabled by default with `policy` |
| `json` | Enables `redaction`, which already includes JSON |
| `mask-map-keys` | Protect structured map keys at entry |
| `log`, `slog`, `tracing` | Enable the corresponding checked and native integrations. The tracing integration requires `tracing` 0.1.43 or later |
| `tracing-valuable` | Enable tracing's structured integration with unstable tracing |
| `testing` | With `redaction`, enable the shape assertion helper |
| `ip-address` | Typed IP and socket policy |
| `chrono`, `time`, `uuid` | Enable Serde support for explicitly public fields of those types |
| `extras` | All three Serde integrations and `ip-address` |

## Testing redacted output

Use distinct sample values for private fields. Check the original Serde
output, diagnostic JSON, text, `Debug` and the record your backend writes.
Compare parsed JSON objects so key order doesn't affect the result.

For instance, if a log must include an attempt count and hide a body,
assert both facts. A test that only looks for the absence of the body
would pass if the logger dropped the entire record. Try empty inputs and
each variant as well.

With `testing` and `redaction`, `testing::assert_json_shape` checks object
keys, array lengths and scalar kinds against the original. Pass JSON Pointer
paths for deliberately opaque nodes. A secret number or list changes kind,
so mark its field opaque and separately assert its exact marker. The helper
does not validate the confidentiality of any string.
