# Redactable reference

This page covers the contracts behind the examples in the [README](../README.md).
Start there for the derive walkthrough and logging examples.
The README's [disclosure decision](../README.md#choose-what-diagnostics-retain)
owns the audience and confidentiality choices; this reference defines the mechanisms.

## Contents

- [What each derive generates](#what-each-derive-generates)
- [Generated Debug and ordinary Display](#generated-debug-and-ordinary-display)
- [Low-level traversal](#low-level-traversal)
- [Manual formatters](#manual-formatters)
- [Generic declarations](#generic-declarations)
- [Custom policy formatting](#custom-policy-formatting)
- [Types that implement `Drop`](#types-that-implement-drop)
- [Output and adapter contracts](#output-and-adapter-contracts)
- [Bounded list output](#bounded-list-output)
- [Wrapper contracts](#wrapper-contracts)
- [Migrating a local compatibility wrapper](#migrating-a-local-compatibility-wrapper)
- [Supported types](#supported-types)
- [Advanced derive options](#advanced-derive-options)
- [Precedence and edge cases](#precedence-and-edge-cases)
- [Testing redacted output](#testing-redacted-output)
- [Upgrading](#upgrading)

## What each derive generates

| Derive | Use | Requirements for `ToRedacted` | Structured input | `ToRedacted` output | `Debug` |
|---|---|---|---|---|---|
| `Sensitive` | Structured values | `Clone + Serialize` | `Redactable` | Redacted JSON | Redacted |
| `SensitiveDisplay` | Text output | A template | - | Redacted template text | Redacted |
| `SensitiveDual` | Both paths | `Clone + Serialize` and a template | `Redactable` | Redacted template text *and* redacted JSON | Redacted |
| `NotSensitive` | Explicitly non-sensitive structured values | `Serialize` | `Redactable` | Raw JSON, declared public | Not generated |
| `NotSensitiveDisplay` | Explicitly non-sensitive values on both paths | The type's own `Display` | `Redactable` | Raw `Display` text, declared public | Not generated |

The sensitive derives also generate the integrations enabled by `slog` and
`tracing`. Generated `Debug` keeps production redaction in every build.

### Non-sensitive derives

`NotSensitive` generates:

- `RedactableWithMapper`: no-op passthrough (the type has no sensitive data)
- `Redactable`: the derive is an explicit declaration, so the type may be
  redacted and used inside sensitive containers
- `PublicMapKey`: the type declares that its complete key representation may be retained
- `ToRedacted`: emits the raw value as JSON, which is what the declaration
  claims is public (requires `Serialize` on the type)
- `slog::Value` and `SlogRedacted`: serializes the explicitly non-sensitive
  value directly as structured JSON (when `slog` is enabled; requires
  `Serialize` on the type)
- `TracingRedacted`: when `tracing` feature is enabled

`NotSensitiveDisplay` generates:

- `RedactableWithMapper`: no-op passthrough (allows use inside `Sensitive` containers)
- `Redactable`: the derive is an explicit declaration, so the type may be
  redacted and used inside sensitive containers
- `RedactableWithFormatter`: delegates to `Display::fmt` (allows use inside `SensitiveDisplay` containers)
- `ToRedacted`: emits the type's `Display` text as its declared output
- `slog::Value` and `SlogRedacted`: when `slog` feature is enabled
- `TracingRedacted`: when `tracing` feature is enabled

## Generated Debug and ordinary Display

`Sensitive` generates structural `Debug`. A field annotated with
`#[sensitive(Policy)]` prints the fixed string `"[REDACTED]"`, regardless of the
policy. Other fields use their own `Debug`, including fields whose types declare
redaction. This does not run structural traversal first.

A `Sensitive` field that holds `serde_json::Value` directly, through an alias,
or inside a traversed container requires an explicit declaration. Here
structural redaction masks each JSON value in the vector. Generated
`Debug` masks the annotated field as a whole.

```rust
use redactable::{Redactable, Secret, Sensitive};
use serde_json::{Value, json};

type Payload = Value;

#[derive(Clone, serde::Serialize, Sensitive)]
struct Record {
    #[sensitive(Secret)]
    payloads: Option<Vec<Payload>>,
    #[not_sensitive]
    status: Payload,
}

let record = Record {
    payloads: Some(vec![json!({"token": "example-secret"}), Value::Null]),
    status: json!({"code": 200}),
};
assert!(!format!("{record:?}").contains("example-secret"));
let redacted = record.redact();
assert_eq!(redacted.payloads, Some(vec![json!("[REDACTED]"); 2]));
assert_eq!(redacted.status, json!({"code": 200}));
```

To publish selected fields from an opaque payload, build a
[typed diagnostic view](../README.md#json-payloads-need-an-output-view).
A public declaration exposes the JSON values of future fields as well.

`SensitiveDisplay` and `SensitiveDual` generate `Debug` from their redacted
template. That output includes any fragments retained by the policies and any
public fields referenced by the template. These rules do not change in consumer
tests or with the `testing` feature.

None of the five derives generates ordinary `Display` or `std::error::Error`.
A separate implementation controls those paths. For example, `thiserror`
formats the original fields even when it shares a template with
`SensitiveDisplay`. A handwritten `Display` can delegate to redacted formatting;
its behavior depends on that implementation, not the sensitive derive.

## Low-level traversal

Bare leaves do not implement `Redactable`, so calling `.redact()` on a `String`
is a compile error. The free `redact(value)` function uses the lower-level
mapper and can leave a raw leaf unchanged. It is not a logging boundary.
Declarations come from derives, supported manual implementations, and explicit wrappers.
`#[not_sensitive]` skips traversal. Bounds for the selected output still apply.
For example, `Sensitive`'s `ToRedacted` implementation requires `Serialize` on the containing type.

`NotSensitive` also skips nested traversal: its producer serializes the borrowed
original. A nested type's `Sensitive` annotations do not alter its `Serialize`
implementation, so they do not run through an enclosing `NotSensitive` producer.

## Manual formatters

A handwritten formatter declares itself by implementing the public
`redactable::DeclaredFormatting` marker trait with `RedactableWithFormatter`.
Constant templates and omitted fields need no formatting declaration.
`SensitiveDual` also checks every structural field, including fields its template omits.

The declaration is an author assertion. It admits the local type as an
unannotated template field. It does not inspect the formatter or validate what
the formatter writes. A declaration also does not admit raw values at a logging
or producer boundary.

```rust
use std::fmt::{Formatter, Result as FmtResult};

use redactable::{DeclaredFormatting, RedactableWithFormatter, SensitiveDisplay};

struct PublicSummary(&'static str);

impl RedactableWithFormatter for PublicSummary {
    fn fmt_redacted(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.write_str(self.0)
    }
}

impl DeclaredFormatting for PublicSummary {}

#[derive(SensitiveDisplay)]
#[error("{summary}")]
struct Event {
    summary: PublicSummary,
}

let event = Event { summary: PublicSummary("request accepted") };
assert_eq!(event.redacted_display().to_string(), "request accepted");
```

## Generic declarations

`Sensitive`, `SensitiveDisplay`, and `SensitiveDual` check their required field
operations under the type's declared bounds. Missing capabilities reject the
definition, even when no method or formatting operation is called.

Traversal impls carry exactly the declared bounds. Formatting impls retain
inferred complete-type `Display` and `Debug` bounds for `#[not_sensitive]`
template fields. A formatter on `&T` alone does not satisfy these conditional
impl bounds. The formatting body is checked once under the declared bounds,
including when the conditional impl delegates to a hidden helper.

The derives add no inferred redaction or policy-formatting predicates that
repeat a concrete field's missing declaration at each impl. This does not
guarantee one diagnostic per field. Other missing bounds can produce additional
errors, and formatting errors can point at the derive or template.

These checks cover field operations. For generic `Sensitive` and `SensitiveDual`
types, the generated `ToRedacted` implementation requires `Clone + Serialize` on
the complete type. Consuming `.redact()` can remain available when those output
bounds are unmet. Concrete types must satisfy these bounds when the derive expands.

Common declaration bounds are:

| Field use | Declaration bound |
|---|---|
| Unannotated structural `value: T` | `T: Redactable` |
| Key `K` in a structurally traversed map | `K: PublicMapKey`, in addition to the map's usual bounds |
| Unannotated referenced template field | Complete field type implements `DeclaredFormatting` |
| `#[sensitive(P)]` with `{value}` | Complete field type implements `PolicyDisplay<P>` |
| `#[sensitive(P)]` with `{value:?}` | Complete field type implements `PolicyDebug<P>` |
| Policy field used in both template forms | Both policy formatting bounds |
| Explicitly public template field | Ordinary `Display`, `Debug`, or both, as used |

`PolicyDisplay<P>` and `PolicyDebug<P>` describe the policy's redacted output.
They do not require the original payload to implement those ordinary formatters.
For a generic policy on a concrete field, use a complete-type bound such as
`u32: PolicyDisplay<P>`. Scalars support `Secret`; bare typed IPs support
`IpAddress`, including `SocketAddr` with its port preserved.

The structural half of `SensitiveDual` also needs each annotated field's
consuming policy operation, expressed by `__private::PolicyField<P>`.
Formatting bounds alone do not supply that operation.

Requirements apply to complete field types. `std::marker::PhantomData<T>` does
not impose redaction on `T`. Maps keep their keys and check their key type
separately from the values.
The [recursion override](#advanced-derive-options) suppresses inferred formatting
bounds; actual field operations still need to compile under the original declaration.

## Custom policy formatting

The [README custom-policy example](../README.md#custom-policies) defines a
custom `RedactionPolicy`. The [foreign-type example](../README.md#foreign-types)
shows the supported wrapper route: implement `SensitiveWithPolicy<P>` for the
custom value, then carry it as `SensitiveValue<T, P>`.

Use `PolicyFormat` for a custom leaf in a `#[sensitive(P)]` template field.
Its `Output` must implement
`RedactableWithFormatter` for `{value}` or `Debug` for `{value:?}`. Each mode
must render already-redacted data.

```rust
use std::fmt::{Debug, Formatter, Result as FmtResult};

use redactable::{
    PolicyFormat, PolicyFormattingOutput, RedactableMapper, RedactableWithFormatter,
    RedactionPolicy, Secret, SensitiveDisplay,
    policy::RecursivePolicyKind,
};

struct AccountNumber(String);
struct RedactedAccount(String);

impl RedactableWithFormatter for RedactedAccount {
    fn fmt_redacted(&self, f: &mut Formatter<'_>) -> FmtResult {
        write!(f, "account({})", self.0)
    }
}

impl Debug for RedactedAccount {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_tuple("RedactedAccount").field(&self.0).finish()
    }
}

impl<P: RedactionPolicy<Kind: RecursivePolicyKind>> PolicyFormat<P> for AccountNumber {
    type Output = RedactedAccount;

    fn apply_policy_for_formatting<M>(
        &self,
        _mapper: &M,
    ) -> PolicyFormattingOutput<Self::Output>
    where
        M: RedactableMapper,
    {
        PolicyFormattingOutput::Value(RedactedAccount(P::policy().apply_to(&self.0)))
    }
}

#[derive(SensitiveDisplay)]
#[error("{number}")]
struct Transfer {
    #[sensitive(Secret)]
    number: AccountNumber,
}

let transfer = Transfer { number: AccountNumber("12345678".into()) };
let rendered = transfer.redacted_display().to_string();
assert_eq!(rendered, "account([REDACTED])");
assert!(!rendered.contains("12345678"));
```

`PolicyFormat` supports the sealed text and secret recursive policy kinds.
`IpAddressPolicyKind` is not a recursive policy kind. `RedactableMapper` is a
public support trait for the method bound. Its `map_scalar` method has a
`ScalarRedaction` bound. That bound governs scalar mapping inside a mapper. It
does not declare custom values eligible for derive fields, producers, or logging.

Library containers forward to their contents and propagate a nested `RefCell`
borrow conflict as `<borrowed>`. Custom containers must preserve
`PolicyFormattingOutput::Borrowed`. Use `PolicyFormattingOutput::map` to
transform successful output while preserving that state.
`PolicyFormat` does not validate custom output or catch panics.

To migrate an older `fmt_policy_display` or `fmt_policy_debug` override, apply
the policy first and return an owned output newtype. Implement
`RedactableWithFormatter` for `{value}` or `Debug` for `{value:?}`, according to
the modes you support. Keep only the redacted projection in that newtype.
Display and Debug may use different redacted representations.

## Types that implement `Drop`

`Sensitive` and `SensitiveDual` do not support containers that implement `Drop`.
This restriction also applies when every field implements `Copy` and the derive
compiles. Consuming `.redact()` drops the original container; the returned
container is dropped separately. A non-`Copy` field usually causes compilation
to fail with E0509.

The restriction is on the derived container itself. A type that does not
implement `Drop` can still derive `Sensitive` when its fields have their own
drop behavior, provided those fields satisfy the usual traversal bounds.

## Output and adapter contracts

Values that implement `ToRedacted` are called producers. All five derives
provide this implementation. A custom implementation can delegate to
`BypassDisplayRedaction`, `BypassDebugRedaction` or `BypassJsonRedaction`.
Use `BypassDisplayRedaction(text)` for public summary text you compose yourself,
including empty text.
A type with a derive-generated implementation cannot also define a handwritten one.
Use a separate log-view type for a different projection.

A bare `String` does not declare logging output. Use a derive, an explicit
public wrapper, or an existing producer through the composition rules below.
Use `RedactedList` for a [bounded slice of producers](#bounded-list-output).

| Method | Required bounds |
|---|---|
| `.to_redacted()` | `ToRedacted` |
| `.to_redacted_cow()` | `ToRedacted` |
| `.log_redacted_json()` | `ToRedacted` |
| `.slog_redacted()` | `ToRedacted + Sized` |
| `.slog_redacted_json()` | `ToRedacted` |
| `.tracing_redacted()` | `ToRedacted` |
| `.tracing_redacted_debug()` | `Redactable + Clone + Debug` |
| `.tracing_redacted_valuable()` | `Redactable + Clone + Valuable` |
| `.into_tracing_redacted_debug()` | `Redactable + Debug` |
| `.into_tracing_redacted_valuable()` | `Redactable + Valuable` |

`.to_redacted()`, `.to_redacted_cow()`, `.log_redacted_json()`, `.slog_redacted_json()`, and
`.tracing_redacted()` also accept unsized producers, including `&dyn ToRedacted`.
`.slog_redacted()` retains its `Sized` requirement.

### Producer composition

Structural `Redactable` traversal applies field policies and returns a value of
the same type. The forwarding implementations below reuse the inner producer's
declared text and JSON. `to_redacted()` returns an owned value, while
`to_redacted_cow()` can borrow a stored one. A type can implement either trait
independently.

| Producer | Required bounds | Output |
|---|---|---|
| `Option<T>` | `T: ToRedacted` | `Some(value)` delegates to `value`; `None` produces JSON `null` |
| `()` | None | JSON `null` |
| `&T`, `&mut T`, `Box<T>`, `Rc<T>`, `Arc<T>` | `T: ToRedacted + ?Sized` | Delegate to the referenced producer |

Delegation preserves the complete `RedactedValue`, including distinct text and
JSON from a dual producer. It does not format, serialize, clone, or structurally
redact the source itself. It adds no `Clone`, `Serialize`, `Display`, `Debug`, or
`Redactable` requirement. The inner producer still performs its own work.
Mutable references delegate through a shared borrow; delegation does not mutate
the source. Unsized referents such as `dyn ToRedacted` are supported.

The null output has `json() == serde_json::Value::Null` and `text() == "null"`.
No option tag or nesting depth is retained. `None::<Option<()>>`, `Some(None::<()>)`,
and `Some(Some(()))` therefore produce the same output.
Likewise, `Some(value)` is indistinguishable from `None` when `value` produces only JSON null.
A producer with JSON null and separate text retains that text inside `Some`.
Use a dedicated log-view type when the distinction matters.

Only an existing producer can be forwarded. `Option<String>` and `Box<String>`
remain rejected, including an absent `None::<String>`.
Collections, slices, arrays, non-unit tuples, and `Result` do not gain producer
implementations from their contents. Use `RedactedList` for an explicit item
limit, or a dedicated log-view type to choose a representation.

### Map-key output

A `HashMap<K, V>` or `BTreeMap<K, V>` traversed by `Sensitive` or
`SensitiveDual` requires `K: redactable::PublicMapKey`. This applies to nested
maps and to map fields annotated with `#[sensitive(Secret)]` or a text policy.
Structural redaction keeps the keys as supplied and processes each value.
Both `apply_policy::<Secret, _>(map)` and `apply_policy_ref::<Secret, _>(&map)`
return an owned map and require the same public key declaration.

String and integer keys qualify directly. For a public custom key you own,
derive `NotSensitive`. A manual `impl PublicMapKey for MyKey {}` declares
only its use as a public key. For a reviewed public foreign key, use
`BypassRedaction<K>` as the key type. An unwrapped `serde_json::Value`, an
undeclared custom key, or a key deriving only `Sensitive` or
`NotSensitiveDisplay` fails the bound. Declaring the whole map field
`#[not_sensitive]` skips traversal and publishes its values too. Use that
declaration only for a wholly public map.

For private keys, a sequence of typed entries lets you apply a field policy
to the key and keep useful information about its value. For string keys
such as a customer's email address, the type alone cannot establish whether
the contents are public. Display-only `SensitiveDisplay` templates still use
their existing formatting bounds and can print keys through ordinary `Debug`.

Enable `mask-map-keys` to replace map keys with positional names when a
`Sensitive` or `SensitiveDual` producer serializes JSON. The feature also
affects compact text derived from that JSON. The structural key bound applies
with either feature setting. With masking disabled, each retained key must
also serialize as a valid JSON object key for JSON output to succeed.

Masking follows the typed serializer's Serde calls, before JSON loses the
distinction between a map key and a struct field name. Each map receives positional keys
`[REDACTED-KEY-0]`, `[REDACTED-KEY-1]`, and so on. Nested maps are masked too;
names emitted through `SerializeStruct`, `SerializeStructVariant` and the
serializer's variant methods remain visible. `#[serde(flatten)]` uses
`SerializeMap`, so all its object keys are masked, including ordinary fields
beside the flattened field. An internally tagged newtype containing a map also
emits its tag as a map key; that key is masked while the variant-name value
remains. Each index identifies one entry in the source map's traversal order.
The resulting JSON object retains the entries. Its iteration and serialized key
order depend on the JSON map implementation. For example, the default sorted
map orders `[REDACTED-KEY-10]` before `[REDACTED-KEY-1]`. Hash-map
iteration order can also change between runs.

When Serde emits a `serde_json::value::RawValue` as raw JSON, the masker
parses it into a `serde_json::Value` and replaces the keys in each resulting
object, including objects inside arrays. `RawValue` requires
`serde_json/raw_value`. Duplicate keys, reserved representations, and numeric
precision follow Serde JSON's parsing rules.

Applying `#[serde(flatten)]` directly to a `RawValue` field emits the fragment
as a string in a map entry. Key masking preserves string contents, including
private keys inside JSON-looking text. To mask those keys, keep the fragment in
a named field without `flatten`, or parse it into a JSON object before flattening
it. Flattening an ordinary struct that contains a named `RawValue` field
preserves the raw fragment as JSON, so the masker still reaches its object keys.

Every map key inside that sensitive producer is masked, including maps in
`#[not_sensitive]` fields or `BypassRedaction` fields. These field declarations
still control value traversal, but do not exempt keys from serialization-time
masking. A whole `NotSensitive` producer or a `BypassJsonRedaction` producer
keeps the raw JSON explicitly declared public. Display and debug bypasses also
keep their declared text.

This feature does not change `.redact()`, generated `Debug`, template text,
`SensitiveDisplay`, ordinary Serde serialization, schema generation, or
`serialize_redacted_json` called directly. Review template map keys separately:
their `Debug` implementation still controls what they reveal. A `SensitiveDual`
value keeps its template text and carries the masked JSON separately.

Cargo unifies this feature across users of the same resolved runtime package.
Once enabled, every `Sensitive` or `SensitiveDual` producer from that package
uses key masking. These producers clone and redact the source when they build
the snapshot. Serializing the stored snapshot by reference borrows its JSON.
Calling `.json()` returns an owned copy.

### When adapters run

`to_redacted()` borrows its receiver and returns an owned `RedactedValue`.
The result retains no reference to the source and has no public constructor,
`From`, or `Deserialize` implementation.

The checked level macros use the application's installed `log` logger by
default when the `log` feature is enabled. Call `logging::set_sink` once to
choose a backend for the process. A second call returns `SetSinkError`.
An explicit `sink:` selects the destination for one event and is evaluated
once. With `log` disabled, calls without a `sink:` before registration skip
their fields and message arguments.

The native backend controls when field and message expressions run. The global
`log` level filter and slog's compile-time level filter can skip them entirely.
A logger's target filter or a slog drain can discard the record after its
expressions run. Tracing can skip a disabled callsite, although a configured
logging bridge can still request the event. Keep side effects outside logging
expressions when the application depends on them.

Each supplied value uses `ToRedacted::to_redacted_cow()`. Its default calls
the existing producer.
A saved `RedactedValue` returns a borrow, including through references,
`Some`, `Box`, `Rc`, and `Arc`.

A plain field uses the producer's JSON. `log` and synchronous slog serialization
can borrow stored JSON directly. A slog drain that queues fields can request
an owned copy. Stable tracing writes compact JSON into a string. With
`tracing-valuable` and `--cfg tracing_unstable`, tracing visits nested objects
and arrays. Ordinary JSON numbers stay numeric. With
`serde_json/arbitrary_precision`, a decimal whose spelling changes on a
round trip through a finite float (such as `1.00`) is emitted as its original
text. Both `:%` and `:?` borrow stored text when available. They render compact
JSON into a string for a JSON-only producer.

In `info!(user; "signed in")`, `user` is shorthand for `user = user`.
Each field supplied must have a unique name other than `message`.
Format arguments use the same declared text as a text field. For example,
`info!(user; "handled {}", job)` records a structured user and formats the
job's text. `{:?}` quotes and escapes that text using Rust's string
formatting. Supply named arguments explicitly as `info!("{id}", id = job)`.

Inherited logger context, span fields, subscriber-added attributes, and
forwarding through bridges such as `tracing/log-always` follow the
application's configuration.

`.log_redacted_json()`, `.slog_redacted_json()`, and `.tracing_redacted()` run
the producer at the call.
`.slog_redacted()` holds a reference and runs it each time slog serializes the record.
`.redacted_display()` remains a borrowed formatting view.

With `redaction`, Serde serializes a borrowed `RedactedValue` in the same shape
as `.json()`. It borrows the stored JSON, including null, or writes a single
`message` field for text-only output. A dual value uses its JSON representation.
With `log`, the same value implements `log::kv::ToValue`. A backend that
serializes key-value fields can read the value directly from a record.

For the structured slog route and its nested drain setup, see the
[runnable logging example](../README.md#slog).
Direct borrowed native `Sensitive` and `SensitiveDual` output remains a fixed
whole-value placeholder; it does not preserve fields.

### Serialization failure

If Serde returns an error while a producer builds its JSON, the entire
representation becomes the string `"[REDACTED]"`. A dual producer retains its
separately rendered template text. Serialization of a saved `RedactedValue`
propagates errors from the destination serializer. Cloning, redaction,
formatting, and serialization can still panic.

`serialize_redacted_json` performs no redaction itself. Its input must already
be the desired projection; serializing an original value through it preserves
that value when serialization succeeds.

### Cloning and borrow conflicts

The producer determines what work happens inside the adapter:

| Producer | Behavior |
|---|---|
| `Sensitive` or `SensitiveDual` | Clone, redact the clone, then serialize it |
| `SensitiveDisplay` | Format the borrowed value through the crate's formatter |
| `NotSensitiveDisplay` | Use the type's own `Display` implementation |
| `NotSensitive` | Serialize the borrowed value |
| `Bypass*` wrappers | Inherit the behavior of the wrapped value |

Structural producers inherit every `Clone` panic. A traversed `RefCell` with a
live mutable borrow therefore panics when the producer runs.
This applies through `.log_redacted_json()`, `.slog_redacted()`,
`.slog_redacted_json()`, and `.tracing_redacted()`.

Display producers borrow the source. Generated text/secret formatting needs no
`Clone`; IP-map projections still clone keys and hashers. `SensitiveDisplay`
renders a mutably borrowed `RefCell` as `<borrowed>` through the crate's formatter.
`NotSensitiveDisplay` inherits its own `Display` implementation's borrow behavior.

There is no consuming route to a `RedactedValue`. The consuming
`into_tracing_*` adapters remain for the `Debug` and `Valuable` paths.
They call `.redact()` on the owned value and accept every `Redactable` shape.

Consuming traversal may still clone shared `Arc` or `Rc` referents and map or set hashers.
A live mutable `RefCell` borrow behind shared ownership can therefore still panic.
Prefer `Box` when the logged value has unique ownership.

### Valuable projections

`TracingRedactedValue<T>` owns the redacted object and forwards its borrowed
`Valuable::as_value` and `Valuable::visit` projections. These projections can
expose borrowed inner objects, including `Value::Error`.

`into_inner(self)` consumes the wrapper to return the owned object. Borrowed
projections remain available while the wrapper exists. Caller-driven interior
mutation through an exposed object can affect later projections.
The adapter applies redaction when it is constructed and does not redact each
subsequent projection again.

## Bounded list output

`RedactedList` borrows a slice of `ToRedacted` producers and requires an explicit
nonzero item limit. It produces `{"items": [...], "omitted": count}`. The list
requests each included item's output once in slice order and skips the rest.
It moves newly produced JSON into the result and copies an existing snapshot's
JSON once for the owned list. A text-only item contributes `{"message": text}`.

```rust
use std::num::NonZeroUsize;
use redactable::{BypassDisplayRedaction, RedactedList, ToRedacted};

let items = [BypassDisplayRedaction("accepted"), BypassDisplayRedaction("pending")];
let output = RedactedList::new(&items, NonZeroUsize::new(1).unwrap()).to_redacted();
assert_eq!(output.json(), serde_json::json!({
    "items": [{"message": "accepted"}], "omitted": 1
}));
```

The limit bounds item-producer calls. It does not bound bytes, nesting depth,
allocations, or the work performed by each included producer. The omitted count
is part of the output.

## Wrapper contracts

Normally choose one policy form: an attribute on a bare field, or an unannotated
`SensitiveValue<T, P>`. If both are combined in a display shape that compiles,
the wrapper's policy is authoritative.

- **`SensitiveValue<T, P>`**
  - Wraps a value of type `T` and associates it with a redaction policy `P`
  - Implements `Debug` with redacted output
  - Does **not** implement `Display` (prevents accidental raw formatting)
  - Implements `ToRedacted`, `slog::Value` + `SlogRedacted` (requires `slog` feature) and `TracingRedacted` (requires `tracing` feature)
  - Provides `.redacted()` for the redacted form, `.expose()` and `.expose_mut()`
    for raw references, and `.into_inner()` for consuming raw access
  - Serializes and deserializes the raw inner value
- **`BypassRedaction<T>`**
  - Wraps a foreign value to satisfy a `Redactable` bound it cannot implement
  - Passes the value through unchanged
  - Implements `PublicMapKey`. As a map key it declares the key's complete
    representation public. The map values keep their own redaction rules.
- **`BypassDebugRedaction<T>`**
  - Owns a value explicitly declared safe to log through `Debug`
  - Implements `ToRedacted`, common value traits, `inner()`, and `into_inner()`
- **`BypassDisplayRedaction<T>`**
  - Owns a value explicitly declared safe to log through `Display`
  - Also carries summary text you composed yourself: `BypassDisplayRedaction(text)`
  - Implements `ToRedacted`, common value traits, `inner()`, and `into_inner()`
- **`BypassTextRedaction` (deprecated)**
  - Owns one public `String` and keeps the original `ToRedacted` text and
    `{"message": text}` JSON fallback, including empty text
  - Keeps derived tuple `Debug`, so newlines are escaped and output includes
    `BypassTextRedaction("...")`
  - Does not directly implement `Display`, Serde, slog marker, or tracing
    marker traits; prefer `BypassDisplayRedaction` for new code
- **`BypassJsonRedaction<'_, T>`**
  - Borrows a `Serialize` value and logs it as raw JSON
- **`BypassRedactionMarker<T>`**
  - Declares a value non-sensitive without choosing a logging format
  - Accepted by slog's native typed emitter, which keeps the emitted type instead of flattening it to a string; also accepts a type with neither `Display` nor `Debug`

Import `redactable::BypassRedactionExt` for the borrowed shortcuts.
`value.bypass_display()` returns `BypassDisplayRedaction(&value)` for a
`Display` value. `value.bypass_json()` returns `BypassJsonRedaction(&value)`
for a `Serialize` value. Both expose the chosen representation in full.
Each wrapper also has a public tuple constructor.
`BypassRedaction<T>` and `BypassRedactionMarker<T>` do not
implement `ToRedacted`: they carry raw application data without choosing a
logging format.

`BypassDisplayRedaction<String>` is a deliberate replacement with a broader
trait set. Migrating to it changes `Debug`: it delegates to the inner
`Display`, so a newline is emitted literally and the tuple name and quotes are
absent. If you deny deprecation warnings, existing uses stop compiling. Check
any `Debug` output your callers rely on when replacing the wrapper.

## Migrating a local compatibility wrapper

If a local wrapper exists only to combine ownership, raw Serde, common traits,
and an explicit output format, replace it with the matching upstream type.
For example, `NotSensitiveHandlerOutput<T>` can become `BypassDebugRedaction<T>`
when the handler result's complete debug representation is public.

```rust
use redactable::{BypassDebugRedaction, ToRedacted};

let public_handler_result = String::from("ready to review");
let output = BypassDebugRedaction(public_handler_result);
assert_eq!(output.to_redacted().text(), "\"ready to review\"");
let raw_result = output.into_inner();
assert_eq!(raw_result, "ready to review");
```

Use `BypassDisplayRedaction` instead when `Display` is the approved representation.
This migration is incorrect for outputs that may contain sensitive data; keep a
redaction policy or custom projection for those values.

## Supported types

`#[sensitive(Policy)]` supports `String`, `Cow<'_, str>`, and wrappers such as
`Option<String>`. Borrowed redaction of `Cow<'_, str>` returns an owned
`Cow<'static, str>`. `Sensitive` does not support `&str`; use an owned string or
`Cow`.

`#[sensitive(Secret)]` supports scalars: integers become `0`, floats become
`0.0`, `bool` becomes `false`, and `char` becomes `'*'`. `NonZero*` integers
cannot be policy-annotated because redaction may need to produce zero.
These rules also apply inside supported policy containers. For example,
`Some([true, false])` becomes `Some([false, false])` under `Secret`. Both
branches of a `Result` must support the policy. A `HashSet` or `BTreeSet`
collects the masked elements, so distinct inputs can collapse to one value.
A sequence preserves element count, including when it is empty.

Supported containers are walked automatically. Policy annotations recurse
through options, sequences, arrays, results, maps, and sets. Structural derives
and both policy helpers require public map keys and apply policies to values.
Low-level `redactable::redact(map)` retains its mapper bounds and preserves
keys. Display-only templates keep their existing formatting bounds.
Each rendered map key uses its compact or alternate `Debug`
implementation once. See [map-key output](#map-key-output) for the optional
JSON key mask.

Traversal support and field-policy support are separate. Tuples, `Mutex`, and
`RwLock` can traverse declared contents but do not accept a direct recursive
field policy. A `Cell<T>` policy operation requires `T: Copy` as well
as the corresponding policy operation; listing `Cell` as a container does not
make every leaf eligible. Structural producers additionally need `Clone` and
`Serialize` on the complete type. The standard locks do not implement `Clone`.

Built-in mapper and formatter support covers:

- scalars, `String`, and `Cow<str>`
- `Option`, `Vec`, `VecDeque`, arrays, tuples up to four elements, `Box`,
  `Arc`, `Rc`, `RefCell`, `Cell`, `Mutex`, `RwLock`, `Result`, maps, and sets
- `Duration`, `Instant`, `SystemTime`, `Ordering`, and `PhantomData`
- `chrono`, `time`, `Uuid`, and IP address types through their corresponding
  features; `extras` enables all four groups

Fields holding `Arc<T>` or `Rc<T>` need serde's `rc` feature in your crate, a
handwritten `Serialize`, or `#[serde(skip)]`, because serde does not serialize
shared pointers by default; this crate does not enable `serde/rc` for you.

Consuming `.redact()` on a poisoned `Mutex` or `RwLock` recovers and redacts
the inner value, then returns a new unpoisoned lock. The result is a logging
projection and does not prove that the original protected value satisfied its
invariants when the lock became poisoned.

The `ip-address` feature supports `IpAddr`, `Ipv4Addr`, `Ipv6Addr`, and
`SocketAddr`. Explicitly public IP fields pass through unchanged.

`#[sensitive(IpAddress)]` accepts a typed IP only as a bare field, including a
bare type alias. Inside containers, wrap each typed value in
`SensitiveValue<_, IpAddress>`. IP policies can recurse through text values.

IP-policy maps preserve their keys and accept only known-safe non-text scalar
key types. Formatting clones allowed keys, and `HashMap` requires a cloneable
hasher. IPv4 output keeps the last octet; IPv6 output keeps the last 16-bit
segment. IPv4-mapped IPv6 uses the IPv4 rule. `SocketAddr` preserves its port.

`serde_json::Value` is an opaque leaf for explicit structural policies.
`#[sensitive(Secret)]` replaces each traversed JSON value with the JSON string
`"[REDACTED]"`, including a JSON object, array, or null. The policy does not
inspect the keys or fields inside that JSON value. An absent Rust `Option`
stays `None`. For a display-only `SensitiveDisplay` template, an unannotated
JSON value still has a declared formatter that emits `[REDACTED]`.

`redaction` is a default feature and pulls in `serde` and `serde_json`.
The `json` feature remains a compatibility alias for `redaction`; use
`redaction` in new manifests, while existing `json` selections continue to
enable the same capability even with default features disabled.

The API trait implementation lists are authoritative for individual types and
feature gates.

## Advanced derive options

Most types need no `#[redactable(...)]` field option. The derive macros expose
one narrow override for a shape that procedural macros cannot infer on stable
Rust: `recursive` suppresses inferred formatting bounds on a recursive field.
These are the `Debug` bounds from standalone `Sensitive`, and the `Display` or
`Debug` bounds from `#[not_sensitive]` template fields. On other template fields,
the option has no effect. It applies only to fields.

The former `legacy_formatting` and `generated_formatting` options were removed.
Every `#[sensitive(Policy)]` template field now formats through one borrowed
route, and the derive reports a migration error if either option is still
present. Generated text/secret formatting borrows map keys. A custom leaf used
by `SensitiveDisplay` implements `PolicyFormat`, described
under [Custom policy formatting](#custom-policy-formatting).

For direct generic calls, use `T: PolicyApplicable<P>` or
`T: PolicyApplicableRef<P>` with `P: RedactionPolicy<Kind: RecursivePolicyKind>`. Use the kind-aware `apply_policy` and
`apply_policy_ref` free functions when `P` may be an IP policy. The borrowed
free function uses ordinary `RefCell` borrowing and can panic on a conflicting
mutable borrow; generated formatting renders `<borrowed>` instead.

## Precedence and edge cases

**Policy fields:** strings and their containers accept text policies. Scalars
accept only `Secret`. Use `SensitiveValue<T, Policy>` for custom types.

**Empty strings:** built-in strategies return `"[REDACTED]"` for empty input.
A custom full-redaction policy can deliberately choose a different placeholder,
including an empty string.

**Short values:** keep-based policies fully mask values at or below the keep
window. `Email` applies the same rule to its local part.

**Unannotated containers:** traversal still applies annotations found inside a
nested `Sensitive` type.

**Sensitivity attributes are per-field.** Placing `#[sensitive(...)]` or `#[not_sensitive]` on an enum *variant* is a compile error; annotate the variant's fields instead.

**Code-generation helpers are per-field, with no exception.** Container options,
container-level `#[not_sensitive]`, and `#[redactable(...)]` on variants are
rejected, and each rejection names the field placement that would be valid.

**Sets can collapse:** redacted elements are collected back into a set. If
several values become equal, the result shrinks. Use a `Vec` when cardinality
must be preserved.

## Testing redacted output

Enable `testing` alongside the default `redaction` feature to use
`testing::assert_json_shape`. It compares object keys, array lengths and positions,
and scalar JSON kinds.

The helper reads `json()`, so a text-only producer is compared as `{"message": text}`.
Write the expected JSON independently. Check expected policy output and unchanged
public values as well; matching shapes alone cannot prove correct redaction.
Capture the configured sink when changing a logging integration. Assert useful
values and protected-value absence in the same record, including transitions and
accepted unknown vocabulary where the contract supports them. Check actual
`Debug` output separately from structural projections and confirm supported raw
serialization retains the original business values.

Strict JSON Pointer paths can mark opaque nodes. Their parents still require the
node on both sides, and malformed paths are rejected.
Valid paths beneath absent options, empty collections, or scalar parents can remain inactive.
Include populated samples to exercise those paths.

## Upgrading

For the 0.17 upgrade, declare a policy on each previously unannotated JSON
payload in `Sensitive` or `SensitiveDual`. This includes a JSON value hidden
by a type alias or nested in traversed containers, and a structural field
omitted from a dual template. On a bare JSON value or a container that supports
the policy, choose `#[sensitive(Secret)]` to keep the previous whole-value mask.
For a private tuple, use a tuple struct deriving `Sensitive` and annotate each
JSON element. Choose `#[not_sensitive]` only when the complete field may be
disclosed.

For a custom map key, derive `NotSensitive` on the key type when the full key
is public. Retain the value's existing redaction policy. A generic key needs
`K: redactable::PublicMapKey` in addition to its existing map bounds.
See [map-key output](#map-key-output) for foreign and confidential keys.

A bare `serde_json::Value` no longer satisfies `T: Redactable`, so direct
`value.redact()` and structural adapters with this bound need migration.
Use `redactable::redact(value)` to keep the old opaque mask in low-level
traversal. For a logging adapter, put the value in a type with an explicit
field policy. `SensitiveDisplay` uses the separate formatting contract.

When enabling a logging integration, qualify level macros (`redactable::info!`,
`::log::info!`, `::slog::info!`, or `::tracing::info!`) or import them by name.
Glob imports from both Redactable and a logging crate can make an unqualified
`info!` or another level macro ambiguous.

With `redaction`, `RedactedValue` implements `serde::Serialize`. If both
`serde::Serialize` and `slog::Value` are in scope, qualify calls to
`serde::Serialize::serialize` or `slog::Value::serialize` on a saved value.

For the 0.15 upgrade, check downstream `ToRedacted` implementations for overlap
with producer forwarding. [Migration from 0.14](../CHANGELOG.md#migration-from-014)
explains which implementations to remove or replace with a newtype.

For the 0.14 upgrade, remove `#[redactable(legacy_formatting)]` and
`#[redactable(generated_formatting)]`. Migrate custom policy-formatting
implementations as described in [Migration from 0.13](../CHANGELOG.md#migration-from-013).
`BypassTextRedaction` is deprecated; check its
[replacement's formatting differences](#wrapper-contracts) before migrating.

In 0.13, generic derives check their required field operations at the type
definition. Add the bounds described in [Generic declarations](#generic-declarations)
before upgrading from 0.12.

`SensitiveDual` replaces the 0.10 combination of `Sensitive`, `SensitiveDisplay`,
and `#[sensitive(dual)]`. The legacy form produces a migration diagnostic.

In 0.12, every structural field and every referenced template field needs a
policy, a declared redacting type, or `#[not_sensitive]`.
Generated `Debug` retains production behavior in consumer tests and with `testing`.
The [0.11 to 0.12 migration table](../CHANGELOG.md#migration-from-011) lists the
removed APIs and their replacements.
