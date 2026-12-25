# Changelog

## 0.20.0 - 2026-12-25

### Migration from 0.19

- Update `redactable` and `redactable-derive` together if you depend on both.
  Enable `redaction` to import derives when default features are disabled.
- The `tracing` feature requires `tracing` 0.1.43 or later. Checked fields
  use the identifier without the `r#` prefix.
- Keep one `#[error(...)]` template on each struct or enum variant that
  needs one. Use positional placeholders for tuple fields.

### Fixes

- JSON output for wrapped values skips their text templates. Failed child
  formatting discards the enclosing message and returns the redaction marker.
- Masked producer maps still reject keys that fail serialization.
- Derive errors point to the affected field. Cargo aliases that are Rust
  keywords work in Edition 2024.
- Checked logging handles raw identifiers consistently. Native slog JSON
  fields accept approved unsized values, such as slices.

## 0.19.1 - 2026-12-12

- The guide follows a mail delivery from the first field annotation to a
  structured log. It shows when to hide an entire collection, how to keep
  nested JSON queryable and how to write a custom policy.
- Tests are grouped by the behavior they check. Compile tests verify that
  each unsupported policy fails for the expected reason. Separate slog tests
  cover native placeholders and failed structured serialization.

The public API and runtime behavior are unchanged.

## 0.19.0 - 2026-12-12

Redaction now produces a diagnostic representation at the output boundary.
`Sensitive` borrows its fields and delegates to their `Redactable`
implementations. A checked value can report a withheld amount without ever
constructing a zero amount. Its ordinary Serde output still carries the
original data.

### Migration from 0.18

This is a breaking release. Upgrade the runtime and derive together. Pin
both to 0.18 while you still need same-type transformations. The runtime
requires `serde_json` 1.0.157 or later. Keep the original payload for
storage, validation and replay.

1. Change `ToRedacted` imports, bounds and implementations to `Redactable`.
   The trait now describes diagnostic output. Keep `to_redacted()` for a
   reusable snapshot. For a single destination, use `value.redact_as_json()`
   for a traversable `serde_json::Value` or `value.redact_as_string()` for
   owned text. Replace `.redact()` and `.redacted_display()` at observation
   boundaries. If you need a modified business value, define a valid domain
   operation. Never store a diagnostic snapshot as the wire payload.
2. Keep `Sensitive` on the original type. Remove `#[redactable(recursive)]`,
   shadow copies and field delegation code. An unannotated child needs
   `Redactable`, including every retained version of an event field. Check
   each historical type independently. Use a covering policy if no version
   should be disclosed. Keep version selection and validation in your
   application.
3. Review every `Secret`. Numbers, characters and booleans now produce
   `"[REDACTED]"`. A collection, map, optional, enum or result produces
   that same single string, even when empty, absent or failed. A diagnostic
   containing before and after balances can still reveal a withheld amount
   by subtraction. Review fields together.
4. To retain count or presence, put the policy on the element. For example,
   change `#[sensitive(Email)] Option<String>` to an unannotated
   `Option<SensitiveValue<String, Email>>` or `Option<EmailAddress>`.
   Use `Vec<SensitiveValue<u64, Secret>>` for one marker per amount.
   Sets keep a slot per original member. Producer collections are accepted
   directly by logging macros. Use `RedactedList` for an explicit item limit.
5. Declare public map keys with a reviewed `NotSensitive` newtype. Primitive
   keys no longer qualify automatically. With `mask-map-keys`, raw maps
   entering through `NotSensitive`, public fields and `BypassJsonRedaction`
   also lose their keys. Pass snapshots directly. Rebuilding objects through
   `json!` erases the distinction between typed labels and map keys.
6. Audit output even where calls still compile. Change typed index mappings,
   parsers and dashboards before publishing new records. `SensitiveValue` now
   produces a scalar string in JSON and unquoted text. Text-only children
   such as `NotSensitiveDisplay` contribute `{"message":text}`. A child
   producer controls its own output. A single-field tuple or supported
   transparent struct forwards its field. Review string quoting in templates.
7. Check [wire attributes](docs/reference.md#wire-attributes). Sensitive
   structured derives no longer invoke the owner's serializer. Move
   unsupported Serde output options to a separate wire type or implement
   `Redactable` through a borrowed view. Keep domain constructors private.
8. Check `Debug` expectations. Plain `Sensitive` suppresses partial policies
   and raw child formatters. Explicitly public fields use the approved
   serializer, which may reveal more than an old custom formatter.
   Direct native slog fields keep the placeholder for structured sensitive
   derives. Use checked adapters for actual records.

| Removed interface | Replacement |
| --- | --- |
| `Redactable::redact`, `RedactableWithMapper`, `RedactableMapper`, `redact` | `Redactable::redact_as_json` or `Redactable::redact_as_string` |
| `PolicyApplicable`, `PolicyApplicableRef`, `PolicyFormat`, `ScalarRedaction`, policy kinds and `apply_policy*` | Implement `RedactionPolicy<T>` on a local policy and return `Cow<str>`, or use a producer for other shapes |
| `SensitiveWithPolicy` and formatting projection helpers | `SensitiveValue<T, P>` or a domain newtype |
| `RedactableWithFormatter`, `DeclaredFormatting` and formatter wrappers | `Redactable::redact_as_string` or selected snapshot text |
| `BypassRedaction` and its marker | Approve only the required output through a specific bypass |
| Same-type tracing Debug and Valuable adapters | Checked tracing fields or `tracing_redacted()` for text |

See [disclosure choices](README.md#choose-what-diagnostics-retain) and
[producer composition](docs/reference.md#producer-composition) for examples.

## 0.18.0 - 2026-12-04

`#[sensitive(Secret)]` now masks supported scalar leaves inside options,
sequences, arrays, results, maps, sets and policy-capable wrappers. A byte
vector retains its length and contains zeros in diagnostics. Maps retain
public keys and mask values. Elements that redact equally collapse in sets.
Raw Serde output still carries the original values.

### Migration from 0.17

Custom recursive projections now name the policy on `PolicyFormat<P>`,
`PolicyApplicable<P>` and `PolicyApplicableRef<P>`. Move the policy parameter
and its bounds from the method to the impl. Use
`P: RedactionPolicy<Kind: RecursivePolicyKind>` to support both recursive
policy kinds. For a direct trait call, use
`PolicyApplicable::<Secret>::apply_policy(value, mapper)`. The field attribute
and the public `apply_policy::<P, _>` and `apply_policy_ref::<P, _>` helpers
keep their existing syntax.

## 0.17.0 - 2026-11-28

### Breaking changes

`Sensitive` and `SensitiveDual` reject unannotated `serde_json::Value` fields,
including aliases and JSON values reached through container traversal. In
0.16, structural redaction masked those values, but a standalone `Sensitive`
type's generated `Debug` could reveal their original contents.

Structurally traversed `BTreeMap` and `HashMap` fields now require
`redactable::PublicMapKey` for their keys. Both `apply_policy` and
`apply_policy_ref` require public keys when they return a map. Previously a policy
could leave a raw or sensitive custom key visible without a key declaration.

### Migration from 0.16

- Ordinary string and integer keys already qualify. For a public custom key,
  derive `NotSensitive` on the key type and retain the map's existing value
  policy. Use an explicit public key wrapper for a reviewed foreign key,
  or project confidential keys into fields with their own policies. For
  generic keys, add `K: redactable::PublicMapKey`.
- Add `#[sensitive(Secret)]` to a JSON field or a container that supports
  this policy, such as `Vec<Value>`. For a tuple of private JSON values,
  derive `Sensitive` on a tuple struct and annotate its fields individually.
  Use `#[not_sensitive]` when the entire field is public.
- A bare JSON value no longer implements `Redactable`. Replace
  `value.redact()` with `redactable::redact(value)` if you need the previous
  whole-value mask. Use an explicitly annotated containing type where an API
  requires `Redactable`.
- Display-only `SensitiveDisplay` templates retain the redacted formatter for
  JSON. `SensitiveDual` also checks fields omitted from its template.

## 0.16.1 - 2026-11-27

### Fixed

- With `mask-map-keys`, sensitive JSON producers now mask object keys inside
  `serde_json::value::RawValue`, including objects nested in arrays. Previous
  versions could write those keys to logs even when the same keys in a typed
  map were masked.
- The five derives use the backend features enabled on the corresponding
  runtime crate. Build dependencies can enable a different logging backend
  from the application.
- A borrowed `RedactedList` can be copied and cloned regardless of its item
  type. The native tracing display adapter reuses freshly produced text.
- The documentation examples include their required imports and dependencies.
  The reference clarifies masked key ordering, and the slog example explains
  how to avoid collisions with the JSON drain's metadata.

## 0.16.0 - 2026-11-27

### Added

- `redactable::error!`, `warn!`, `info!`, `debug!`, and `trace!` accept
  messages and structured fields, such as `info!(user; "signed in")` and
  `info!("signed in as {}", user)`. Each field and format argument requires
  `ToRedacted`.
- `BypassRedactionExt` adds `.bypass_display()` and `.bypass_json()` to
  explicitly log a borrowed value through its Display or Serde representation.
- Checked calls use the application's installed `log` logger when the `log`
  feature is enabled. Select a slog logger or tracing once with
  `logging::set_sink`, or supply `sink:` for one event.
- Checked structured fields retain nested JSON with a Serde-aware `log` backend
  or slog drain. Stable tracing emits compact JSON text. A tracing subscriber
  with Valuable support can receive nested values.
- `ToRedacted::to_redacted_cow()` lets a sink borrow an existing
  `RedactedValue` or produce an owned one from a domain type. `RedactedList`
  moves freshly produced items into its JSON array and copies each saved
  item's JSON once for the owned list.
- The opt-in `log` feature adds `.log_redacted_json()` for `ToRedacted`
  producers. Backends that serialize structured fields can record nested JSON
  objects and arrays.
- `RedactedValue` implements Serde's `Serialize` with the `redaction` feature
  and `log::kv::ToValue` with `log`. Both borrow the stored output.

### Compatibility

- With glob imports from both Redactable and a logging crate, qualify a level
  macro such as `redactable::info!` or import it by name.
- If you import both `slog::Value` and `serde::Serialize` and call
  `.serialize(...)` directly on a `RedactedValue`, name the trait explicitly,
  for example `slog::Value::serialize(&value, record, key, serializer)`.

## 0.15.2 - 2026-10-24

### Tests

- Runnable README and source documentation examples compile and execute in CI,
  including tracing Valuable under its explicit upstream configuration.
- Logging examples check emitted fields and protected-value absence, raw-value
  rejection uses separate compile-fail examples, and syntax fragments use text.

## 0.15.1 - 2026-10-24

### Changed

- Bundled consumer skills preserve useful diagnostic context and require concrete
  field-level reasons for masking. Guidance distinguishes confidentiality from
  output limits and verifies useful output alongside protected-value absence.
  The catalog targets Redactable 0.15 and covers its producer forwarding behavior.
- README and logging examples retain retry counts and correlation fields, fully
  protect credentials, and state the purpose of partial personal-data disclosure.
  The primary slog example uses a structured JSON drain and the field-preserving
  adapter. Opaque JSON examples use a selected typed view for useful diagnostics.
- Logging marker documentation describes declared representations without
  promising confidentiality. Runtime APIs and redaction defaults are unchanged.

### Tests

- Real slog-drain regressions check useful execution and review context alongside
  protected credentials, nested before/after values, and unchanged raw data.
- API and login scenarios retain request IDs and attempt counts. A webhook
  diagnostic view retains its user ID while protecting personal data.
- Database and encryption scenarios retain endpoint and nonce context while
  protecting passwords, private keys, and recovery codes. Authentication
  fixtures match the README's full credential protection.

## 0.15.0 - 2026-10-23

### Breaking

- Existing downstream `ToRedacted` implementations for `&Local`, `&mut Local`, or
  `Box<Local>` overlap with forwarding when `Local: ToRedacted`.

### Added

- `Option<T>` implements `ToRedacted` when `T` does. `Some(value)` preserves the
  producer's complete text and JSON output; `None` and `()` produce JSON null.
  Nested options retain no presence tags. See the
  [composition contract](docs/reference.md#producer-composition) for null ambiguity.
- References, `Box<T>`, `Rc<T>`, and `Arc<T>` forward `ToRedacted` for sized or
  unsized producers without adding cloning, serialization, or formatting bounds.
  Collections still require an explicit output choice, such as bounded `RedactedList`.

### Migration from 0.14

Remove redundant downstream implementations for references or `Box<Local>` when
`Local` already implements `ToRedacted`. Use a local newtype if the wrapper needs
different output.

Bare strings and `Option<String>` remain outside the producer boundary.

## 0.14.1 - 2026-10-19

### Added

- The opt-in `mask-map-keys` feature replaces map keys in `Sensitive` and
  `SensitiveDual` producer JSON with positional placeholders. Names emitted
  through Serde's struct and variant methods remain; flattened fields and tags
  emitted as map keys are masked too. Public producers and explicit output bypasses
  retain their declared output; templates and ordinary serialization are
  unchanged. See the [map-key output contract](docs/reference.md#map-key-output)
  for nested public fields and feature unification.

### Changed

- Generated traversal impls carry exactly the type's declared bounds.
  Formatting impls retain conditional `Display` and `Debug` bounds for
  `#[not_sensitive]` template fields. The derives no longer infer redaction or
  policy-formatting predicates. `#[redactable(recursive)]` suppresses inferred
  formatting bounds from standalone `Sensitive` and explicitly public template
  fields; it has no effect on other template fields.

### Fixed

- Remove duplicate missing-redaction diagnostics caused by copied declaration
  checks and inferred concrete-field predicates in `Sensitive`,
  `SensitiveDisplay`, and `SensitiveDual`. Formatting bodies are checked once
  under the declared bounds while public-field formatting impls stay conditional.
  Other missing bounds can still produce multiple diagnostics or errors at the
  derive or template. Some rejected generic definitions no longer produce a
  follow-on error where `.redact()` is called.

## 0.14.0 - 2026-09-23

### Breaking

- `SensitiveDisplay` and `SensitiveDual` format every `#[sensitive(Policy)]`
  template field through one borrowed route. Custom leaves now implement the
  public `PolicyFormat` trait. It replaces `PolicyApplicableRef` plus the hidden
  `__private::PolicyApplicableRefForFormatting` marker.
- `#[redactable(legacy_formatting)]` and `#[redactable(generated_formatting)]`
  are removed. The derive reports a migration error if either option remains.

### Migration from 0.13

For a custom leaf used in a policy-formatted template:

1. Implement `PolicyFormat` with `Output` and `apply_policy_for_formatting`.
2. Remove the empty `__private::PolicyApplicableRefForFormatting` marker implementation.
3. Return already-redacted data in `PolicyFormattingOutput::Value(redacted)`.
4. Keep `PolicyApplicableRef` only if the leaf also needs to support `apply_policy_ref`.

Move existing `fmt_policy_display` and `fmt_policy_debug` overrides into an
owned output newtype. Store only the redacted projection in that newtype.
Implement `RedactableWithFormatter` for `{value}`, `Debug` for `{value:?}`, or
both, according to the placeholders used.
The [custom formatting contract](docs/reference.md#custom-policy-formatting)
covers output requirements and borrow conflicts.

For generic template fields, declare `PolicyDisplay<P>` for `{value}`,
`PolicyDebug<P>` for `{value:?}`, or both.

Remove `#[redactable(legacy_formatting)]`. Containers such as `Option<MyLeaf>`
now use the default formatter once the leaf implements the new trait.
If the field also uses `recursive`, declare its formatting bounds on the type.
The `recursive` option still suppresses the inferred bounds.

Remove `#[redactable(generated_formatting)]`. Since 0.13, the derive already
selects the library formatter for generic policy fields and library-owned
containers. This option enabled no additional field types and could reject
otherwise valid declarations.

### Deprecated

- `BypassTextRedaction` retains its `String` constructor, escaped derived `Debug`,
  `ToRedacted` output, and text-only JSON object fallback. Use
  `BypassDisplayRedaction(text)` for new code. Its `Debug` output differs, and
  it adds `Display`, Serde, slog, and tracing support. Check the
  [wrapper contracts](docs/reference.md#wrapper-contracts) before replacing it.
  Callers that deny deprecation warnings must migrate or allow the warning.

### Documentation

- Reviewed manual formatters can import `DeclaredFormatting` from the crate root.
  `redactable::__private::DeclaredFormatting` remains the same trait for
  generated code and existing implementations.
- Use `redaction` in new manifests. Existing `json` feature selections remain
  supported as a compatibility alias, including with default features disabled.

### Removed

- The migration diagnostic for `#[redactable(output = json)]` is removed.
  A container-level `#[redactable(...)]` on any derive reports the
  field-placement error.
- The hidden legacy formatting route is removed.
  `__private::PolicyKindDisplayFormatting` and `__private::PolicyKindDebugFormatting`
  now name the sole kind-level formatting traits (formerly `Generated...`).
  The removed helpers are
  `LegacyPolicyFormattingRef`, `ExplicitLegacyPolicyFormattingRef`,
  `GeneratedPolicyFormattingRef`, `DeclaredPolicyFormattingRef`,
  `PolicyFormattingProbe`, `PolicyFormattingDispatch`,
  `policy_formatting_probe`, `legacy_policy_formatting_ref` and
  `declared_policy_formatting_ref`. Generated code addresses
  `__private::policy_formatting_ref` only.
- Unreferenced hidden items: `__private::PolicyRefCellOutput`,
  `__private::PolicyFieldRefForFormatting`,
  `__private::PolicyKindFieldRefForFormatting`, and the doc-hidden
  `PolicyRedactedFormatterRef`.
- `__private::RecursivePolicyField` was a used forwarding layer and is now
  replaced by direct delegation in the field dispatch path.

## 0.13.1 - 2026-09-21

### Documentation

- Include the reference, contributor guide, and changelog linked by the README
  in the runtime crate archive. Package verification checks those links inside
  the built archives.
- Clarify the README's 0.13 guidance and upgrade links.

## 0.13.0 - 2026-09-12

### Breaking

- `Sensitive`, `SensitiveDisplay`, and `SensitiveDual` now check required field
  operations at the type definition, even when no method is called. Generic
  declarations must state their field capabilities. Unannotated structural
  fields require `Redactable`; policy-marked template fields use
  `PolicyDisplay<P>`, `PolicyDebug<P>`, or both. This closes the generated
  `Sensitive` Debug path that could print an undeclared generic payload.

### Fixed

- Generic policy formatting supports the same Secret scalars and bare IP types
  as concrete fields, including socket addresses with their ports preserved.
- A distinct type such as `self::other::Node<T>` is no longer mistaken for the
  enclosing `Node<T>` when generating recursive bounds.
- `.slog_redacted_json()` and `.tracing_redacted()` accept unsized `ToRedacted`
  producers, including trait objects. `.slog_redacted()` still requires `Sized`.

### Documentation

- The Valuable adapter documentation now describes borrowed inner projections.
  Caller-driven mutation through those projections can affect later output.
  The adapter redacts its contents when constructed.

## 0.12.1 - 2026-09-11

### Changed

- Refreshed repository automation dependencies.

### Documentation

- Includes the revised README in the crates.io package.

## 0.12.0 - 2026-09-07

### Breaking

- Sensitive derives now require declared redaction behavior on default fields.
  Raw leaves need a policy or explicit `#[not_sensitive]`; supported containers
  check their contents. `SensitiveDisplay` checks only template references,
  while `SensitiveDual` checks every structural field. Manual formatters can
  declare their formatting behavior with `__private::DeclaredFormatting`.
- The derive decides the logging output and always generates it, so `Sensitive`
  and `SensitiveDual` now require `Clone + Serialize` and `NotSensitive`
  requires `Serialize` in every configuration. `Sensitive` produces redacted
  JSON, `SensitiveDisplay` redacted template text, `SensitiveDual` both, and the
  two non-sensitive derives the raw value their author declared public. A
  derived type owns that implementation, so a handwritten one for the same type
  now conflicts with the generated one; a projection that must select different
  fields or summary text belongs on a dedicated log-view type.
- `RedactedOutput` is renamed `RedactedValue`, and
  `ToRedactedOutput::to_redacted_output` is renamed `ToRedacted::to_redacted`.
  The value is opaque: the `Text` and `Json` variants are gone, along with every
  raw construction route and the arbitrary hidden JSON factory. The derives
  build their values through doc-hidden helpers that redact or serialize a
  declared type themselves, and the borrowed slog route keeps its zero-argument
  fixed placeholder. Read it through two accessors that always answer. `text()`
  returns the redacted text, or the redacted JSON as compact text. `json()`
  returns the redacted JSON, or `{"message": text}` for a text-only value, where
  0.11 produced a bare JSON string. The producer's representation is built with
  the value; the other accessor converts it on each call and never reruns a
  policy.
- No `RedactedValue` is lazy: `to_redacted()` builds an owned result and retains
  no reference to the source. The lazy bridges `RedactedJson`,
  `RedactedJsonRef`, `RedactedOutputRef` and the extension traits behind
  `.redacted_output()`, `.into_redacted_output()`, `.redacted_json()` and
  `.into_redacted_json()` are removed. JSON in hand is
  `value.to_redacted().json()`. Two borrowed adapters remain by design:
  `.slog_redacted()` holds a reference and runs the producer when slog
  serializes the record, and `.redacted_display()` is still a borrowed
  formatting view; `.slog_redacted_json()` runs the producer at the call and
  returns an owned value.
- Logging a structural value clones it. `to_redacted` borrows its receiver, and
  the `Sensitive` and `SensitiveDual` implementations clone, redact, then
  serialize, so 0.12 has no non-cloning route to a structural logging value: a
  traversed `RefCell` with a live mutable borrow panics at the log call, as the
  borrowing routes in 0.11 already did. The display derives format the borrowed
  value without `Clone`: `SensitiveDisplay` renders a mutably borrowed `RefCell`
  as `<borrowed>` through the crate's formatter, while `NotSensitiveDisplay`
  inherits the type's own `Display`; `NotSensitive` serializes the borrowed
  value. `.slog_redacted_json()` borrows
  instead of consuming. The consuming `into_tracing_redacted_debug` and
  `into_tracing_redacted_valuable` adapters are unchanged, and a borrowed
  `Sensitive` value still fails closed to `"[REDACTED]"` through the directly
  generated slog implementation.
- Containers of derived types keep `.redact()` but implement no `ToRedacted`
  of their own: a `Vec<T>` or `Option<T>` is not a logging value even when `T`
  is. Log a slice of producers through `RedactedList`, or wrap the
  already-redacted container in a `Bypass*` member.
- `Sensitive` containers holding `Arc<T>` or `Rc<T>` need serde's `rc` feature
  in the consuming crate, a handwritten `Serialize`, or `#[serde(skip)]` on that
  field, because serde does not implement `Serialize` for shared pointers by
  default and 0.12 requires `Serialize` on the container. This crate does not
  enable `serde/rc` for you.
- The explicit escapes are renamed for the redaction each one bypasses.
  `NotSensitiveValue` becomes `BypassRedaction`, the `NotSensitiveDisplay<T>`,
  `NotSensitiveDebug<T>` and `NotSensitiveJson<'_, T>` wrappers become
  `BypassDisplayRedaction<T>`, `BypassDebugRedaction<T>` and
  `BypassJsonRedaction<'_, T>`, and `NotSensitive<T>` becomes
  `BypassRedactionMarker<T>`. Their extension traits are removed: every member is
  built with tuple syntax, which is why `BypassJsonRedaction`'s field is now
  public. `BypassRedaction<T>` still does not implement `ToRedacted`. Two of
  these renames produce no unresolved import, because `NotSensitive` and
  `NotSensitiveDisplay` are also derive-macro names: an existing
  `use redactable::NotSensitiveDisplay;` still compiles, and the failure appears
  at the use site as `E0423` in value position or `E0573` in type position.
- `SlogRedactedDisplayExt::slog_redacted_display` is renamed
  `SlogRedactedExt::slog_redacted`, and `SlogRedactedExt` is bounded on
  `ToRedacted` instead of `Redactable + Serialize`. Both of its methods are
  therefore available on every producer, including a plain `Sensitive` struct
  that implements no formatter. `BypassRedaction<T>`, which deliberately
  implements no producer, loses `.slog_redacted_json()`; log it with
  `BypassJsonRedaction(&value)` instead.
- Generated `Debug` keeps production redaction in consumer tests and with the
  `testing` feature. The feature now enables test helpers without raw exposure.

### Added

- `RedactedValue::text()` and `RedactedValue::json()` read the logging value.
  Neither can refuse: a sink chooses the representation it wants and the value
  adapts, so custom pipelines no longer carry a branch for a representation they
  did not ask for.
- `BypassTextRedaction` records deliberately selected summary text, including
  empty summaries. It does not validate the summary's disclosure or
  completeness. With the renamed escapes listed under Migration it forms the
  `Bypass*` family, each member named for the redaction it bypasses.
- `RedactedList` produces item-limited JSON with an explicit `NonZeroUsize`
  limit and visible omitted count. Each included item is its `json()`, so a text
  item appears as `{"message": …}`. It runs only included producers and does
  not bound total bytes, depth, or policy cost.
- `testing::assert_json_shape`, with the `testing` feature, checks object keys,
  array positions, and scalar kinds with strict JSON Pointer opaque paths. It
  reads the value's `json()`, so a text-only producer is compared as
  `{"message": …}` rather than rejected. Expected policy values must still be
  checked independently.

### Changed

- The `redaction` feature now enables `serde` and `serde_json`, which the
  generated outputs need in every configuration. `json` is kept as a
  compatibility alias that enables `redaction`, so `--features json` selects
  exactly what it selected in 0.11. `--features redaction` and the default
  feature set now also link the serde stack; `--no-default-features` and
  `--features policy` are unaffected.

### Fixed

- The slog display adapter now renders what the producer selected,
  `to_redacted().text()`, instead of calling a potentially different formatter.
  Direct generated slog placeholders remain unchanged.

### Documentation

- Rewrote the README derive guide, wrapper guidance, and custom-pipeline section
  for the automatic outputs, the `Bypass*` family, and the mandatory `Clone` and
  `Serialize` bounds. Corrected the foreign-field guidance: a foreign field in a
  struct you own is declared with `#[not_sensitive]`, and `BypassRedaction<T>` is
  for a boundary that bounds the foreign value itself.
- Updated field-declaration migrations, output-boundary examples, Debug behavior,
  clone requirements, policy exceptions, and explicit public passthrough guidance.

### Migration from 0.11

Every public item this release removes or renames:

| 0.11 | 0.12 | Note |
|---|---|---|
| `RedactedOutput` | `RedactedValue` | Opaque: no `Text`/`Json` variants, no public construction, no `Deserialize` |
| `ToRedactedOutput` | `ToRedacted` | |
| `.to_redacted_output()` | `.to_redacted()` | Still borrows `&self` |
| `RedactedOutputExt::redacted_output()` | `.to_redacted()` | |
| `IntoRedactedOutputExt::into_redacted_output()` | `.to_redacted()` | No consuming route remains |
| `RedactedJsonExt::redacted_json()` | `.to_redacted().json()` | |
| `IntoRedactedJsonExt::into_redacted_json()` | `.to_redacted().json()` | No consuming route remains |
| `RedactedJson`, `RedactedJsonRef`, `RedactedOutputRef` | Removed | `RedactedValue` is the only logging value |
| `NotSensitiveValue<T>` | `BypassRedaction<T>` | For a field of a struct you own, prefer `#[not_sensitive]` on the field |
| `NotSensitiveDisplay<T>` (wrapper) | `BypassDisplayRedaction<T>` | The old name still resolves, to the derive macro: `E0423` or `E0573` at the use site, not an unresolved import |
| `NotSensitiveDebug<T>` | `BypassDebugRedaction<T>` | |
| `NotSensitiveJson<'_, T>` | `BypassJsonRedaction<'_, T>` | Field is now public; construct it as `BypassJsonRedaction(&value)` |
| `NotSensitive<T>` (wrapper) | `BypassRedactionMarker<T>` | Same derive-macro shadowing as `NotSensitiveDisplay` |
| `.not_sensitive()`, `.not_sensitive_display()`, `.not_sensitive_debug()`, `.not_sensitive_json()` | Tuple construction | The four extension traits are removed |
| `SlogRedactedDisplayExt::slog_redacted_display()` | `SlogRedactedExt::slog_redacted()` | Renders `to_redacted().text()` |
| `SlogRedactedExt::slog_redacted_json(self)` | `.slog_redacted_json(&self)` | Returns a JSON-only `RedactedValue`; the emitted bytes are unchanged |
| `#[redactable(output = json)]` | Removed | The option existed only inside this unreleased line; `Sensitive` and `SensitiveDual` always produce JSON, and the derive rejects the attribute with a migration message |

Behavior that changed without changing a name:

- `Sensitive` and `SensitiveDual` require `Clone + Serialize`, and
  `NotSensitive` requires `Serialize`, in every feature configuration.
- `Sensitive` and `NotSensitive` now always implement `ToRedacted`.
  `SensitiveDual` carries text and JSON in one value and builds both on every
  call, where 0.11 built only the template.
- `json()` on a text-only value yields `{"message": text}` instead of a bare
  JSON string. This changes structured captures of a display-only producer and
  the encoding of text items inside `RedactedList`.
- `RedactedValue`'s `Debug` shows the stored redacted representations; it is no
  longer the 0.11 enum-style output.
- `redaction` now pulls in `serde` and `serde_json`, and `json` is a
  compatibility alias of `redaction`.

Unchanged: the five derive names, `#[not_sensitive]`, `#[sensitive(Policy)]`,
`#[redactable(recursive)]`, `legacy_formatting`, `generated_formatting`,
same-type `.redact()`, `.redacted_display()`, raw Serde transport, scalar
defaults, map keys, set collapse, `PhantomData`, recursive support, the tracing
representations, and the directly generated slog placeholder.

## 0.11.0 - 2026-07-19

### Breaking

- Replace `#[derive(Sensitive, SensitiveDisplay)]` with
  `#[derive(SensitiveDual)]` and remove `#[sensitive(dual)]`. The legacy form
  now fails with a migration diagnostic; the single derive generates both
  behaviors through one authenticated entry point that downstream code cannot
  imitate to suppress redacted `Debug`.
- Custom `RedactionPolicy` implementations must now declare their structural
  kind. Existing text policies should add `type Kind = TextPolicyKind;` and
  import `TextPolicyKind` from `redactable`.
- Redactable 0.11 requires Rust 1.97. CI follows the latest stable compiler and
  no longer maintains a separate older-compiler compatibility job.
- The tracing Valuable wrapper `RedactedValuable` is renamed to
  `TracingRedactedValue`, its redacted contents are read through the consuming
  `into_inner(self)` instead of a borrowing `inner(&self)`, and it is no longer
  `Clone`. A clone would hand out a second handle to shared interior-mutable
  inner state, letting a caller insert a fresh secret after redaction and have
  the original wrapper log it.
- `PolicyApplicableRef` for `RefCell<T>` again uses
  `Output = RefCell<T::Output>`, restoring the public contract from 0.10.0.
  Code that depended specifically on the 0.10.1 `PolicyRefCellOutput`
  association must update; generated formatting still emits `<borrowed>` on a
  conflicting mutable borrow through a separate internal route.
- Custom `PolicyApplicableRef` types used by `SensitiveDisplay` must now also
  implement the formatting companion trait. For a leaf that should retain the
  legacy behavior, add
  `impl redactable::__private::PolicyApplicableRefForFormatting for MyType {}`.
  The companion is an empty marker; library-owned recursive formatting uses a
  separate internal capability to propagate nested borrow conflicts.
- Direct generic calls to the legacy `PolicyApplicable::apply_policy` and
  `PolicyApplicableRef::apply_policy_ref` methods must prove
  `P::Kind: RecursivePolicyKind`. Generic code that may receive an IP policy
  should use the kind-aware `apply_policy` or `apply_policy_ref` free function.
  `PolicyApplicableRef::apply_policy_ref` and the `apply_policy_ref` free
  function use ordinary `RefCell` borrowing and panic if a traversed `RefCell`
  is mutably borrowed. Generated `SensitiveDisplay` formatting renders
  `<borrowed>` instead.
- `SlogRedactedExt` no longer has a `Debug` supertrait. Generic code that used
  `T: SlogRedactedExt` as proof of `T: Debug` must add an explicit `Debug`
  bound. Types implementing `Redactable + Serialize` can call
  `.slog_redacted_json()` without implementing `Debug`.

### Removed

- Removed repository scripts that rewrote authorship, commit trailers, and tags.

### Documentation

- Corrected the README's clone-based output and tracing adapter bounds by
  removing the proposed `RefUnwindSafe` compatibility gate.
- Made the exact `PaymentEvent` slog example part of the standalone README
  consumer doctest suite.
- Documented the existing E0509 limitation when a `Sensitive` container itself
  implements `Drop`, and clarified that every such container is unsupported,
  including Copy-only shapes and `SensitiveDual`. Fields with their own drop
  behavior remain supported inside containers that do not implement `Drop`.
- Clarified that clone-free map formatting applies to the generated text/secret
  recursive route; IP-policy maps rebuild an owned projection and clone allowed
  keys and `HashMap` hashers. Corrected container traversal wording and
  documented `SensitiveValue` policy precedence and the testing-feature risk.
- Corrected the ambiguous `SensitiveValue::from("...".into())` example and
  documented the `nested-values` feature required by downstream slog drains.

### Fixed

- Release publication now verifies identity, not just a version number. An
  existing crates.io version is only accepted as "already published" when its
  checksum matches the archive this release just packaged and inspected, and a
  yanked version is refused outright. Previously a retry could skip publishing
  `redactable-derive` because the version number existed, then publish
  `redactable` against a derive built from different source - permanently, since
  crates.io is immutable and the runtime pins the derive with `=`.
- The immutable-action guard now catches every YAML form a `uses:` key can take,
  including the inline list item (`- uses: x@tag`) and flow style
  (`- { uses: x@tag }`), and scans composite actions under `.github/actions`.
  It previously matched only line-start `uses:`, so the other forms passed
  silently. The guard now has mutant tests of its own, run in CI.
- `cargo-audit` and `cargo-deny` are pinned to reviewed versions in CI, so a
  supply-chain gate cannot change underneath a release without review.
- The consuming tracing Valuable adapter is now exercised end-to-end through a
  real subscriber and visitor with a canary, rather than only inspecting the
  redacted value through `inner()`.
- The panic-abort fixture now carries a locked dependency graph and can fetch
  it before exercising its subprocesses, so the standard workspace test
  command works with an empty Cargo cache. CI verifies that clean-cache path.
- Compile-fail coverage now protects both halves of the tracing Valuable
  wrapper invariant: the wrapper is neither cloneable nor borrowable through
  an `inner()` method.

- Added consuming output, JSON, tracing Debug, and tracing Valuable adapters.
  Each redacts the owned value through `.redact()` rather than cloning it first,
  so a live `RefCell` mutable borrow no longer panics on these routes. (`.redact()`
  itself may still clone internally — an `Arc`/`Rc` referent, or a `HashMap`/
  `HashSet` hasher.) They
  accept every `Redactable` shape, including types using
  `#[redactable(recursive)]`. Traversal through `Arc` or `Rc` still clones the
  shared referent because another owner may hold it, so a live `RefCell` mutable
  borrow behind an `Arc`/`Rc` can still panic. Prefer unique ownership (`Box`)
  for values you log; `Arc<RefCell<T>>` is `!Send + !Sync` and an anti-pattern
  regardless. Retained borrowed clone-based adapters now document their panic
  behavior for live `RefCell` mutable borrows.
- Removed the owned-capability trait hierarchy that briefly backed those
  adapters (`CloneFreeRedactable` and its supporting traits). It duplicated the
  traversal `.redact()` already performed, and its only real effect was to
  reject `Arc`/`Rc` statically. That guarantee was not worth its cost: the
  generated capability leaked the derived type's field types into a public
  associated type, so a `pub` type holding a private field type failed to
  compile with `error[E0446]: private type ... in public interface`. Deleting
  the hierarchy fixes that regression and makes recursive types work through the
  consuming adapters. Code naming `CloneFreeRedactable` in a bound should drop
  it; no other source change is needed.
- Pinned every third-party verification/release action to an immutable commit,
  disabled persisted checkout credentials, added Dependabot updates and an
  immutable-reference check, and extended CI to strict-rustdoc every isolated
  feature.
- Generic policy parameters on concrete scalar and typed-IP
  `SensitiveDisplay` fields now use the selected policy-kind capability instead
  of requiring the field to be a generated recursive container. The Syn
  spelling classifier was removed: alias-hidden or otherwise ambiguous
  library-owned containers select their route explicitly with
  `#[redactable(generated_formatting)]`, preserving legal downstream empty-marker
  specialization on stable Rust.
- Misplaced field-only helper attributes now fail with direct diagnostics, and
  stable rustfmt no longer loads ignored nightly-only settings.
- Generated borrowed slog output no longer serializes raw values as a safety
  preflight. It fails closed without invoking user serializers; owned
  `.slog_redacted_json()` redacts through `.redact()` like the JSON,
  redacted-output, and tracing consuming adapters.
- Recursive derives no longer repeat recognized direct self-referential field
  predicates. `#[redactable(recursive)]` provides an explicit bound override for
  crate-qualified, alias-hidden, and mutually recursive generic fields without
  weakening complete-type bounds on unrelated fields. It composes with
  `legacy_formatting`: cyclic field bounds remain suppressed while the required
  reference projection and output-format bounds remain present.
- Text/secret recursive policy formatting is compositionally closed for sets of maps, borrows map keys
  and hashers without `Clone`, invokes exactly the requested compact or alternate
  Debug mode once per key, and resolves `&str` aliases through trait behavior
  rather than syntax.
- Restored empty downstream `PolicyApplicableRefForFormatting` implementations.
  Custom leaves nested in containers can opt into their ordinary
  `PolicyApplicableRef` projection with `#[redactable(legacy_formatting)]`, while
  the default library-owned route remains clone-free and borrow-conflict safe.
  The empty marker is required only for automatic direct custom-leaf dispatch;
  the explicit route instead requires `PolicyApplicableRef` and the selected
  output-format bound. Standalone `Sensitive` rejects the display-only option;
  `SensitiveDual` supports it.
- Made `NotSensitiveDebug<T>` transparently delegate to the inner `Debug` output.
- `IpAddress` policy dispatch is now type-directed after generic substitution,
  so aliases and generic policy parameters cannot bypass IP container checks.
  Raw typed IP values remain bare-field-only; recursive containers accept text
  leaves and `SensitiveValue<_, IpAddress>`, and maps preserve keys only when
  the key type is on the sealed safe-key allowlist.
- Explicitly non-sensitive JSON and generated slog serialization now use a
  fixed `"[REDACTED]"` JSON string on serialization failure without exposing
  serializer errors or input data.
- `NotSensitive<T>` now provides slog and tracing certification while leaving
  the unwrapped raw type uncertified.
- Derive-generated identifiers are allocated without colliding with user
  fields, variants, type parameters, const parameters, or lifetimes.
- Generated policy formatting preserves the public `RefCell` output type and,
  for library-owned recursive formatting implementations, propagates borrow
  conflicts as `<borrowed>` without panicking, including with `panic = "abort"`.
- Documentation, CI coverage, and compiler-diagnostic snapshots now match the
  supported APIs and Rust 1.97 output.

## 0.10.1 - 2026-07-13

### Added
- `NotSensitiveDebug<T>` and `NotSensitiveDisplay<T>` now support owned-value
  extraction with `into_inner`, common value traits, and raw `Serialize` /
  `Deserialize` behind the `json` feature. Their Serde representation is the
  complete inner value for transport or storage and is not redacted log output.

### Fixed
- Derives now apply traversal, policy, and formatting bounds to complete field
  types, preserving the actual requirements of wrappers, maps, and policy
  outputs.
- User-defined types named `PhantomData` are traversed normally; only the real
  standard-library marker type receives marker passthrough behavior.
- Policy-formatted `RefCell` fields now emit `<borrowed>` instead of panicking
  when a mutable borrow is active.
- Qualified and dependency-renamed built-in policy paths, plus primitive type
  aliases, now behave like their short-name equivalents without misclassifying
  same-named custom policies.
- Generated derive bindings no longer collide with user fields, variants, or
  generic parameters.
- Generated slog and serialization support now follows the resolved
  `redactable` dependency, so consumers do not need undeclared direct `slog` or
  `serde` dependencies under feature unification.
- `.redacted_json()` now preserves its JSON output contract on serialization
  failure while keeping serializer details and sensitive input out of output.
- The tracing example, feature-isolation CI checks, and affected API
  documentation now match the behavior they exercise.

## 0.10.0

### Added
- `TracingRedactedDebugExt` now provides a plain `tracing` helper for
  structural `Sensitive` values, redacting a clone before recording it as a
  `Debug` field.
- `SensitiveValue<T, P>` and `NotSensitiveValue<T>` now implement `Deserialize`
  behind the `json` feature by deserializing the raw inner value and wrapping it,
  matching their raw `Serialize` behavior.
- Redaction traversal and certification now forward through `VecDeque`, arrays,
  tuples up to four elements, `Mutex`, and `RwLock`. Display formatting also
  supports arrays, tuples up to four elements, `Mutex`, and `RwLock`.

### Changed
- **Breaking:** `RedactedValuable::new` is now crate-private. Construct
  structured tracing values through `.tracing_redacted_valuable()` so callers
  cannot bypass the redaction step with an arbitrary prebuilt value.
- Redacted display formatting for `RefCell` now emits `<borrowed>` when the
  value is already borrowed instead of panicking. `Mutex` and `RwLock` display
  formatting emits `<locked>` when the value cannot be acquired immediately.
- Enum `Debug` output generated by derives now renders compact variant names
  such as `Name::Variant` instead of the token-spaced `Name :: Variant`.

### Fixed
- `SensitiveDisplay` format parsing now accepts `*` and `$` as legal fill
  characters after a fill/alignment pair while continuing to reject true
  dynamic width and precision.
- `SensitiveDisplay` now rejects hex-debug specifiers such as `{field:x?}` and
  `{field:X?}` instead of silently accepting unsupported formatting.
- Generated formatter, mapper, and debug-builder internals no longer collide
  with user fields named `f`, `mapper`, or `debug`.
- Zero-variant enums deriving `Sensitive` or `SensitiveDisplay` now generate
  valid empty-match bodies.
- Container-wrapped IP fields annotated with `#[sensitive(IpAddress)]` now emit
  a targeted compile error explaining the `SensitiveValue<_, IpAddress>`
  workaround.

### Documentation
- Clarified that `#[sensitive(IpAddress)]` applies to bare IP fields only; IP
  values inside containers should use `SensitiveValue<IpAddr, IpAddress>` or
  the corresponding concrete IP wrapper.
- Documented that the `#[sensitive(dual)]` missing-pair compile error does not
  currently fire for generic types.
- Documented the current `{field:?}` template behavior for unannotated
  walk-default fields: it still uses redacted-display semantics rather than
  standard `Debug` quoting.
- Updated the supported-type list for the new standard-library containers.

## 0.9.0

`Redactable` is now the certification trait, replacing the `DeclaredRedactable`
marker introduced in 0.8.0. One trait now carries both meanings: "this type has
declared redaction behavior" and "this type can be redacted".

### Changed
- **Breaking:** `Redactable` is no longer blanket-implemented over the traversal
  machinery. It is implemented by the `Sensitive`, `NotSensitive`, and
  `NotSensitiveDisplay` derives, by `SensitiveValue` / `NotSensitiveValue` and
  `serde_json::Value`, and forwarded through std containers of such types -
  never by bare leaves. `password.redact()` on a raw `String` no longer
  compiles: it was a no-op that read like a security action. Unannotated
  fields inside derived containers are unaffected (traversal uses the internal
  machinery, not `Redactable`).
- **Breaking:** the redacted-output extension traits (`RedactedOutputExt`,
  `RedactedJsonExt`, `SlogRedactedExt`) require plain `Redactable` again; the
  display-side gate (`SlogRedactedDisplayExt`, `RedactedDisplayValue`) requires
  `ToRedactedOutput`, which the display derives generate. Manual
  `RedactableWithMapper` implementors that opted into 0.8.0's
  `DeclaredRedactable` should implement `Redactable` instead.
- `tracing_redacted_valuable()` now also rejects raw values: it bounds on
  `Redactable`, which raw leaves no longer satisfy.

### Added
- `NotSensitiveDisplay` generates `ToRedactedOutput` (the `Display` text), so
  explicitly non-sensitive display types keep `slog_redacted_display()` and
  gain `tracing_redacted()`.

### Removed
- **Breaking:** the `DeclaredRedactable` marker trait. Its role is folded into
  `Redactable` (structural side) and `ToRedactedOutput` (display side).

## 0.8.0

Security-hardening release driven by a full-crate audit. Several fixes close
paths where sensitive data could reach logs unredacted; most are breaking.

### Fixed
- **Breaking:** keep-based policies (`Token`, `CreditCard`, `PhoneNumber`, `Pii`,
  `IpAddress`, `BlockchainAddress`) now fail closed: values at or below the keep
  window are fully masked instead of returned unchanged. A 4-character token
  under `Token` previously passed through `redact()`, `Debug`, and the logging
  integrations in clear text. The `Email` policy applies the same rule to short
  local parts.
- **Breaking:** the unredacted-`Debug` switch is now namespaced to this crate.
  Generated `Debug` impls branch on `cfg!(test) || redactable::__TESTING`
  instead of `#[cfg(any(test, feature = "testing"))]`, which resolved in the
  consumer's crate: enabling `redactable/testing` was a no-op, and a downstream
  crate with its own feature named `testing` silently got raw `Debug` output in
  production builds. All field types now need `Debug` in every build mode, not
  only under test.
- Variant-level `#[sensitive(...)]` and `#[not_sensitive]` on enums are rejected
  at compile time. They were silently ignored, so a variant that looked
  protected leaked its fields through `redact()`, `Debug`, and
  `redacted_display()`.
- `#[sensitive(dual)]` with only one of the two derives is now a compile error
  naming the missing counterpart. It previously compiled while silently
  dropping the redacted `Debug` impl (Sensitive-only) or the slog/tracing
  integration (SensitiveDisplay-only).
- IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`, the standard dual-stack
  representation of IPv4 clients) redact with the IPv4 rule. The plain IPv6
  rule kept the last 16-bit segment, which holds the last two octets of the
  embedded IPv4 address.
- The email policy splits on the last `@` instead of the first, so RFC-quoted
  local parts containing `@` no longer leak into the preserved domain segment.

### Added
- `DeclaredRedactable`: a marker trait for types whose redaction behavior is
  explicitly declared. Emitted by the `Sensitive`, `NotSensitive`,
  `NotSensitiveDisplay`, and `SensitiveDisplay` derives, implemented by
  `SensitiveValue`, `NotSensitiveValue`, and `serde_json::Value`, and forwarded
  through std containers.
- **Breaking:** `RedactedOutputExt`, `RedactedJsonExt`, `SlogRedactedExt`, and
  `SlogRedactedDisplayExt` now require `DeclaredRedactable`. Raw passthrough
  values (`String`, scalars, containers of them) previously satisfied these
  blanket impls as no-ops, so `password.redacted_output()` compiled, performed
  zero redaction, and carried the `SlogRedacted`/`TracingRedacted`
  certification markers.
- `rust-version = "1.93"` declared in both crates; CI tests on current stable
  with a dedicated MSRV check job.
- docs.rs builds with all features, so the `slog`, `tracing`, `json`, and
  `extras` APIs appear in the rendered documentation.

### Changed
- **Breaking:** `RedactedOutput` is `#[non_exhaustive]`. The `Json` variant is
  feature-gated, and feature unification meant an exhaustive downstream match
  could stop compiling when another crate enabled `json`.
- `redactable` now pins `redactable-derive` with an exact `=` requirement so
  the runtime/derive pair always resolves together.
- `RedactableWithFormatter` and `RedactedFormatterRef` are documented public
  API. They were `#[doc(hidden)]` even though `.redacted_display()` - the
  flagship `SensitiveDisplay` method - lives on the trait.

### Documentation
- README quick-start examples now compile as written: missing trait and policy
  imports added, and the display assertion goes through `.to_string()`.
- The wrapper-type example defines a local policy, matching the orphan-rule
  requirement the surrounding text describes.
- Documented the `chrono`, `time`, `uuid`, and `extras` features, the
  fail-closed short-value rule, the per-field attribute rule for enums, the
  IPv4-mapped IPv6 behavior, and the `DeclaredRedactable` certification gate.
- Fixed section links that pointed at a non-existent anchor.

## 0.7.1

### Fixed
- Narrowed the logging-safe `ToRedactedOutput` boundary so raw passthrough values like `String`
  no longer qualify as redacted output without an explicit wrapper or derived container.
- Made `SensitiveDisplay` policy formatting work for redacted containers such as `Option<String>`
  and `Vec<String>` in `{field}` templates.
- Restored IP address handling to the opt-in model. Unannotated IP address fields pass through
  unchanged, while `#[sensitive(IpAddress)]` still redacts them.
- Made the `ip-address` feature enable the redaction surface it depends on.
- Added clearer compile-time errors for sparse positional templates, unsupported format syntax,
  and `NonZero*` fields annotated with redaction policies.
- Removed `json`-only dead-code warnings from the `RedactedJson` internals.

### Documentation
- Documented the `serde_json::Value` default-redact exception, raw serialization behavior for
  `SensitiveValue`, derived `Debug` placeholder behavior, empty string redaction, and supported
  `SensitiveDisplay` format syntax.

## 0.7.0

### Added
- `#[sensitive(dual)]` container attribute for types that derive both `Sensitive` and
  `SensitiveDisplay`. Both macros read this attribute and coordinate: `Sensitive` skips `Debug`
  (letting `SensitiveDisplay` provide it), and `SensitiveDisplay` skips `slog`/`tracing`
  (letting `Sensitive` provide them). Each macro generates only its non-overlapping impls.

### Removed
- **Breaking:** `#[sensitive(skip_debug)]` container attribute. The only container-level option
  is now `#[sensitive(dual)]`.
- `#[sensitive_display(only)]` container attribute (superseded by `#[sensitive(dual)]`).

## 0.6.2

### Removed
- `SensitiveDisplay` no longer generates a `RedactableWithMapper` impl. This was added in 0.6.1
  but was a design mistake: newtypes that need structural redaction inside `Sensitive` containers
  should derive `Sensitive` directly. `SensitiveDisplay` is for display/formatting redaction only
  (`RedactableWithFormatter`). The 0.6.1 impl also caused compilation failures for types with
  `Box<dyn Trait>` fields, which are common in error types and one of the primary use cases for
  `SensitiveDisplay`.

## 0.6.1

### Fixed
- Suppress unused variable warnings for `#[sensitive(Policy)]` fields in the generated redacted
  `Debug` impl. The redacted debug destructure pattern now uses wildcard bindings (`field: _` for
  named fields, `_` for tuple fields) for sensitive fields instead of creating unused bindings.
  The `#[allow(unused_variables)]` attribute on the redacted `Debug` impl has been removed since
  it is no longer needed.

## 0.6.0

### Changed (BREAKING)
- Renamed `RedactableContainer` to `RedactableWithMapper`
- Renamed `RedactableDisplay` to `RedactableWithFormatter`
- Renamed `RedactedDisplayRef` to `RedactedFormatterRef`
- Renamed `RedactableWithPolicy` to `SensitiveWithPolicy`
- Removed `RedactableLeaf` trait (its functionality is now covered by `SensitiveWithPolicy`)
- All `Redactable*` internal traits are now consistently `#[doc(hidden)]`

## 0.5.3 - 2026-02-06

### Added
- `NotSensitive` derive now generates `slog::Value` / `SlogRedacted` and `TracingRedacted`
  implementations, giving it logging parity with `Sensitive`. The slog integration serializes
  the value directly as structured JSON (requires `Serialize` on the type, same as `Sensitive`).
- `#[sensitive]` and `#[not_sensitive]` attributes on `NotSensitive` types (container or field level)
  are now rejected with clear errors - the former because the type is explicitly non-sensitive,
  the latter because it is redundant.
- Bare `#[sensitive]` on derive macro containers is now rejected with a clear error instead of
  being silently ignored.

### Removed
- `NotSensitiveDisplay` no longer generates a `Debug` impl. Like `NotSensitive`, there is nothing
  to redact - use `#[derive(Debug)]` instead. The `#[not_sensitive_display(skip_debug)]` attribute
  has been removed accordingly.

## 0.5.2 - 2026-02-06

### Documentation
- Improved the decision guide with a three-question derive selection flow,
  common usage patterns, and a trait provision table showing what each derive
  generates.
- Clarified `NotSensitive` migration notes: add `#[derive(Debug)]` explicitly
  when replacing a `Sensitive` derive, and prefer `NotSensitiveDisplay` for
  non-sensitive `Display` types that need logging integration.

## 0.5.1 - 2026-02-06

### Fixed
- `NotSensitiveDisplay` now always delegates to `Display::fmt`, ignoring display templates (doc comments, `#[error("...")]`). Previously, detected templates caused the derive to parse placeholders and require fields to implement `RedactableWithFormatter`, which broke types with foreign field types (e.g. `anyhow::Error`, `std::io::Error`).
- `#[not_sensitive]` attributes on `NotSensitiveDisplay` fields are now rejected with a clear error message (the entire type is already non-sensitive).

## 0.5.0 - 2026-02-05

### Added
- `NotSensitiveDisplay` derive macro for types with no sensitive data that need logging integration
  - Provides symmetry with `SensitiveDisplay`: generates `RedactableWithFormatter`, `slog::Value`, `SlogRedacted`, and `TracingRedacted`
  - Requires `T: Display` and delegates `RedactableWithFormatter` to the existing `Display` implementation
  - Also generates `RedactableWithMapper` impl (no-op passthrough), so types can be used inside `#[derive(Sensitive)]` containers without also deriving `NotSensitive`
- `NotSensitive<T>` wrapper and `.not_sensitive()` escape hatch with no formatting preference
- `NotSensitive<T>` implements `slog::Value` when `T: slog::Value` and `SlogRedacted`/`TracingRedacted` when the inner type does
- `.not_sensitive_display()` for explicit `Display` formatting at logging boundaries
- Conditional `Debug` impl for `SensitiveDisplay` (redacted in production, unredacted in tests)

### Fixed
- `PhantomData<T>` fields no longer require `T: RedactableWithMapper` bound; they are automatically
  treated as passthrough without the need for `#[not_sensitive]` annotation

### Breaking
- `.not_sensitive()` no longer implies `Display` formatting; use `.not_sensitive_display()` for
  text output or `.not_sensitive_debug()` for `Debug` formatting

## 0.4.0 - 2026-02-05

### Added
- `serde_json::Value` support: `Value` is now treated as an opaque leaf type that fully redacts to `Value::String("[REDACTED]")` on any policy application
- Implementations for `PolicyApplicable`, `PolicyApplicableRef`, `RedactableWithMapper`, and `RedactableWithFormatter` for `serde_json::Value` (behind `json` feature flag)
- Safe-by-default behavior: unannotated `Value` fields in `#[derive(Sensitive)]` structs are fully redacted
- Support for nested types like `Option<Value>`, `Vec<Value>`, `HashMap<K, Value>`, etc.

## 0.3.0 - 2026-02-05

### Added
- `#[not_sensitive]` attribute now supported on `Sensitive` derive macro (previously only `SensitiveDisplay`)
- Both derive macros now have consistent field annotation options: `#[sensitive(Policy)]` and `#[not_sensitive]`

### Changed
- `#[not_sensitive]` attribute provides an alternative to `NotSensitiveValue<T>` wrapper for foreign types

### Removed
- `SensitiveData` derive macro alias (use `Sensitive` instead)

## 0.2.0 - 2026-02-04

### Added
- `SensitiveDisplay` derive for template-based redacted formatting (thiserror/displaydoc style)
- `#[not_sensitive]` attribute for explicit opt-out in `SensitiveDisplay` templates
- `PolicyApplicableRef` trait for reference-based policy application (no Clone required)
- `apply_policy_ref` function for reference-based redaction
- slog support for `SensitiveValue<T, P>` where T implements `SensitiveWithPolicy`
- Supply chain checks in CI (cargo-audit, cargo-deny)

### Changed
- `SensitiveDisplay` requires explicit annotation for every field in templates
- `SensitiveDisplay` no longer requires `Clone` for policy-annotated fields
- `HashMap`/`HashSet` policy application now uses `BuildHasher + Default` instead of `Clone`
- Serialization error fallbacks now include error details

### Removed
- `SensitiveError` (use `SensitiveDisplay` instead)
- `Error` policy marker
- `RedactableError` renamed to `RedactableDisplay` (now `RedactableWithFormatter` as of 0.6.0)
