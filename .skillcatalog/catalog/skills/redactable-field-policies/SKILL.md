---
name: redactable-field-policies
description: "Use when authoring or reviewing field annotations in Rust code and examples. Choose which values stay visible, which need partial masking, and which require full concealment, including fields inside JSON and containers."
metadata:
  skillcatalog/display_name: "Redactable Field Policies"
  skillcatalog/author: "Salvatore Formisano"
  skillcatalog/created_at: "2026-04-29T15:18:46Z"
  skillcatalog/updated_at: "2026-12-04T12:41:15Z"
---
# Redactable Field Policies

For Redactable 0.18, choose field disclosure from the intended audience and the
value's meaning. Confirm the consumer's locked version before applying library
contracts. A policy name does not establish the right disclosure.
The [product disclosure decision](https://github.com/sformisano/redactable/blob/main/README.md#choose-what-diagnostics-retain)
owns the library's baseline; the checks here apply it to field choices.

## Preserve useful context for the audience

Identify the output, its audience, and stated domain confidentiality requirements
before choosing policies. Restricted operator logs and public outputs can need
different projections of the same data. Access and retention remain host duties.

In restricted review diagnostics, preserve useful names, branches, IDs, titles,
labels, commit messages, paths, comments, and relevant review content by default.
Mask concrete credentials or authentication tokens, unnecessary personal data,
and values covered by a stated domain confidentiality requirement. Financial
Account data can need protection without making ordinary review context
confidential.

A value is not secret merely because it is `String`, free-form, caller-supplied,
internal, or from a private repository. The possibility of an embedded secret
does not justify masking a whole field. Where credentials actually enter a value,
select a boundary projection that protects them while retaining useful context.
Redactable applies declared policies; it does not detect secrets in content.

Keep operational identities, cursor positions, and provenance labels or locators
useful for correlation. Keep concrete credentials and domain-confidential values
out of those representations. Typed request identifiers and filters used as
ordinary fields retain their nested policies; their diagnostic purpose does not make every field public.

For erased data, use a mapping-owned projection that knows its domain policy.
When no such projection exists, state an explicit omission reason and retain
available identity, version, source, and shape metadata. Erasure alone does not
establish that every original value is confidential.

Choose omission, truncation, and collection limits separately to control volume.
State size or relevance limits and omitted counts without calling them secrecy
policies. Preserve original business values and raw serialization where those
interfaces are supported.

## Choose disclosure deliberately

For a webhook service’s restricted operator log, these fields serve different purposes:

| Field and purpose | Field annotation | Expected diagnostic |
| --- | --- | --- |
| Connection ID, webhook ID, and media type help the operator match a retry and diagnose a rejected format. | `#[not_sensitive]` | Keep `gitlab-ci`, `delivery-42`, and `application/json` as supplied. |
| A contact address helps route a support case. The audience may see the domain and the first two characters of the local part. | `#[sensitive(Email)]` | `alice@example.com` becomes `al***@example.com`. |
| A bearer credential authorizes a request. The operator needs none of its characters. | `#[sensitive(Secret)]` | The string becomes `[REDACTED]`. |

Two strings called IDs can deserve different policies. A webhook delivery ID
correlates attempts. A session ID that grants access is a credential. For a new
field, reuse the owner’s decision for the same audience and purpose. If the
contract is unclear, surface the specific question, such as whether the ID
authorizes a request. A copied annotation or an invented fixture name is weak
evidence for either disclosure or concealment.

Choose a partial policy by what it actually retains. `Email` exposes part of the
local name as well as the domain. `Token` exposes a suffix. Use a smaller
projection if the audience may see only the domain. `Pii` masks text according
to its configured window and does not detect personal information.
- Exercise custom windows on invented but realistic empty, short, boundary,
  long, and Unicode inputs. Built-in keep policies fully mask values at or below
  their window; just above it, most of the value may remain visible. Assert
  exact expected output independently of the policy implementation.
- Assess `#[not_sensitive]` against the output paths that use it. Structural
  passthrough retains the whole value; a display-only field exposes the selected
  formatter's output. Audit that representation, including nested data it emits.
  Concrete personal-data or confidentiality requirements can protect IDs and
  timestamps too. A field's primitive type alone establishes neither secrecy nor
  public disclosure.
- Let nested declared types apply their own policies. Use a leaf policy where
  the whole value has one meaning; do not use an outer public declaration to
  silence missing support for a sensitive inner value.

## Check the representation

Text and typed IP policies disclose different fragments. For example, the same
address `1.2.3.4` becomes `***.3.4` as text but `0.0.0.4` as a typed IP. Choose
the representation and policy together; also assess any preserved port.

Structural map traversal keeps each key and redacts the values. String and
integer keys qualify directly. Derive `NotSensitive` on a public custom key
and retain the value policy. Use a typed entry with separate key and value
fields when the key needs redaction. Declaring the map field public exposes
its values as well. Review actual key contents even for admitted key types.

`mask-map-keys` changes the serialized object keys in `Sensitive` and
`SensitiveDual` producer JSON. Structural key admission also applies with that
feature enabled. Check templates and direct `Debug` separately. The
[map-key output contract](https://github.com/sformisano/redactable/blob/main/docs/reference.md#map-key-output)
covers the output and feature scope.

Apply `#[sensitive(Secret)]` directly to a supported container when each
scalar needs full concealment. For example, a credential in `Vec<u8>`
retains its length and masks each byte as zero. Use a custom view when the
audience needs a different shape, such as a byte count.

Redacted set elements may become equal and collapse. Use a sequence projection
if the output needs to preserve cardinality, and decide whether revealing that
cardinality is itself acceptable. Scalar replacement can also create ordinary
values such as zero; do not feed that projection back into business decisions.

A `serde_json::Value` field in `Sensitive` or `SensitiveDual` needs an explicit
decision, including when an alias or container holds the JSON. For a reviewed
public representation, use `#[not_sensitive]`. For mixed data, use a typed
view that keeps the operational fields and protects the confidential ones.
Use `#[sensitive(Secret)]` when the whole JSON value must be concealed.
For a tuple, derive `Sensitive` on a tuple struct and annotate its fields
individually.
Check the decision against future payloads as well as today's sample.

Verify representative useful and protected values together. Assert useful values
remain visible and protected values are absent from the configured sink output.
Check text, structured output, and actual `Debug` paths separately. Preserve
original values in business processing and supported raw serialization tests.
Include previous/current values and legitimate unknown vocabulary when the
observed contract accepts them. A mask-presence assertion alone is insufficient.

## Custom policies and unsupported shapes

Use a custom policy only when its disclosure is clearer and better justified
than a built-in choice. Review both structural and formatted output; custom
implementations are responsible for every sensitive part they retain.

Support for traversal does not imply support for every policy annotation or
derive. Consult the type contracts before changing a field to make it compile.
In particular, do not turn a sensitive `NonZero` value or locked value public
because a policy cannot be applied directly; use a suitable output projection.

## Mechanics

- [Built-in and custom policies](https://github.com/sformisano/redactable/blob/main/README.md#policies-and-reference)
- [Supported types and policy constraints](https://github.com/sformisano/redactable/blob/main/docs/reference.md#supported-types)
- [Empty, short, and container behavior](https://github.com/sformisano/redactable/blob/main/docs/reference.md#precedence-and-edge-cases)
- [Custom formatting contract](https://github.com/sformisano/redactable/blob/main/docs/reference.md#custom-policy-formatting)
