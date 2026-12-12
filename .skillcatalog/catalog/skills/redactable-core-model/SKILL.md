---
name: redactable-core-model
description: "Use when deciding whether Redactable fits a Rust data flow and where redaction belongs. Covers protection limits and boundary placement; use the focused skills for derive, policy, wrapper, logging, or review decisions."
metadata:
  skillcatalog/display_name: "Redactable Core Model"
  skillcatalog/author: "Salvatore Formisano"
  skillcatalog/created_at: "2026-04-29T15:18:46Z"
  skillcatalog/updated_at: "2026-12-12T20:41:19Z"
---
# Redactable Core Model

Use Redactable when typed Rust values need an explicit disclosure policy for
logs, diagnostics, or other selected output. This guidance targets 0.19. Check
the consumer's locked version before applying version-specific contracts.

## Decide what is being protected

- Name the output, its audience, and the data it may reveal before selecting a
  policy. A value acceptable in one diagnostic channel may be unsuitable in
  another. Use separate projections when their disclosure needs differ.
- Preserve the context that audience needs to explain an operation. Choose
  masking field by field for concrete credentials, unnecessary personal data,
  or a stated domain confidentiality rule. Free-form or caller-supplied text
  does not establish such a rule. Compiler declarations express the decision.
  They do not require every field to be secret.
- Redact at the observation boundary. Keep raw application data for business
  operations that need it. Do not replace stored values, queue payloads, or API
  inputs with redacted copies unless that is the intended product behavior.
- Redactable does not discover secrets, enforce access control, encrypt stored
  data, or erase raw values from memory. Ordinary field access and serialization
  can still expose them. Use separate protections for those requirements.
- Treat a redacted value as a selected disclosure, not proof of anonymity.
  Policy fragments, public identifiers, collection sizes, and relationships
  can still identify a person or reveal activity.

## Keep decisions with the data

Let a nested type own its field policies. Leave its containing field unannotated
when that behavior is wanted. A public declaration on the containing field
skips traversal, including the nested policies.

Use the original value up to the point where an observer needs output.
A checked value stays valid because the producer borrows it. Give the
observer the output selected by `Redactable`. Choose `redact_as_json()`
for records that other tools must traverse and `redact_as_string()` for
messages. Keep the event or wire type as the only accepted input to
persistence. A snapshot can itself serialize.

Choose whether the audience may know the shape. A list of masked payments
reveals activity. One marker for the field hides the count as well.
A public before and after balance can still reveal the payment.

## Check the boundary

Trace each output through the actual logger, formatter or report. A checked
macro rejects a raw leaf. Plain Serde, ordinary logging and an error's
source chain can still disclose raw values. Review handwritten producers
and approved public serializers separately. A type declaration cannot
verify the content they choose.

## Mechanics

- [Disclosure decisions](https://github.com/sformisano/redactable/blob/main/README.md#choose-what-diagnostics-retain)
- [Producer composition](https://github.com/sformisano/redactable/blob/main/docs/reference.md#producer-composition)
- [Logging backends](https://github.com/sformisano/redactable/blob/main/docs/reference.md#logging-backends)
