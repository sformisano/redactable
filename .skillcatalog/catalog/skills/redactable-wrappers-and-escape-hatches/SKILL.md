---
name: redactable-wrappers-and-escape-hatches
description: "Use when deciding whether a sensitive leaf should carry its policy, adapting a foreign value, or assessing a Redactable bypass or raw accessor. Covers justification and scope of escape hatches, not wrapper API syntax."
metadata:
  skillcatalog/display_name: "Redactable Wrappers And Escape Hatches"
  skillcatalog/author: "Salvatore Formisano"
  skillcatalog/created_at: "2026-04-29T15:18:46Z"
  skillcatalog/updated_at: "2026-12-12T19:33:57Z"
---
# Redactable Wrappers And Escape Hatches

For Redactable 0.19, keep a reusable business policy with its domain type.
Use `SensitiveValue` for an independently travelling leaf or an individual
element without a domain type. Its wire serialization and raw accessors
still expose the original. Its Debug hides even partial policy results.
Use a local borrowed view for a foreign type with multiple decisions.

## Limit disclosure to its purpose

A bypass approves the complete output of a selected serializer or
formatter. Audit that output, including future fields and nested data.
A raw Debug implementation may reveal more than Display. A public
serializer can bypass a nested producer. Prefer direct delegation to
a saved snapshot, especially when map keys may be masked.

For maps, review key and value separately. Use a public key newtype only
for labels whose spelling is safe. For a credential map, consider hiding
the entire field, including count. Exposing entries to recover a policy
on one leaf can leak private metadata.

Trace values after extraction, copying or conversion to raw JSON. They
can reach unchecked logging or storage without the original policy.

## Mechanics

- [Wrapper contracts](https://github.com/sformisano/redactable/blob/main/docs/reference.md#wrapper-contracts)
- [Borrowed views](https://github.com/sformisano/redactable/blob/main/docs/reference.md#borrowed-views)
