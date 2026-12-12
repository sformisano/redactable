---
name: redactable-derive-selection
description: "Use when choosing or changing a Redactable derive for an owned Rust type. Decide between structured, display-only, dual, and public output from actual consumers; do not use this as an API reference."
metadata:
  skillcatalog/display_name: "Redactable Derive Selection"
  skillcatalog/author: "Salvatore Formisano"
  skillcatalog/created_at: "2026-04-29T15:18:46Z"
  skillcatalog/updated_at: "2026-12-12T22:26:43Z"
---
# Redactable Derive Selection

In Redactable 0.19, choose the derive by what the reader or tool needs
to receive. A text logger can take the compact JSON from `Sensitive`.
Choose a template when the wording or the selection of fields matters.
Use a separate view for an audience that needs less information.

| Need | Choice |
| --- | --- |
| A record, scalar or nested diagnostic value | `Sensitive` |
| A message with deliberate omissions | `SensitiveDisplay` |
| A message and separately usable fields | `SensitiveDual` |
| An entirely reviewed public serializer or formatter | `NotSensitive` or `NotSensitiveDisplay` for that representation |

A display-only child contributes a `message` object to a structured
parent. If the parent needs to query the child's fields as well, choose
`SensitiveDual` for the child. Review every field in the record, including
those you left out of the message.

## Respond to a declaration error

Leave a nested producer unannotated. Give a raw field an explicit
decision on its owning type. Check the actual generic bounds and every
retained payload type. Never approve a whole type just to compile.

A checked value with a private constructor can derive `Sensitive` directly.
Keep its wire serializer independent. If wire attributes control omission,
renaming or tags, use a borrowed view with the intended diagnostic shape.
Check any manual serializer separately, especially when it omits fields.

## Mechanics

- [Choosing a derive](https://github.com/sformisano/redactable/blob/main/README.md#choosing-what-to-use)
- [Derive contracts](https://github.com/sformisano/redactable/blob/main/docs/reference.md#what-each-derive-generates)
- [Wire attributes](https://github.com/sformisano/redactable/blob/main/docs/reference.md#wire-attributes)
- [Borrowed views](https://github.com/sformisano/redactable/blob/main/docs/reference.md#borrowed-views)
