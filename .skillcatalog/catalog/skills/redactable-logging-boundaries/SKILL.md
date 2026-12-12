---
name: redactable-logging-boundaries
description: "Use when designing or changing a logging, tracing, telemetry, or diagnostic path that uses Redactable. Decide where conversion occurs, which representation reaches the sink, and how to verify disclosure and runtime costs."
metadata:
  skillcatalog/display_name: "Redactable Logging Boundaries"
  skillcatalog/author: "Salvatore Formisano"
  skillcatalog/created_at: "2026-04-29T15:18:46Z"
  skillcatalog/updated_at: "2026-12-12T22:26:43Z"
---
# Redactable Logging Boundaries

For Redactable 0.19, trace each message argument and field to the recorder.
Use checked macros when callers must supply declared producers. A literal
message, an unchecked macro and a raw error chain can transmit data outside
those declarations.

## Choose the representation

Use structured output for filtering and correlation. Pass a declared
producer to a checked field. When composing a JSON document directly,
insert `redact_as_json()` so nested objects and arrays stay traversable.
Use `redact_as_string()` for messages. Confirm the logger preserves the
shape you need. A stable tracing subscriber receives a structured field
as compact JSON text. A JSON formatter can escape that string again.
If you need to query nested fields, verify the subscriber's support for
structured values and inspect a recorded event.

A native slog field can hide every useful field behind a placeholder.
Test the checked macro or the structured adapter with a real drain.
Check both outputs of a dual producer. Avoid raw child formatters.

Keep application values in storage and project at observation time.
Save a snapshot when several consumers need the same selection. An
unbounded list of producers works directly. Choose a limit for
large collections. An omitted count still reveals volume. An item limit
cannot bound a single item or prevent recursion in a cyclic graph.

## Test what reaches the observer

Capture backend records. Check exact public context, missing secrets and
the representation of nested fields. Exercise returned formatting and
serialization errors after a partial write. Require a safe fallback with
no fragment or error message. Check index mappings before changing a
numeric field to a string. Keep policies deterministic and inexpensive.

## Mechanics

- [Reading a recorded event](https://github.com/sformisano/redactable/blob/main/README.md#slog)
- [Logging backends](https://github.com/sformisano/redactable/blob/main/docs/reference.md#logging-backends)
- [Adapter contracts](https://github.com/sformisano/redactable/blob/main/docs/reference.md#output-and-adapter-contracts)
- [Testing outputs](https://github.com/sformisano/redactable/blob/main/docs/reference.md#testing-redacted-output)
