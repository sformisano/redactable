---
name: redactable-review-checklist
description: "Use for a design or code-review pass over Redactable usage. Trace disclosure paths and assess evidence; does not trigger on unrelated Rust code merely because it handles data."
metadata:
  skillcatalog/display_name: "Redactable Review Checklist"
  skillcatalog/author: "Salvatore Formisano"
  skillcatalog/created_at: "2026-04-29T15:18:46Z"
  skillcatalog/updated_at: "2026-12-12T20:42:11Z"
---
# Redactable Review Checklist

For Redactable 0.19, review from the intended audience to the actual record.
Tie each finding to a reachable output, a stated need and an observed result.
Keep disclosure failures distinct from lost context and volume problems.

## Questions to resolve

1. What does the operator need? Keep useful approved correlation data.
   Check joined events for deductions such as a payment from two balances.
2. Does each nested producer keep its own decisions? Challenge broad public
   declarations, bypasses, custom policies, formatters and serializers.
   Index a field inside an array of records in the JSON output. Check that
   the value has the expected type without parsing a second time.
   An intentionally omitted display-only field can be appropriate.
3. Is the shape public? Exercise absent and populated options, results,
   masked sets, keys and empty collections. Compare whole-field secrecy to
   the number of observable elements. Review raw JSON and map masking
   with the actual feature set.
4. Does the original value remain valid? Compare raw wire output and every
   historical payload against diagnostic text, JSON, Debug and real logs.
   Include invalid declarations, generic bounds and hostile raw formatters.
5. Can a returned error disclose partial data or the error message? Check
   both channels, disabled log sites and resource limits where relevant.
6. Check the actual index schema and log volume. A marker is a string even
   when the wire value is a number. Direct collections can be unbounded.

Report the trigger, observed impact, affected location and a focused
correction. Name untested paths separately. A missing annotation indicates
a decision to resolve. Its type alone cannot tell you which decision is safe.

## Mechanics

- [Disclosure decisions](https://github.com/sformisano/redactable/blob/main/README.md#choose-what-diagnostics-retain)
- [Producer composition](https://github.com/sformisano/redactable/blob/main/docs/reference.md#producer-composition)
- [Testing outputs](https://github.com/sformisano/redactable/blob/main/docs/reference.md#testing-redacted-output)
