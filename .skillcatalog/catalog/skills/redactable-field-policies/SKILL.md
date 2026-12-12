---
name: redactable-field-policies
description: "Use when authoring or reviewing field annotations in Rust code and examples. Choose which values stay visible, which need partial masking, and which require full concealment, including fields inside JSON and containers."
metadata:
  skillcatalog/display_name: "Redactable Field Policies"
  skillcatalog/author: "Salvatore Formisano"
  skillcatalog/created_at: "2026-04-29T15:18:46Z"
  skillcatalog/updated_at: "2026-12-12T22:35:41Z"
---
# Redactable Field Policies

Identify the observer and the decision they need to make. Keep useful
correlation fields, such as a public delivery ID or retry count. A private
account ID or a token that authorizes a request needs a separate decision.
A field's name, Rust type or source cannot determine sensitivity.

Keep credentials and unnecessary personal data out of free-form summaries.
Use an application-owned view to select the safe parts of raw JSON. If the
payload cannot be inspected safely, report only approved context. Check
whether a field name reveals a private fact or an omitted count reveals
activity. Hiding every value can still leave both visible.

## Choose disclosure deliberately

For a webhook service’s restricted operator log, these fields serve different purposes.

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
  their window. Just above it, most of the value may remain visible. Assert
  exact expected output independently of the policy implementation.
- Leave a nested producer unannotated. Approving its entire serializer
  can expose private fields. Approving a template field authorizes the
  formatter used by that placeholder.
- For versioned records, check each retained field type independently.
  Confirm its producer or the policy that covers it.

## Review shape separately

`Secret` withholds the entire field. An empty map, `None` and an error
are indistinguishable from populated values. Use an element policy on a
domain type or `SensitiveValue` when the observer needs each position.
Check length, ordering, variants, keys and optional presence explicitly.
Equal masked set members still reveal the original count.

Check what a reader can infer from public fields together. For example, a
balance before and after a purchase can reveal the amount even when the
amount field itself is hidden.

A key can identify a customer even when its value is hidden. Approve only
reviewed keys. Use an entry view if keys and values need different policies.
Treat raw JSON as a complete payload. Select a typed subset when possible.
Key masking cannot protect values.

## Review custom policies

A policy receives the whole annotated field. Justify and test the retained
information, including boundary values and correlations across fields.
Use a producer when the selected output needs a numeric or structured type.
Check conservative Debug separately from the policy result.

## Mechanics

- [Policy contracts](https://github.com/sformisano/redactable/blob/main/docs/reference.md#custom-policy-formatting)
- [Shape decisions](https://github.com/sformisano/redactable/blob/main/README.md#decide-whether-the-shape-is-public)
- [Map keys](https://github.com/sformisano/redactable/blob/main/docs/reference.md#map-key-output)
