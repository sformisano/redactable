# Redactable skill catalog

The [catalog](catalog/) contains six skills for selecting and reviewing
Redactable policies. Install the `redactable` stack or the `redactable-skills`
bundle to use all six. Individual skills also work independently.

The [guide](../README.md) explains how to choose disclosure. The
[reference](../docs/reference.md) specifies supported types, output shapes
and logging behavior. The skills link to the current repository documents.
Check the version your application builds before applying the guidance.

## Installation

Use SkillCatalog 0.10.1 or later to discover `.skillcatalog/catalog` inside the library repository.
For a fresh profile, replace `/absolute/path/to/project` with the delivery directory.

```sh
skc catalog add https://github.com/sformisano/redactable.git
skc settings enable codex
skc profile create redactable-project /absolute/path/to/project \
  --entry bundle:redactable-skills:redactable-skills
skc deliver
skc deliver --check
```

Enable `claude-code` as well when that target is needed. For an existing profile,
select stack `redactable` or bundle `redactable-skills` from catalog
`redactable-skills`. Both contain the six consumer skills.

## Maintenance and validation

When library behavior changes, inspect the skill that owns the affected decision.

| Skill | Decision | Mechanical contract |
| --- | --- | --- |
| `redactable-core-model` | Fit, protection limits, boundary placement | [Protection boundary](../README.md#choose-what-diagnostics-retain) |
| `redactable-derive-selection` | Structured, text, dual, or public output | [Derive contracts](../docs/reference.md#what-each-derive-generates) |
| `redactable-field-policies` | What each field may reveal | [Policies](../README.md#custom-policies), [supported types](../docs/reference.md#supported-types) |
| `redactable-wrappers-and-escape-hatches` | Policy ownership, foreign types, bypasses | [Wrapper contracts](../docs/reference.md#wrapper-contracts) |
| `redactable-logging-boundaries` | Checked fields, sink representation, cost | [Checked logging](../README.md#logging), [adapter contracts](../docs/reference.md#output-and-adapter-contracts) |
| `redactable-review-checklist` | Evidence and findings across an existing change | [Testing](../docs/reference.md#testing-redacted-output) |

Run these checks from the repository root, with `TMPDIR` set to an existing
task-owned directory with enough space.

```sh
bash .github/scripts/check-skillcatalog.sh
python3 .github/scripts/check-skill-links.py
```

The catalog check uses a checksum-pinned SkillCatalog CLI and disposable configuration.
It does not register the catalog or change installed profiles. The link checker
validates every skill's Markdown destinations and heading anchors against this
checkout, including absolute links to this repository. API examples live in the
product docs and run through the [consumer doctest commands](../CONTRIBUTING.md#examples),
including the explicit configuration for tracing Valuable.

Exercise a risky case and a valid counterexample. For example, a public
declaration on a containing record can expose nested secrets. A display-only
type can deliberately omit an unreferenced field.
