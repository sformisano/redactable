# Contributing to Redactable

For a change to a declaration, check what the compiler accepts and what a
caller can observe. For a change to logging, inspect the event the backend
receives. A correct call to `redact_as_json()` alone can't tell you whether
the logger received an object, a string or a placeholder.

## Where to add a test

The integration tests live in `redactable/tests`. Start with the smallest
test that reproduces the behavior, then run the related feature combinations.

| What you're checking | Where it belongs |
| --- | --- |
| A value's JSON, text, `Debug` or ordinary Serde output | `diagnostic_projection/`, with shared payment types in `fixtures.rs` |
| Delegation through references, erased types or saved output | `snapshot_composition.rs` |
| Built-in text policies | `text_policies/examples.rs` for specific outputs and `properties.rs` for general rules |
| A derive accepts or rejects a declaration | `ui/pass/<topic>/` or `ui/fail/<topic>/`, run by `ui_safety.rs` |
| Bounds on a generic declaration | `ui/generics/`, run by `generic_declarations.rs` |
| A diagnostic appears once and suggests a valid fix | `declaration_diagnostics.rs` |
| Which combinations of policy and field types compile | `policy_admission/` |
| A logger receives the expected data | `integration_log.rs`, `integration_slog.rs` or `integration_tracing.rs`, plus the checked macro tests |
| Behavior that depends on a separate Cargo build | `cargo-fixtures/` at the repository root, or a focused test such as `panic_abort.rs` |

For example, to check a change to collection redaction, start with the
container tests and the policy declarations.
Use Rust 1.97.0 for the contributor checks, as CI does.
The compile-test snapshots depend on this version's diagnostic wording.

```sh
cargo +1.97.0 test --locked -p redactable --test diagnostic_projection containers::
cargo +1.97.0 test --locked -p redactable --test policy_admission
cargo +1.97.0 test --locked -p redactable --test ui_safety --all-features
```

### Compile tests

The test runners discover files by directory. Give a rejection case a
matching `.stderr` file. Read the actual compiler message before accepting
a new snapshot. A broken import can make a compile-fail test pass for the
wrong reason. Keep feature-dependent cases in `ui/features/` and checked
logging cases in `ui/logging/`. Run `ui_log` with each backend on its own
because the number of reported errors depends on the enabled emitters.

The policy tests run a working consumer before compiling a second consumer
with invalid declarations. Each declaration needs a policy error on its
own source lines. If you change the generated cases, inspect the field
types, derive forms, policy paths and working examples before updating the
fingerprints in `policy_admission/coverage.rs`.

### Logging tests

A process can install only one global logger and one default sink. Keep
tests that install their own globals in separate test binaries. Use a scoped
subscriber or an explicit sink when possible. A serializer failure test
should also show that serialization ran and what a successful call writes.

## Documentation

The [README](README.md) teaches the library through examples. The
[reference](docs/reference.md) lists the supported declarations and exact
outputs. Put upgrades and release history in the [changelog](CHANGELOG.md).

The [skill catalog](https://github.com/sformisano/redactable/blob/main/.skillcatalog/README.md)
helps application authors decide what to disclose and how to review a
change. Link to the [disclosure examples](README.md#choose-what-diagnostics-retain)
and the reference for mechanics. Keep a code example in a skill only if it
helps the reader make a decision.

### Voice and structure

Describe the current public API in the guide, reference, examples and skills.
Keep release history and migration instructions in the changelog.
Verify each claim against the implementation and a consumer test.

- Address the reader directly. Explain why a constraint exists before listing its traits.
- Introduce one idea, show a small example, then explain its consequence.
- Keep structured redaction and formatted redaction in parallel sections. Explain the combined derive after both.
- Update the paragraph that owns a changed behavior. Avoid appending another qualification elsewhere.
- Keep disclosure risks beside the affected example. Put detailed restrictions in the reference.
- Keep ordinary counts and correlation fields useful. Give masking a concrete confidentiality reason in the example's domain.
- Use `Secret` for credential examples unless the example explicitly justifies partial disclosure.
- Show the structured adapter when logging fields matter. Identify whole-value placeholders as fallbacks with different output.
- Use tables for choices. Keep test infrastructure and verification reports out of the walkthrough.
- When moving content, give each current behavior a destination and check the links.

### Running the examples

Run the documentation examples and their consumer tests after changing a
runnable example. For a change to disclosure, check the original wire value,
selected text, selected JSON and the actual backend record separately.
Include empty and populated containers when shape or count can be private.

```sh
cargo +1.97.0 test --locked --doc --workspace --all-features
(
    export RUSTFLAGS="--cfg tracing_unstable" RUSTDOCFLAGS="--cfg tracing_unstable"
    cargo +1.97.0 test --locked --doc --workspace --all-features
    cargo +1.97.0 test --locked --manifest-path cargo-fixtures/readme-examples/Cargo.toml
    cargo +1.97.0 test --locked --manifest-path cargo-fixtures/readme-examples/Cargo.toml --doc --features preserve-order
)
```

The consumer fixture runs the README and reference examples. It also checks
JSON records written by `flexi_logger` and `slog-json`. The `preserve-order`
run repeats the examples with insertion-ordered JSON objects. The
`integration_tracing` tests capture subscriber fields on stable tracing
and with `tracing_unstable`.

Keep imports, dependencies, and expected output accurate. Complete runnable
examples with setup and assertions. Use `compile_fail` for intentional rejection,
`text` for syntax fragments, and `no_run` only when execution requires external
resources. A `no_run` example still needs complete, compilable setup.
Separate successful examples from rejected calls so failures cannot pass for
unrelated missing names or dependencies. Source derive documentation links to
the consumer-tested public examples without adding a runtime dependency cycle.

## Before submitting

Read each changed section in order. Check that its heading matches the
question it answers and that readers can still find any behavior you moved.
Run the default and all-feature suites and verify the documentation that
will ship in the crates. The package check expects a clean checkout.

```sh
cargo +1.97.0 fmt --all -- --check
cargo +1.97.0 test --locked --workspace --all-targets
cargo +1.97.0 test --locked --workspace --all-targets --all-features
python3 .github/scripts/check-skill-links.py
RUSTUP_TOOLCHAIN=1.97.0 bash .github/scripts/verify-package-contents.sh
```

When you change relative links, inspect the generated archive and update
the matching inventory in `.github/packaged-doc-links/` with
`check-packaged-doc-links.py --regenerate`. Review added and removed links,
then run the package check again.
