# Contributing documentation

The [README](README.md) teaches how to use Redactable. The
[reference](docs/reference.md) holds detailed contracts, and the
[changelog](CHANGELOG.md) explains upgrades.

The [skill catalog](https://github.com/sformisano/redactable/blob/main/.skillcatalog/README.md) guides decisions about where to use
Redactable, disclosure, design tradeoffs, and review. Keep API syntax, exhaustive
feature lists, and step-by-step instructions in product documentation. Retain a
short example in a skill only when it clarifies a decision, and link to the
authoritative documentation for mechanics. Check claims against the current
implementation and the consumer's version.
The README's [disclosure decision](README.md#choose-what-diagnostics-retain)
owns the product guidance for useful context and protected fields.

## Voice and structure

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

## Examples

Run the documentation examples and their consumer tests after changing a
runnable example. For a change to disclosure, check the original wire value,
selected text, selected JSON and the actual backend record separately.
Include empty and populated containers when shape or count can be private.

```sh
cargo test --locked --doc --workspace --all-features
(
    export RUSTFLAGS="--cfg tracing_unstable" RUSTDOCFLAGS="--cfg tracing_unstable"
    cargo test --locked --doc --workspace --all-features
    cargo test --locked --manifest-path cargo-fixtures/readme-examples/Cargo.toml
    cargo test --locked --manifest-path cargo-fixtures/readme-examples/Cargo.toml --doc --features preserve-order
)
```

The consumer fixture runs the README examples and checks JSON records written
by `flexi_logger` and `slog-json`. The `preserve-order` run also checks the
examples with insertion-ordered JSON objects. The `integration_tracing` tests
capture subscriber fields on stable tracing and with `tracing_unstable`.
Keep imports, dependencies, and expected output accurate. Complete runnable
examples with setup and assertions. Use `compile_fail` for intentional rejection,
`text` for syntax fragments, and `no_run` only when execution requires external
resources. A `no_run` example still needs complete, compilable setup.
Separate successful examples from rejected calls so failures cannot pass for
unrelated missing names or dependencies. Source derive documentation links to
the consumer-tested public examples without adding a runtime dependency cycle.

Before submitting, read each changed section in order. Check that its heading
matches the question it answers, and that every moved contract remains reachable.
