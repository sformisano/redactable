//! Check the location, number and suggested repairs of declaration errors.

#[path = "support/rustc_json.rs"]
mod rustc_json;

use std::{fs, process::Command};

/// Cargo's rendered output merges identical diagnostics, so a stderr snapshot
/// cannot show an error emitted twice. The JSON stream keeps every emission.
#[test]
fn undeclared_fields_report_each_error_once() {
    const SOURCE: &str = r#"
use redactable::{Redactable, Secret, Sensitive, SensitiveDisplay, SensitiveDual};

#[derive(Clone, serde::Serialize)]
struct Opaque;

#[derive(Clone, serde::Serialize, Sensitive)]
struct RecordOwner {
    record_field: String,
}

#[derive(Clone, serde::Serialize, Sensitive)]
enum VariantOwner {
    TupleVariant(String),
    Named { named_variant_field: Vec<String> },
}

#[derive(Clone, serde::Serialize, Sensitive)]
struct PolicyOwner {
    #[sensitive(redactable::Email)] policy_field: Opaque,
}

#[derive(SensitiveDisplay)]
#[error("{display_field}")]
struct DisplayOwner {
    display_field: String,
}

#[derive(Clone, serde::Serialize, SensitiveDual)]
#[error("summary")]
struct DualOwner {
    dual_field: String,
}

#[derive(Clone, serde::Serialize, Sensitive)]
struct GenericOwner<T: Redactable> {
    value: T,
    generic_struct_raw: String,
}

#[derive(SensitiveDisplay)]
#[error("{value} {public} {generic_template_raw}")]
struct GenericDisplayOwner<T: Redactable> {
    value: T,
    #[not_sensitive]
    public: u32,
    generic_template_raw: String,
}

type PayloadAlias = serde_json::Value;
type NestedPayloads = Option<Vec<Box<PayloadAlias>>>;

#[derive(Clone, serde::Serialize, Sensitive)]
struct DynamicFields {
    direct_json: serde_json::Value,
    aliased_json: PayloadAlias,
    nested_json: NestedPayloads,
}

#[derive(Clone, serde::Serialize, SensitiveDual)]
enum DynamicEvent {
    #[error("tuple")]
    TupleJson(PayloadAlias),
    #[error("named")]
    Named { named_json: Vec<PayloadAlias> },
}

#[derive(Clone, serde::Serialize, Sensitive)]
struct RecursiveOverride {
    recursive_json: Option<PayloadAlias>,
}

#[derive(Clone, Hash, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, Sensitive)]
struct Credential(#[sensitive(Secret)] String);

#[derive(Clone, serde::Serialize, Sensitive)]
struct Count(#[not_sensitive] u16);

type DynamicMap = std::collections::HashMap<PayloadAlias, Count>;
type OrderedMap = std::collections::BTreeMap<Credential, Count>;

#[derive(Clone, serde::Serialize, Sensitive)]
struct UnapprovedKeys {
    raw_key: std::collections::HashMap<serde_json::Value, Count>,
    private_map_key: std::collections::HashMap<PayloadAlias, Count>,
    nested_key: Option<Vec<DynamicMap>>,
    ordered_key: std::collections::BTreeMap<Credential, Count>,
}

#[derive(Clone, serde::Serialize, SensitiveDual)]
#[error("summary")]
struct SelectedSummary {
    omitted_key: Option<OrderedMap>,
}

#[derive(Sensitive)]
struct TupleRaw(String);

#[derive(Sensitive)]
struct TuplePolicy(#[sensitive(redactable::Email)] u32);

#[derive(serde::Serialize, Sensitive)]
#[serde(transparent)]
struct TransparentRaw {
    /// This comment must stay separate from the primary span.
    transparent_raw: String,
}

#[derive(serde::Serialize, Sensitive)]
#[serde(transparent)]
struct TransparentPolicy {
    /// This comment must stay separate from the primary span.
    #[sensitive(redactable::Email)] // transparent_policy marker
    transparent_policy: u32,
}

#[derive(SensitiveDual)]
#[error("{0}")]
struct DualTupleRaw(String);

#[derive(serde::Serialize, SensitiveDual)]
#[serde(transparent)]
#[error("{dual_transparent}")]
struct DualTransparent { #[sensitive(redactable::Email)] dual_transparent: u32 }

fn main() {}
"#;
    // Each name identifies one diagnostic at its declaration or policy call.
    const UNDECLARED: [&str; 8] = [
        "record_field",
        "TupleVariant",
        "named_variant_field",
        "policy_field",
        "display_field",
        "dual_field",
        "generic_struct_raw",
        "generic_template_raw",
    ];

    const JSON_FIELDS: [&str; 6] = [
        "direct_json",
        "aliased_json",
        "nested_json",
        "TupleJson",
        "named_json",
        "recursive_json",
    ];

    const SINGLE_FIELDS: [&str; 6] = [
        "struct TupleRaw(",
        "struct TuplePolicy(",
        "transparent_raw:",
        "transparent_policy marker",
        "struct DualTupleRaw(",
        "dual_transparent:",
    ];

    const KEY_SITES: [&str; 5] = [
        "raw_key",
        "private_map_key",
        "nested_key",
        "ordered_key",
        "omitted_key",
    ];

    let owner = tempfile::Builder::new()
        .prefix("rd-declaration-")
        .tempdir()
        .expect("owned fixture directory");
    let directory = owner.path();
    fs::create_dir(directory.join("src")).unwrap();
    let features = [
        ("mask-map-keys", cfg!(feature = "mask-map-keys")),
        ("slog", cfg!(feature = "slog")),
        ("tracing", cfg!(feature = "tracing")),
        ("tracing-valuable", cfg!(feature = "tracing-valuable")),
    ]
    .into_iter()
    .filter(|(_, enabled)| *enabled)
    .map(|(name, _)| format!("'{name}'"))
    .collect::<Vec<_>>()
    .join(",");
    fs::write(
        directory.join("Cargo.toml"),
        format!(
            "[package]\nname='declaration-diagnostics'\nversion='0.0.0'\nedition='2024'\npublish=false\n[workspace]\n[dependencies]\nserde={{version='1',features=['derive']}}\nserde_json='1'\nredactable={{path='{}',features=[{features}]}}\n",
            env!("CARGO_MANIFEST_DIR")
        ),
    )
    .unwrap();
    fs::write(directory.join("src/main.rs"), SOURCE).unwrap();

    let output = Command::new(env!("CARGO"))
        .args([
            "check",
            "--offline",
            "--message-format",
            "json",
            "--manifest-path",
        ])
        .arg(directory.join("Cargo.toml"))
        .env("CARGO_TARGET_DIR", directory.join("target"))
        .output()
        .expect("fixture cargo check runs");
    assert!(!output.status.success(), "undeclared fields compiled");
    let diagnostics: Vec<_> = rustc_json::errors(&output.stdout).collect();
    let errors: Vec<_> = diagnostics
        .iter()
        .map(|message| message["rendered"].as_str().expect("rendered error"))
        .collect();
    for field in UNDECLARED {
        let reports = errors.iter().filter(|error| error.contains(field)).count();
        assert_eq!(
            reports,
            1,
            "`{field}` has {reports} error-level diagnostics:\n{}",
            errors.join("\n")
        );
    }
    let fixes: &[(&[&str], &[&str])] = &[
        (&JSON_FIELDS, &["#[sensitive(Secret)]", "#[not_sensitive]"]),
        (&KEY_SITES, &["PublicMapKey", "public key newtype"]),
    ];
    for &(fields, choices) in fixes {
        for &field in fields {
            let mut diagnostics = errors.iter().filter(|error| error.contains(field));
            let diagnostic = diagnostics
                .next()
                .unwrap_or_else(|| panic!("missing diagnostic for `{field}`"));
            assert!(
                diagnostics.next().is_none(),
                "duplicate diagnostic for `{field}`"
            );
            for &choice in choices {
                assert!(
                    diagnostic.contains(choice),
                    "missing `{choice}` for `{field}`: {diagnostic}"
                );
            }
        }
    }
    for field in SINGLE_FIELDS {
        let line = SOURCE
            .lines()
            .position(|line| line.contains(field))
            .unwrap()
            + 1;
        let reports = diagnostics
            .iter()
            .filter(|message| {
                message["spans"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|span| span["is_primary"] == true && span["line_start"] == line)
            })
            .count();
        assert_eq!(
            reports,
            1,
            "{field} has {reports} field-local errors:\n{}",
            errors.join("\n")
        );
    }
    assert_eq!(
        errors.len(),
        UNDECLARED.len() + JSON_FIELDS.len() + KEY_SITES.len() + SINGLE_FIELDS.len(),
        "unexpected error-level diagnostics:\n{}",
        errors.join("\n")
    );
}
