#[path = "support/rustc_json.rs"]
mod rustc_json;

use std::{fs, process::Command};

use rustc_json::compiler_error_lines;
use trybuild::TestCases;

#[test]
fn disclosure_declarations() {
    let cases = TestCases::new();
    cases.pass("tests/ui/derive_generated_internals_ok.rs");
    cases.pass("tests/ui/followup_generated_definition_scope_ok.rs");
    cases.pass("tests/ui/followup_generated_identifier_collisions_ok.rs");
    cases.compile_fail("tests/ui/not_sensitive_debug_requires_debug.rs");
    cases.pass("tests/ui/not_sensitive_display_foreign_type_ok.rs");
    cases.compile_fail("tests/ui/not_sensitive_display_not_sensitive_rejected.rs");
    cases.pass("tests/ui/not_sensitive_display_refcell_clone_ok.rs");
    cases.compile_fail("tests/ui/not_sensitive_display_requires_display.rs");
    cases.compile_fail("tests/ui/not_sensitive_display_sensitive_rejected.rs");
    cases.compile_fail("tests/ui/not_sensitive_display_sensitive_value_requires_display.rs");
    cases.compile_fail("tests/ui/not_sensitive_display_union_rejected.rs");
    cases.compile_fail("tests/ui/not_sensitive_not_sensitive_rejected.rs");
    cases.pass("tests/ui/not_sensitive_refcell_clone_ok.rs");
    cases.compile_fail("tests/ui/not_sensitive_sensitive_rejected.rs");
    cases.compile_fail("tests/ui/not_sensitive_union_rejected.rs");
    cases.compile_fail("tests/ui/not_sensitive_variant_attr_rejected.rs");
    cases.compile_fail("tests/ui/phase01_user_phantom_data_no_traversal.rs");
    cases.compile_fail("tests/ui/projection_alias_rejected.rs");
    cases.compile_fail("tests/ui/projection_duplicate_producer_rejected.rs");
    cases.compile_fail("tests/ui/projection_each_rejected.rs");
    cases.compile_fail("tests/ui/projection_foreign_rejected.rs");
    cases.compile_fail("tests/ui/projection_history_rejected.rs");
    cases.compile_fail("tests/ui/projection_json_rejected.rs");
    cases.compile_fail("tests/ui/projection_key_rejected.rs");
    cases.compile_fail("tests/ui/projection_lock_rejected.rs");
    cases.compile_fail("tests/ui/projection_map_rejected.rs");
    cases.compile_fail("tests/ui/projection_newtype_rejected.rs");
    cases.pass("tests/ui/projection_nonzero_ok.rs");
    cases.compile_fail("tests/ui/projection_partial_option_rejected.rs");
    cases.compile_fail("tests/ui/projection_partial_rejected.rs");
    cases.compile_fail("tests/ui/projection_raw_id_rejected.rs");
    cases.compile_fail("tests/ui/projection_rawkey_rejected.rs");
    cases.compile_fail("tests/ui/projection_rawnumber_rejected.rs");
    cases.compile_fail("tests/ui/projection_result_rejected.rs");
    cases.compile_fail("tests/ui/projection_serde_rejected.rs");
    cases.compile_fail("tests/ui/projection_serde_skip_rejected.rs");
    cases.compile_fail("tests/ui/projection_skip_variant_rejected.rs");
    cases.compile_fail("tests/ui/projection_stack_rejected.rs");
    #[cfg(feature = "tracing")]
    cases.compile_fail("tests/ui/projection_tracing_rejected.rs");
    cases.compile_fail("tests/ui/projection_undeclared_rejected.rs");
    cases.compile_fail("tests/ui/projection_unknown_rejected.rs");
    cases.compile_fail("tests/ui/projection_weakening_rejected.rs");
    cases.compile_fail("tests/ui/projection_wrong_partial_rejected.rs");
    cases.compile_fail("tests/ui/safety_hidden_channel_construction.rs");
    cases.compile_fail("tests/ui/safety_value_construction.rs");
    cases.pass("tests/ui/safety_value_fallbacks_ok.rs");
    cases.compile_fail("tests/ui/safety_value_no_view.rs");
    cases.compile_fail("tests/ui/sensitive_bare_sensitive_rejected.rs");
    cases.compile_fail("tests/ui/sensitive_container_not_sensitive_rejected.rs");
    cases.compile_fail("tests/ui/sensitive_display_dual_without_sensitive_rejected.rs");
    cases.compile_fail("tests/ui/sensitive_display_dynamic_width_rejected.rs");
    cases.pass("tests/ui/sensitive_display_fill_chars_ok.rs");
    cases.compile_fail("tests/ui/sensitive_display_missing_template_rejected.rs");
    cases.pass("tests/ui/sensitive_display_nested_ok.rs");
    cases.pass("tests/ui/sensitive_display_raw_ok.rs");
    cases.compile_fail("tests/ui/sensitive_display_sparse_positional_rejected.rs");
    cases.pass("tests/ui/sensitive_display_strict_ok.rs");
    cases.compile_fail("tests/ui/sensitive_display_undeclared_field_rejected.rs");
    cases.pass("tests/ui/sensitive_display_unicode_fields_ok.rs");
    cases.compile_fail("tests/ui/sensitive_display_union_rejected.rs");
    cases.compile_fail("tests/ui/sensitive_display_unknown_field_rejected.rs");
    cases.compile_fail("tests/ui/sensitive_display_unsupported_specifier_rejected.rs");
    cases.compile_fail("tests/ui/sensitive_display_variant_attr_rejected.rs");
    cases.pass("tests/ui/sensitive_dual_generic_ok.rs");
    cases.compile_fail("tests/ui/sensitive_dual_hygienic_witness_forgery_rejected.rs");
    cases.compile_fail("tests/ui/sensitive_dual_without_display_rejected.rs");
    cases.pass("tests/ui/sensitive_empty_enums_ok.rs");
    #[cfg(feature = "ip-address")]
    cases.compile_fail("tests/ui/sensitive_ip_alias_container_rejected.rs");
    cases.pass("tests/ui/sensitive_no_implicit_prelude_ok.rs");
    cases.compile_fail("tests/ui/sensitive_scalar_non_secret_rejected.rs");
    cases.compile_fail("tests/ui/sensitive_union_rejected.rs");
    cases.compile_fail("tests/ui/sensitive_variant_attr_rejected.rs");
    cases.compile_fail("tests/ui/sensitive_variant_not_sensitive_rejected.rs");
    #[cfg(feature = "slog")]
    cases.compile_fail("tests/ui/slog_redacted_raw_string_rejected.rs");
    cases.compile_fail("tests/ui/to_redacted_arbitrary_debug_rejected.rs");
    cases.compile_fail("tests/ui/to_redacted_arbitrary_display_rejected.rs");
    cases.compile_fail("tests/ui/to_redacted_option_raw_string_rejected.rs");
    cases.compile_fail("tests/ui/to_redacted_raw_number_rejected.rs");
    cases.compile_fail("tests/ui/to_redacted_raw_string_rejected.rs");
    cases.compile_fail("tests/ui/direct_undeclared_outputs_rejected.rs");
}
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
    let stdout = String::from_utf8_lossy(&output.stdout);
    let errors: Vec<&str> = stdout
        .lines()
        .filter(|message| compiler_error_lines(message).is_some())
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
    assert_eq!(
        errors.len(),
        UNDECLARED.len() + JSON_FIELDS.len() + KEY_SITES.len(),
        "unexpected error-level diagnostics:\n{}",
        errors.join("\n")
    );
}
