//! One consumer compilation, with a disjoint source range for each invalid use.
use super::shapes::{IPS, SCALARS, container_shapes};

const POLICY_FORMS: &[(&str, &str)] = &[
    ("Short", ""),
    ("Renamed", "safe::"),
    ("Absolute", "::safe::"),
];

const INDIRECT_IP_TYPES: &[(&str, &str)] = &[
    ("Reference", "&'static std::net::IpAddr"),
    ("Slice", "&'static [std::net::IpAddr]"),
    ("Tuple", "(std::net::IpAddr,)"),
    ("NestedGeneric", "Option<Vec<std::net::IpAddr>>"),
    ("FunctionInput", "fn(std::net::IpAddr)"),
    ("FunctionOutput", "fn() -> std::net::IpAddr"),
];

#[derive(Debug)]
pub(super) struct MatrixCell {
    pub(super) id: String,
    pub(super) semantic_descriptor: String,
    pub(super) policy: String,
    pub(super) first_line: usize,
    pub(super) last_line: usize,
}

fn policy_path(policy: &str, index: usize) -> String {
    match index % 3 {
        0 => policy.to_owned(),
        1 => format!("safe::{policy}"),
        _ => format!("::safe::{policy}"),
    }
}

fn push_reject(
    source: &mut String,
    cells: &mut Vec<MatrixCell>,
    name: &str,
    field_type: &str,
    policy: &str,
    display: bool,
) {
    let line = source.lines().count() + 1;
    cells.push(MatrixCell {
        id: name.to_owned(),
        semantic_descriptor: format!(
            "id={name}|field={field_type}|policy={policy}|derive={}",
            if display {
                "SensitiveDisplay"
            } else {
                "Sensitive"
            }
        ),
        policy: policy.rsplit("::").next().unwrap().to_owned(),
        first_line: line,
        // A derive diagnostic may point at the derive itself or at the annotated
        // field whose generated expression fails. Keep attribution within this
        // generated item so one failing cell cannot satisfy a neighboring cell.
        last_line: if display { line + 2 } else { line + 1 },
    });
    if display {
        source.push_str(&format!(
            "#[derive(SensitiveDisplay)]\n#[error(\"{{value:?}}\")]\nstruct {name} {{ #[sensitive({policy})] value: {field_type} }}\n"
        ));
    } else {
        source.push_str(&format!(
            "#[derive(Sensitive)]\nstruct {name} {{ #[sensitive({policy})] value: {field_type} }}\n"
        ));
    }
}

pub(super) fn negative_source() -> (String, Vec<MatrixCell>) {
    let mut source = r#"use safe::{IpAddress, Redactable, Token, Sensitive, SensitiveDisplay};
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)] struct NegativeCustomMapKey(String);
type NegativeNestedTextKeyMap = Option<std::collections::HashMap<String, String>>;
"#
    .to_owned();
    let mut cells = Vec::new();
    let mut index = 0;

    for &(identity, scalar) in SCALARS {
        source.push_str(&format!("type NegativeAlias{identity} = {scalar};\n"));
        for (family, field_type) in container_shapes(scalar, false) {
            for &(derive, display) in &[("Sensitive", false), ("Display", true)] {
                push_reject(
                    &mut source,
                    &mut cells,
                    &format!("Token{identity}{family}{derive}"),
                    &field_type,
                    &policy_path("Token", index),
                    display,
                );
                index += 1;
            }
        }
        for &(derive, display) in &[("Sensitive", false), ("Display", true)] {
            push_reject(
                &mut source,
                &mut cells,
                &format!("Token{identity}RecursiveAlias{derive}"),
                &format!("Option<NegativeAlias{identity}>"),
                &policy_path("Token", index),
                display,
            );
            index += 1;
        }
    }

    for (name, ty) in [
        ("NestedNonzero", "Option<Vec<std::num::NonZeroU8>>"),
        ("Tuple", "(u8, bool)"),
        ("Mutex", "std::sync::Mutex<u8>"),
        ("RwLock", "std::sync::RwLock<u8>"),
        ("HashSetFloat", "std::collections::HashSet<f32>"),
        ("BTreeSetFloat", "std::collections::BTreeSet<f64>"),
    ] {
        for (derive, display) in [("Sensitive", false), ("Display", true)] {
            push_reject(
                &mut source,
                &mut cells,
                &format!("Token{name}{derive}"),
                ty,
                "safe::Token",
                display,
            );
        }
    }

    for &(identity, ip) in IPS {
        for (family, field_type) in container_shapes(ip, true) {
            for &(derive, display) in &[("Sensitive", false), ("Display", true)] {
                push_reject(
                    &mut source,
                    &mut cells,
                    &format!("Ip{identity}{family}{derive}"),
                    &field_type,
                    &policy_path("IpAddress", index),
                    display,
                );
                index += 1;
            }
        }

        source.push_str(&format!("type NegativeIpAlias{identity} = {ip};\n"));
        let alias = format!("NegativeIpAlias{identity}");
        let alias_shapes = [
            ("NestedAlias", format!("Option<Vec<{alias}>>")),
            (
                "HashKeyAlias",
                format!("std::collections::HashMap<{alias}, String>"),
            ),
            (
                "BTreeKeyAlias",
                format!("std::collections::BTreeMap<{alias}, String>"),
            ),
            (
                "HashValueAlias",
                format!("std::collections::HashMap<u8, {alias}>"),
            ),
            (
                "BTreeValueAlias",
                format!("std::collections::BTreeMap<bool, {alias}>"),
            ),
            (
                "HashCompositeKeyAlias",
                format!("std::collections::HashMap<(u8, {alias}), String>"),
            ),
            (
                "BTreeCompositeKeyAlias",
                format!("std::collections::BTreeMap<(u8, {alias}), String>"),
            ),
            (
                "NestedHashAlias",
                format!("Option<std::collections::HashMap<{alias}, String>>"),
            ),
            (
                "NestedBTreeAlias",
                format!("Option<std::collections::BTreeMap<{alias}, String>>"),
            ),
        ];
        for (shape, field_type) in alias_shapes {
            for &(path_name, prefix) in POLICY_FORMS {
                for &(derive, display) in &[("Sensitive", false), ("Display", true)] {
                    push_reject(
                        &mut source,
                        &mut cells,
                        &format!("Ip{identity}{shape}{path_name}{derive}"),
                        &field_type,
                        &format!("{prefix}IpAddress"),
                        display,
                    );
                }
            }
        }
    }

    // Mentioning an IP type in a signature or reference does not make it an IP address.
    for &(name, field_type) in INDIRECT_IP_TYPES {
        for &(path_name, prefix) in POLICY_FORMS {
            for &(derive, display) in &[("Sensitive", false), ("Display", true)] {
                push_reject(
                    &mut source,
                    &mut cells,
                    &format!("Detector{name}{path_name}{derive}"),
                    field_type,
                    &format!("{prefix}IpAddress"),
                    display,
                );
            }
        }
    }

    for (shape, field_type) in [
        ("HashTextKey", "std::collections::HashMap<String, String>"),
        ("BTreeTextKey", "std::collections::BTreeMap<String, String>"),
        (
            "HashCustomKey",
            "std::collections::HashMap<NegativeCustomMapKey, String>",
        ),
        (
            "BTreeCustomKey",
            "std::collections::BTreeMap<NegativeCustomMapKey, String>",
        ),
        ("NestedTextKeyAlias", "NegativeNestedTextKeyMap"),
    ] {
        for &(path_name, prefix) in POLICY_FORMS {
            for &(derive, display) in &[("Sensitive", false), ("Display", true)] {
                push_reject(
                    &mut source,
                    &mut cells,
                    &format!("IpSafeKey{shape}{path_name}{derive}"),
                    field_type,
                    &format!("{prefix}IpAddress"),
                    display,
                );
            }
        }
    }

    push_generic_policy_rejections(&mut source, &mut cells);

    source.push_str("fn main() {}\n");
    (source, cells)
}

fn push_generic_policy_rejections(source: &mut String, cells: &mut Vec<MatrixCell>) {
    for (prefix, collection) in [("Hash", "HashMap"), ("Tree", "BTreeMap")] {
        for (suffix, derive) in [
            ("", "#[derive(Sensitive)]"),
            (
                "Display",
                r#"#[derive(SensitiveDisplay)] #[error("{value:?}")]"#,
            ),
        ] {
            source.push_str(&format!("{derive} struct Generic{prefix}Policy{suffix}<P:safe::RedactionPolicy<std::collections::{collection}<std::net::IpAddr,String>>> {{ #[sensitive(P)] value: std::collections::{collection}<std::net::IpAddr,String>, #[sensitive(safe::Secret)] marker:std::marker::PhantomData<P> }}\n"));
            source.push_str(&format!("{derive} struct Generic{prefix}Key{suffix}<K> where safe::IpAddress:safe::RedactionPolicy<std::collections::{collection}<K,String>> {{ #[sensitive(safe::IpAddress)] value:std::collections::{collection}<K,String> }}\n"));
        }
    }
    source.push_str("fn generic_rejections() {\n");
    for (id, exercise) in [
        (
            "GenericHashPolicyUse",
            "let _ = GenericHashPolicy::<safe::IpAddress> { value: std::collections::HashMap::new(), marker: std::marker::PhantomData }.to_redacted();",
        ),
        (
            "GenericHashPolicyDisplayUse",
            "let _ = GenericHashPolicyDisplay::<safe::IpAddress> { value: std::collections::HashMap::new(), marker: std::marker::PhantomData }.redact_as_string();",
        ),
        (
            "GenericTreePolicyUse",
            "let _ = GenericTreePolicy::<safe::IpAddress> { value: std::collections::BTreeMap::new(), marker: std::marker::PhantomData }.to_redacted();",
        ),
        (
            "GenericTreePolicyDisplayUse",
            "let _ = GenericTreePolicyDisplay::<safe::IpAddress> { value: std::collections::BTreeMap::new(), marker: std::marker::PhantomData }.redact_as_string();",
        ),
        (
            "GenericHashKeyUse",
            "let _ = GenericHashKey::<std::net::IpAddr> { value: std::collections::HashMap::new() }.to_redacted();",
        ),
        (
            "GenericHashKeyDisplayUse",
            "let _ = GenericHashKeyDisplay::<std::net::IpAddr> { value: std::collections::HashMap::new() }.redact_as_string();",
        ),
        (
            "GenericTreeKeyUse",
            "let _ = GenericTreeKey::<std::net::IpAddr> { value: std::collections::BTreeMap::new() }.to_redacted();",
        ),
        (
            "GenericTreeKeyDisplayUse",
            "let _ = GenericTreeKeyDisplay::<std::net::IpAddr> { value: std::collections::BTreeMap::new() }.redact_as_string();",
        ),
    ] {
        let line = source.lines().count() + 1;
        cells.push(MatrixCell {
            id: id.to_owned(),
            semantic_descriptor: format!("id={id}|generic-substitution=IpAddress|exercise"),
            policy: "IpAddress".to_owned(),
            first_line: line,
            last_line: line,
        });
        source.push_str(exercise);
        source.push('\n');
    }
    source.push_str("}\n");
}
