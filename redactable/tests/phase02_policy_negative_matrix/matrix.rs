use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

use tempfile::{Builder, TempDir};

pub(crate) const EXPECTED_NEGATIVE_CELLS: usize = 950;
pub(crate) const EXPECTED_GRID_FINGERPRINT: u64 = 0xe48089fcb283f0a1;
const EXPECTED_POSITIVE_CONTROLS: usize = 8;
const EXPECTED_POSITIVE_FINGERPRINT: u64 = 0xa393_7d01_0e4c_a5c1;
// Custom policies accept exactly the two reviewed map types, independently of spelling.
const EXPECTED_POSITIVE_SOURCE_FINGERPRINT: u64 = 0x0043_d357_09d6_4158;

pub(crate) const REQUIRED_POSITIVE_CONTROLS: &[(&str, &str, &str)] = &[
    (
        "HashMapCustomQualifiedSensitive",
        "struct CustomMap {",
        "let custom = CustomMap {",
    ),
    (
        "HashMapCustomShortSensitive",
        "struct CustomMapShort {",
        "let custom_short = CustomMapShort {",
    ),
    (
        "HashMapCustomQualifiedDisplay",
        "struct CustomMapDisplay {",
        "let rendered = CustomMapDisplay {",
    ),
    (
        "HashMapCustomShortDisplay",
        "struct CustomMapShortDisplay {",
        "let rendered = CustomMapShortDisplay {",
    ),
    (
        "BTreeMapCustomQualifiedSensitive",
        "struct CustomBTreeMap {",
        "let custom_btree = CustomBTreeMap {",
    ),
    (
        "BTreeMapCustomShortSensitive",
        "struct CustomBTreeMapShort {",
        "let custom_btree_short = CustomBTreeMapShort {",
    ),
    (
        "BTreeMapCustomQualifiedDisplay",
        "struct CustomBTreeMapDisplay {",
        "let rendered = CustomBTreeMapDisplay {",
    ),
    (
        "BTreeMapCustomShortDisplay",
        "struct CustomBTreeMapShortDisplay {",
        "let rendered = CustomBTreeMapShortDisplay {",
    ),
];

const POLICY_FORMS: &[(&str, &str)] = &[
    ("Short", ""),
    ("Renamed", "safe::"),
    ("Absolute", "::safe::"),
];

const DETECTOR_COMPLEMENTS: &[(&str, &str)] = &[
    ("Reference", "&'static std::net::IpAddr"),
    ("Slice", "&'static [std::net::IpAddr]"),
    ("Tuple", "(std::net::IpAddr,)"),
    ("NestedGeneric", "Option<Vec<std::net::IpAddr>>"),
    ("FunctionInput", "fn(std::net::IpAddr)"),
    ("FunctionOutput", "fn() -> std::net::IpAddr"),
];

#[derive(Debug)]
pub(crate) struct MatrixCell {
    pub(crate) id: String,
    pub(crate) semantic_descriptor: String,
    pub(crate) first_line: usize,
    pub(crate) last_line: usize,
}

const SCALARS: &[(&str, &str)] = &[
    ("I8", "i8"),
    ("I16", "i16"),
    ("I32", "i32"),
    ("I64", "i64"),
    ("I128", "i128"),
    ("Isize", "isize"),
    ("U8", "u8"),
    ("U16", "u16"),
    ("U32", "u32"),
    ("U64", "u64"),
    ("U128", "u128"),
    ("Usize", "usize"),
    ("F32", "f32"),
    ("F64", "f64"),
    ("Bool", "bool"),
    ("Char", "char"),
];

const IPS: &[(&str, &str)] = &[
    ("Ipv4", "std::net::Ipv4Addr"),
    ("Ipv6", "std::net::Ipv6Addr"),
    ("Ip", "std::net::IpAddr"),
    ("Socket", "std::net::SocketAddr"),
];

fn recursive_families(leaf: &str, ip: bool) -> Vec<(&'static str, String)> {
    let mut families = vec![
        ("Option", format!("Option<{leaf}>")),
        ("Vec", format!("Vec<{leaf}>")),
        ("VecDeque", format!("std::collections::VecDeque<{leaf}>")),
        ("Array", format!("[{leaf}; 1]")),
        ("Box", format!("Box<{leaf}>")),
        ("Arc", format!("std::sync::Arc<{leaf}>")),
        ("Rc", format!("std::rc::Rc<{leaf}>")),
        ("RefCell", format!("std::cell::RefCell<{leaf}>")),
        ("Cell", format!("std::cell::Cell<{leaf}>")),
        ("ResultOk", format!("Result<{leaf}, String>")),
        ("ResultErr", format!("Result<String, {leaf}>")),
        (
            "HashMapValue",
            format!(
                "std::collections::HashMap<{}, {leaf}>",
                if ip { "u8" } else { "String" }
            ),
        ),
        (
            "BTreeMapValue",
            format!(
                "std::collections::BTreeMap<{}, {leaf}>",
                if ip { "bool" } else { "String" }
            ),
        ),
        ("HashSet", format!("std::collections::HashSet<{leaf}>")),
        ("BTreeSet", format!("std::collections::BTreeSet<{leaf}>")),
    ];
    if ip {
        families.extend([
            (
                "HashMapKey",
                format!("std::collections::HashMap<{leaf}, String>"),
            ),
            (
                "BTreeMapKey",
                format!("std::collections::BTreeMap<{leaf}, String>"),
            ),
        ]);
    }
    families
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

pub(crate) fn negative_source() -> (String, Vec<MatrixCell>) {
    let mut source = r#"use safe::{IpAddress, Redactable, Token, Sensitive, SensitiveDisplay};
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)] struct NegativeCustomMapKey(String);
type NegativeNestedTextKeyMap = Option<std::collections::HashMap<String, String>>;
macro_rules! grouped_sensitive {
    ($name:ident, $ty:ty, $policy:path) => { #[derive(Clone, Sensitive)] struct $name { #[sensitive($policy)] value: $ty } };
}
macro_rules! grouped_display {
    ($name:ident, $ty:ty, $policy:path) => { #[derive(SensitiveDisplay)] #[error("{value:?}")] struct $name { #[sensitive($policy)] value: $ty } };
}
"#
    .to_owned();
    let mut cells = Vec::new();
    let mut index = 0;

    for &(identity, scalar) in SCALARS {
        source.push_str(&format!("type NegativeAlias{identity} = {scalar};\n"));
        for (family, field_type) in recursive_families(scalar, false) {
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
        for (family, field_type) in recursive_families(ip, true) {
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

    // Detector complements that are not distinct recursive runtime families.
    for &(name, field_type) in DETECTOR_COMPLEMENTS {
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
            first_line: line,
            last_line: line,
        });
        source.push_str(exercise);
        source.push('\n');
    }
    source.push_str("}\n");
}

pub(crate) fn positive_source() -> String {
    let mut source =
        "use safe::{IpAddress, Redactable, Secret, Sensitive, SensitiveDisplay};\n".to_owned();
    for &(identity, scalar) in SCALARS {
        source.push_str(&format!("type Alias{identity} = {scalar};\n"));
        for (family, ty) in recursive_families(&format!("Alias{identity}"), false) {
            source.push_str(&format!(
                "#[derive(Sensitive)] struct Secret{identity}{family} {{ #[sensitive(safe::Secret)] value: {ty} }}\n"
            ));
            source.push_str(&format!(
                "#[derive(SensitiveDisplay)] #[error(\"{{value}} {{value:?}}\")] struct Secret{identity}{family}Display {{ #[sensitive(safe::Secret)] value: {ty} }}\n"
            ));
        }
        for (path_name, policy) in [
            ("Short", "Secret".to_owned()),
            ("Renamed", "safe::Secret".to_owned()),
            ("Absolute", "::safe::Secret".to_owned()),
        ] {
            for (suffix, ty) in [
                ("Direct", scalar.to_owned()),
                ("Alias", format!("Alias{identity}")),
            ] {
                source.push_str(&format!(
                    "#[derive(Sensitive)] struct Secret{identity}{suffix}{path_name} {{ #[sensitive({policy})] value: {ty} }}\n"
                ));
                source.push_str(&format!(
                    "#[derive(SensitiveDisplay)] #[error(\"{{value:?}}\")] struct Secret{identity}{suffix}{path_name}Display {{ #[sensitive({policy})] value: {ty} }}\n"
                ));
            }
        }
    }
    for &(identity, ip) in IPS {
        for (path_name, policy) in [
            ("Short", "IpAddress"),
            ("Renamed", "safe::IpAddress"),
            ("Absolute", "::safe::IpAddress"),
        ] {
            source.push_str(&format!(
                "#[derive(Sensitive)] struct Ip{identity}{path_name} {{ #[sensitive({policy})] value: {ip} }}\n"
            ));
            source.push_str(&format!(
                "#[derive(SensitiveDisplay)] #[error(\"{{value:?}}\")] struct Ip{identity}{path_name}Display {{ #[sensitive({policy})] value: {ip} }}\n"
            ));
        }
    }
    source.push_str(
        r#"
mod custom {
    use safe::RedactionPolicy;
    pub struct IpAddress;
    impl RedactionPolicy<std::collections::BTreeMap<std::net::IpAddr,String>> for IpAddress {
        fn redact(_: &std::collections::BTreeMap<std::net::IpAddr,String>)->std::borrow::Cow<'_,str> { "approved".into() }
    }
    impl RedactionPolicy<std::collections::HashMap<std::net::IpAddr,String>> for IpAddress {
        fn redact(_: &std::collections::HashMap<std::net::IpAddr,String>)->std::borrow::Cow<'_,str> { "approved".into() }
    }
}
#[derive(Sensitive)]
struct CustomMap { #[sensitive(custom::IpAddress)] value: std::collections::HashMap<std::net::IpAddr, String> }
use custom::IpAddress as CustomIpAddress;
#[derive(Sensitive)]
struct CustomMapShort { #[sensitive(CustomIpAddress)] value: std::collections::HashMap<std::net::IpAddr, String> }
#[derive(SensitiveDisplay)]
#[error("{value:?}")]
struct CustomMapDisplay { #[sensitive(custom::IpAddress)] value: std::collections::HashMap<std::net::IpAddr, String> }
#[derive(SensitiveDisplay)]
#[error("{value:?}")]
struct CustomMapShortDisplay { #[sensitive(CustomIpAddress)] value: std::collections::HashMap<std::net::IpAddr, String> }
#[derive(Sensitive)]
struct CustomBTreeMap { #[sensitive(custom::IpAddress)] value: std::collections::BTreeMap<std::net::IpAddr, String> }
#[derive(Sensitive)]
struct CustomBTreeMapShort { #[sensitive(CustomIpAddress)] value: std::collections::BTreeMap<std::net::IpAddr, String> }
#[derive(SensitiveDisplay)]
#[error("{value:?}")]
struct CustomBTreeMapDisplay { #[sensitive(custom::IpAddress)] value: std::collections::BTreeMap<std::net::IpAddr, String> }
#[derive(SensitiveDisplay)]
#[error("{value:?}")]
struct CustomBTreeMapShortDisplay { #[sensitive(CustomIpAddress)] value: std::collections::BTreeMap<std::net::IpAddr, String> }
#[derive(Sensitive)]
struct WrappedIp { value: Option<safe::SensitiveValue<std::net::IpAddr, safe::IpAddress>> }
#[derive(Sensitive)]
struct WrappedNestedIp { value: Vec<Result<safe::SensitiveValue<std::net::IpAddr,safe::IpAddress>,()>> }
fn main() {
    use std::{collections::{BTreeMap, HashMap}, net::IpAddr};

    const CANARY: &str = "sensitive";
    let hash_key: IpAddr = "192.0.2.7".parse().unwrap();
    let values=HashMap::from([(hash_key,CANARY.to_owned())]);
    let custom = CustomMap { value: values.clone() }.to_redacted();
    let custom_short = CustomMapShort { value: values.clone() }.to_redacted();
    assert_eq!(custom.json()["value"],"approved");
    assert_eq!(custom,custom_short);
    let rendered = CustomMapDisplay { value: values.clone() }.redact_as_string();
    assert_eq!(rendered,"\"approved\"");
    let rendered = CustomMapShortDisplay { value: values }.redact_as_string();
    assert_eq!(rendered,"\"approved\"");
    let values=BTreeMap::from([(hash_key,CANARY.to_owned())]);
    let custom_btree = CustomBTreeMap { value: values.clone() }.to_redacted();
    let custom_btree_short = CustomBTreeMapShort { value: values.clone() }.to_redacted();
    assert_eq!(custom_btree.json()["value"],"approved");
    assert_eq!(custom_btree,custom_btree_short);
    let rendered = CustomBTreeMapDisplay { value: values.clone() }.redact_as_string();
    assert_eq!(rendered,"\"approved\"");
    let rendered = CustomBTreeMapShortDisplay { value: values }.redact_as_string();
    assert_eq!(rendered,"\"approved\"");
}
"#,
    );
    source
}

pub(crate) fn fixture_dir() -> TempDir {
    Builder::new()
        .prefix("rd-policy-")
        .tempdir()
        .expect("owned policy matrix directory")
}

pub(crate) fn write_fixture(directory: &Path, source: &str) {
    let dependency = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = format!(
        "[package]\nname='phase02-policy-matrix'\nversion='0.0.0'\nedition='2024'\npublish=false\n[workspace]\n[dependencies]\nserde={{version='1',features=['derive']}}\nsafe={{package='redactable',path='{}',features={}}}\n",
        dependency.display(),
        if cfg!(feature = "slog") {
            "['ip-address','slog']"
        } else {
            "['ip-address']"
        }
    );
    let manifest_path = directory.join("Cargo.toml");
    let source_path = directory.join("src/main.rs");
    let previous_source = source_path
        .exists()
        .then(|| fs::read(&source_path).unwrap());
    if manifest_path.exists() {
        assert_eq!(fs::read_to_string(&manifest_path).unwrap(), manifest);
    }
    fs::create_dir_all(directory.join("src")).unwrap();
    if !manifest_path.exists() {
        fs::write(&manifest_path, manifest).unwrap();
    }
    if let Some(previous) = previous_source {
        fs::write(directory.join("src/main.rs.previous"), previous).unwrap();
    }
    let next = directory.join("src/main.rs.next");
    fs::write(&next, source).unwrap();
    fs::rename(next, &source_path).unwrap();
    assert_eq!(fs::read_to_string(source_path).unwrap(), source);
}

pub(crate) fn cargo_check(directory: &Path, json: bool) -> Output {
    let mut command = Command::new(env!("CARGO"));
    command
        .args(["check", "--offline", "--manifest-path"])
        .arg(directory.join("Cargo.toml"))
        .env("CARGO_TARGET_DIR", directory.join("target"));
    if json {
        command.args(["--message-format", "json"]);
    }
    command.output().expect("matrix cargo check runs")
}

pub(crate) fn cargo_run(directory: &Path) -> Output {
    Command::new(env!("CARGO"))
        .args(["run", "--offline", "--manifest-path"])
        .arg(directory.join("Cargo.toml"))
        .env("CARGO_TARGET_DIR", directory.join("target"))
        .output()
        .expect("positive matrix cargo run executes")
}

pub(crate) fn fingerprint(descriptors: impl IntoIterator<Item = String>) -> u64 {
    let mut descriptors: Vec<_> = descriptors.into_iter().collect();
    descriptors.sort_unstable();
    descriptors
        .into_iter()
        .fold(0xcbf29ce484222325, |hash, descriptor| {
            descriptor.bytes().chain([0xff]).fold(hash, |hash, byte| {
                (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3)
            })
        })
}

pub(crate) fn grid_fingerprint(cells: &[MatrixCell]) -> u64 {
    fingerprint(cells.iter().map(|cell| cell.semantic_descriptor.clone()))
}

pub(crate) fn positive_control_fingerprint() -> u64 {
    fingerprint(
        REQUIRED_POSITIVE_CONTROLS
            .iter()
            .map(|(id, definition, exercise)| {
                // The frozen descriptor captures identity, generated definition shape,
                // and exercise mode; changing any axis requires an audited update.
                format!("id={id}|definition={definition}|exercise={exercise}")
            }),
    )
}

pub(crate) fn validate_positive_source(source: &str) -> Result<(), String> {
    if REQUIRED_POSITIVE_CONTROLS.len() != EXPECTED_POSITIVE_CONTROLS {
        return Err("positive control cardinality changed".to_owned());
    }
    let control_fingerprint = positive_control_fingerprint();
    if control_fingerprint != EXPECTED_POSITIVE_FINGERPRINT {
        return Err(format!(
            "positive control descriptors changed: {control_fingerprint:#018x}"
        ));
    }
    let source_fingerprint = fingerprint([source.to_owned()]);
    if source_fingerprint != EXPECTED_POSITIVE_SOURCE_FINGERPRINT {
        return Err(format!(
            "canonical generated positive source changed: {source_fingerprint:#018x}"
        ));
    }
    for (id, definition, exercise) in REQUIRED_POSITIVE_CONTROLS {
        if source.match_indices(definition).count() != 1 {
            return Err(format!(
                "positive control {id} definition is missing or duplicated"
            ));
        }
        if source.match_indices(exercise).count() != 1 {
            return Err(format!(
                "positive control {id} exercise is missing or duplicated"
            ));
        }
    }
    Ok(())
}
