//! Compile Secret on whole fields and run the custom map policy controls.
use super::shapes::{IPS, SCALARS, container_shapes};

pub(super) fn positive_source() -> String {
    let mut source =
        "use safe::{IpAddress, Redactable, Secret, Sensitive, SensitiveDisplay};\n".to_owned();
    for &(identity, scalar) in SCALARS {
        source.push_str(&format!("type Alias{identity} = {scalar};\n"));
        for (family, ty) in container_shapes(&format!("Alias{identity}"), false) {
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
