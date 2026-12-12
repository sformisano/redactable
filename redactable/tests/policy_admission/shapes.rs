//! Types exercised by the generated consumers. Distinct scalar widths,
//! aliases and map key positions catch overly broad policy implementations.

pub(super) const SCALARS: &[(&str, &str)] = &[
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

pub(super) const IPS: &[(&str, &str)] = &[
    ("Ipv4", "std::net::Ipv4Addr"),
    ("Ipv6", "std::net::Ipv6Addr"),
    ("Ip", "std::net::IpAddr"),
    ("Socket", "std::net::SocketAddr"),
];

pub(super) fn container_shapes(leaf: &str, ip: bool) -> Vec<(&'static str, String)> {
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
