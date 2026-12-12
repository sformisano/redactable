//! Keep case identity independent of diagnostic line numbers. Review changes
//! to the axes and executed controls before updating their fingerprints.
use super::rejected::MatrixCell;

pub(super) const EXPECTED_NEGATIVE_CELLS: usize = 950;
pub(super) const EXPECTED_GRID_FINGERPRINT: u64 = 0xe48089fcb283f0a1;
const EXPECTED_POSITIVE_CONTROLS: usize = 8;
const EXPECTED_POSITIVE_FINGERPRINT: u64 = 0xa393_7d01_0e4c_a5c1;
// Custom policies accept exactly the two reviewed map types, independently of spelling.
const EXPECTED_POSITIVE_SOURCE_FINGERPRINT: u64 = 0x0043_d357_09d6_4158;

pub(super) const REQUIRED_POSITIVE_CONTROLS: &[(&str, &str, &str)] = &[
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

pub(super) fn fingerprint(descriptors: impl IntoIterator<Item = String>) -> u64 {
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

pub(super) fn grid_fingerprint(cells: &[MatrixCell]) -> u64 {
    fingerprint(cells.iter().map(|cell| cell.semantic_descriptor.clone()))
}

pub(super) fn positive_control_fingerprint() -> u64 {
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

pub(super) fn validate_positive_source(source: &str) -> Result<(), String> {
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
