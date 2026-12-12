//! A partial policy only applies to the exact types it implements. Run a
//! positive program first, then require a policy error at each negative site.
use std::{
    collections::{HashMap, HashSet},
    ops::RangeInclusive,
    path::Path,
};

use serde_json::Value;

mod accepted;
mod consumer;
mod coverage;
mod rejected;
#[path = "../support/rustc_json.rs"]
mod rustc_json;
mod shapes;

use accepted::positive_source;
use coverage::{
    EXPECTED_GRID_FINGERPRINT, EXPECTED_NEGATIVE_CELLS, REQUIRED_POSITIVE_CONTROLS, fingerprint,
    grid_fingerprint, positive_control_fingerprint, validate_positive_source,
};
use rejected::negative_source;

#[test]
fn policies_require_an_implementation_for_the_entire_field() {
    let (negative, cells) = negative_source();
    let identities: HashSet<_> = cells.iter().map(|cell| cell.id.as_str()).collect();
    assert_eq!(cells.len(), EXPECTED_NEGATIVE_CELLS);
    assert_eq!(identities.len(), EXPECTED_NEGATIVE_CELLS);
    assert_eq!(
        grid_fingerprint(&cells),
        EXPECTED_GRID_FINGERPRINT,
        "matrix cell semantics changed; audit field/policy/derive/source axes before updating its fingerprint"
    );

    let positive_source = positive_source();
    validate_positive_source(&positive_source).expect("positive source contract must be intact");
    let fixture = consumer::create();
    let positive = consumer::cargo(fixture.path(), &positive_source, &["run"]);
    assert!(
        positive.status.success(),
        "positive/custom/generic controls failed:\n{}",
        String::from_utf8_lossy(&positive.stderr)
    );

    let output = consumer::cargo(
        fixture.path(),
        &negative,
        &["check", "--message-format=json"],
    );
    assert!(
        !output.status.success(),
        "negative matrix unexpectedly compiled"
    );
    let mut rejections = HashMap::<String, HashSet<usize>>::new();
    for error in rustc_json::errors(&output.stdout) {
        if let Some((line, policy)) = policy_rejection(&error) {
            rejections
                .entry(policy.to_owned())
                .or_default()
                .insert(line);
        }
    }
    for cell in cells {
        assert!(
            rejected_at(&rejections, &cell.policy, cell.first_line..=cell.last_line),
            "missing {} rejection for {} on lines {}..={}:\n{}",
            cell.policy,
            cell.id,
            cell.first_line,
            cell.last_line,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    fixture
        .close()
        .expect("remove policy consumer after Cargo exits");
}

#[test]
fn matrix_integrity_fingerprints_detect_semantic_mutation_and_control_deletion() {
    let (_, cells) = negative_source();
    let original = grid_fingerprint(&cells);
    let mut mutated: Vec<_> = cells
        .iter()
        .map(|cell| cell.semantic_descriptor.clone())
        .collect();
    mutated[0].push_str("|mutant=changed-field-type");
    assert_ne!(original, fingerprint(mutated));

    let complete = positive_control_fingerprint();
    let shortened = fingerprint(REQUIRED_POSITIVE_CONTROLS[..7].iter().map(
        |(id, definition, exercise)| format!("id={id}|definition={definition}|exercise={exercise}"),
    ));
    assert_ne!(complete, shortened);

    let positive = positive_source();
    let mutant = positive.replacen("struct CustomBTreeMap {", "struct CustomMap {", 1);
    assert!(
        validate_positive_source(&mutant).is_err(),
        "control mutation must fail the real positive gate"
    );
}

fn rejected_at(
    errors: &HashMap<String, HashSet<usize>>,
    policy: &str,
    mut lines: RangeInclusive<usize>,
) -> bool {
    errors
        .get(policy)
        .is_some_and(|hits| lines.any(|line| hits.contains(&line)))
}

// A missing import, a different trait bound or a secondary span can point
// to this exact line even when the policy was accepted.
fn policy_rejection(error: &Value) -> Option<(usize, &str)> {
    if error["code"]["code"] != "E0277" {
        return None;
    }
    let (policy, _) = error["message"]
        .as_str()?
        .strip_prefix("policy `")?
        .split_once("` cannot be applied directly to ")?;
    let span = error["spans"].as_array()?.iter().find(|span| {
        span["is_primary"] == true
            && span["file_name"]
                .as_str()
                .is_some_and(|file| Path::new(file) == Path::new("src/main.rs"))
    })?;
    Some((usize::try_from(span["line_start"].as_u64()?).ok()?, policy))
}

#[test]
fn only_primary_policy_errors_in_the_consumer_count() {
    use serde_json::json;
    let mut diagnostic = json!({
        "code":{"code":"E0277"},
        "message":"policy `Token` cannot be applied directly to `Option<i8>`",
        "spans":[
            {"file_name":"src/main.rs","line_start":11,"is_primary":false},
            {"file_name":"src/main.rs","line_start":12,"is_primary":true}
        ]
    });
    assert_eq!(policy_rejection(&diagnostic), Some((12, "Token")));
    let errors = HashMap::from([(String::from("Token"), HashSet::from([12]))]);
    assert!(rejected_at(&errors, "Token", 12..=14));
    assert!(!rejected_at(&errors, "Token", 9..=11));
    assert!(!rejected_at(&errors, "IpAddress", 12..=14));

    diagnostic["spans"][1]["is_primary"] = json!(false);
    assert_eq!(policy_rejection(&diagnostic), None);
    diagnostic["spans"][1]["is_primary"] = json!(true);
    diagnostic["spans"][1]["file_name"] = json!("src/lib.rs");
    assert_eq!(policy_rejection(&diagnostic), None);
    diagnostic["spans"][1]["file_name"] = json!("src/main.rs");
    diagnostic["code"]["code"] = json!("E0308");
    assert_eq!(policy_rejection(&diagnostic), None);
    diagnostic["code"]["code"] = json!("E0277");
    diagnostic["message"] = json!("the trait bound `i8: AnotherTrait` is not satisfied");
    assert_eq!(policy_rejection(&diagnostic), None);
}
