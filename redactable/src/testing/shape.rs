use std::panic::catch_unwind;

use crate::{BypassDisplayRedaction, Redactable, RedactedValue, testing::assert_json_shape};
use serde_json::{Value, json};

fn shape(plain: &Value, selected: &Value, opaque: &[&str]) {
    assert_json_shape(plain, &RedactedValue::from_json(selected.clone()), opaque);
}

fn rejects(plain: &Value, selected: &Value, opaque: &[&str]) {
    assert!(catch_unwind(|| shape(plain, selected, opaque)).is_err());
}

#[test]
fn shape_checks_nested_structure_and_ignores_only_scalar_values() {
    let plain = json!({"rows":[{"a":"raw","b":true},null,3],"empty":{},"list":[]});
    let selected = json!({"list":[],"empty":{},"rows":[{"b":false,"a":"masked"},null,3.5]});
    shape(&plain, &selected, &[]);
    // Exact values are authored independently from the shape assertion.
    assert_eq!(selected["rows"][0], json!({"a":"masked","b":false}));
    rejects(&plain, &json!("[REDACTED]"), &[]);
    rejects(&json!(["s", 1]), &json!([1, "s"]), &[]);
    rejects(&json!([1]), &json!([]), &[]);
    rejects(&json!({"a":1}), &json!({"b":1}), &[]);
    rejects(&json!({"a":1}), &json!({"a":1,"b":1}), &[]);
    rejects(&json!(null), &json!(false), &[]);
}

#[test]
fn opaque_nodes_allow_changes_without_waiving_parent_keys_or_siblings() {
    let plain = json!({"opaque":{"secret":[1,2]},"set":["a","b"],"public":true});
    let selected = json!({"opaque":"[REDACTED]","set":["[REDACTED]"],"public":true});
    shape(&plain, &selected, &["/opaque", "/set"]);
    assert_eq!(
        selected,
        json!({"opaque":"[REDACTED]","set":["[REDACTED]"],"public":true})
    );
    rejects(&plain, &selected, &["/opaque"]);
    rejects(
        &plain,
        &json!({"set":[],"public":true}),
        &["/opaque", "/set"],
    );
    rejects(
        &plain,
        &json!({"opaque":"masked","set":[],"public":"wrong"}),
        &["/opaque", "/set"],
    );
    shape(&plain, &json!("summary"), &[""]);
    rejects(&plain, &json!("summary"), &["/opaque"]);
}

#[test]
fn pointer_escapes_empty_keys_literal_stars_and_numeric_object_keys_are_exact() {
    let plain = json!({"":{"a/b":{"~key":[1]}},"*":{},"01":true,"~1":[]});
    let selected = json!({"":{"a/b":{"~key":"masked"}},"*":"masked","01":null,"~1":false});
    shape(&plain, &selected, &["//a~1b/~0key", "/*", "/01", "/~01"]);
    shape(&json!({"":{}}), &json!({"":"masked"}), &["/"]);
    shape(
        &json!([{"a":[]}]),
        &json!([{"a":"masked"}]),
        &["/0/a", "/0/a"],
    );
    rejects(&json!({"a":1}), &json!({"a":"wrong"}), &["/*"]);
}

#[test]
fn malformed_paths_are_rejected_even_beneath_an_opaque_root() {
    for path in ["a", "#/a", "/~", "/~2", "/a~x", "/nested/~9"] {
        rejects(&json!({}), &json!({}), &["", path]);
    }
    for token in [
        "",
        "-",
        "+1",
        "-1",
        "00",
        "01",
        "1.0",
        "*",
        "a",
        "999999999999999999999999999999999999999",
    ] {
        let path = format!("/rows/{token}");
        // Even empty arrays validate the reached token.
        rejects(&json!({"rows":[]}), &json!({"rows":[]}), &["", &path]);
        // Reaching an array on only one side still validates the token.
        rejects(
            &json!({"rows":null}),
            &json!({"rows":[]}),
            &["/rows", &path],
        );
    }
}

#[test]
fn unmatched_paths_are_inactive_and_cannot_hide_ancestor_mismatches() {
    let absent = json!({"optional":null,"items":[],"scalar":7});
    shape(
        &absent,
        &absent,
        &[
            "/missing/nested",
            "/optional/00",
            "/items/2/nested",
            "/scalar/-",
        ],
    );
    shape(&json!([1]), &json!([0]), &["/2"]);
    rejects(
        &absent,
        &json!({"items":[],"scalar":7}),
        &["/optional/nested"],
    );
    rejects(
        &absent,
        &json!({"optional":{},"items":[],"scalar":7}),
        &["/optional/nested"],
    );
    rejects(&json!({"items":[]}), &json!({"items":[1]}), &["/items/2"]);
    rejects(&json!({"items":[]}), &json!({"items":[1]}), &["/items/0"]);
}

#[test]
fn a_text_only_value_is_compared_through_its_documented_fallback() {
    for text in ["", "[REDACTED]", "{\"owner\":\"masked\"}"] {
        let summary = BypassDisplayRedaction(text).to_redacted();
        // The fallback shape is `{"message": text}`, so an object carrying
        // any other key still mismatches.
        assert!(
            catch_unwind(|| assert_json_shape(&json!({"owner":"Ada"}), &summary, &[])).is_err()
        );
        assert_json_shape(&json!({"message": "anything"}), &summary, &[]);
        assert_json_shape(&json!({}), &summary, &[""]);
    }
}

#[test]
fn mismatch_diagnostic_names_the_path_without_printing_values() {
    let error = catch_unwind(|| {
        shape(
            &json!({"nested":["secret"]}),
            &json!({"nested":[null]}),
            &[],
        );
    })
    .unwrap_err();
    let message = error.downcast_ref::<String>().expect("string panic");
    assert!(message.contains("/nested/0"));
    assert!(!message.contains("secret"));
}
