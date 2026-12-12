// Standalone diagnostic test of the retained sample schemas and their original wire fixtures.
use redactable::{Secret, Sensitive};
use serde::{Deserialize, Serialize};
use std::error::Error;
use std::fmt::Display;
use std::fmt::Formatter;
use std::fmt::Result as FmtResult;
use type_history::{Schema, versioned};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Schema, Sensitive)]
#[serde(deny_unknown_fields)]
pub struct FixtureNested {
    #[sensitive(Secret)]
    pub secret: String,
    #[not_sensitive]
    pub public_kind: String,
}

#[versioned(stable_name = "fixture.changed", derive_debug = false)]
#[derive(Sensitive, Eq)]
pub struct FixtureEvent {
    #[not_sensitive]
    pub public_kind: String,
    #[sensitive(Secret)]
    pub secret: String,
    #[history(removed_in = v2)]
    #[sensitive(Secret)]
    pub legacy_secret: String,
    #[sensitive(Secret)]
    #[history(updated_in = v2, previous_type = u64, backfill_fn = event_amount)]
    pub amount: String,
    pub nested: FixtureNested,
    #[history(added_in = v2, backfill_value = String::new())]
    #[sensitive(Secret)]
    pub added_secret: String,
}

#[versioned(stable_name = "fixture.data", derive_debug = false)]
#[derive(Sensitive, Eq)]
pub struct FixtureData {
    #[not_sensitive]
    pub public_kind: String,
    #[sensitive(Secret)]
    pub secret: String,
    #[history(removed_in = v2)]
    #[sensitive(Secret)]
    pub legacy_secret: String,
    #[sensitive(Secret)]
    #[history(updated_in = v3, previous_type = u64, backfill_fn = data_amount)]
    pub amount: String,
    pub nested: FixtureNested,
    #[history(added_in = v3, backfill_value = String::new())]
    #[sensitive(Secret)]
    pub added_secret: String,
}

#[derive(Debug)]
pub struct UpgradeError;

impl Display for UpgradeError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        formatter.write_str("retained amount has no supported current interpretation")
    }
}

impl Error for UpgradeError {}

fn event_amount(previous: &FixtureEventV1) -> Result<String, UpgradeError> {
    amount_text(previous.amount)
}

fn data_amount(previous: &FixtureDataV2) -> Result<String, UpgradeError> {
    amount_text(previous.amount)
}

fn amount_text(amount: u64) -> Result<String, UpgradeError> {
    if amount == 987_654_321 {
        Err(UpgradeError)
    } else {
        Ok(amount.to_string())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use redactable::Redactable;
    use serde_json::{Value, json};

    fn verify<T: Redactable + serde::de::DeserializeOwned + Serialize>(raw: &str, new: bool) {
        let original: Value = serde_json::from_str(raw).unwrap();
        let event: T = serde_json::from_str(raw).unwrap();
        assert_eq!(original["amount"].is_string(), new);
        let mut expected = json!({"public_kind":original["public_kind"],"amount":"[REDACTED]",
            "nested":{"public_kind":original["nested"]["public_kind"],"secret":"[REDACTED]"},"secret":"[REDACTED]"});
        for key in ["legacy_secret", "added_secret"] {
            if original.get(key).is_some() {
                expected[key] = json!("[REDACTED]");
            }
        }
        let output = event.redact_as_json();
        assert_eq!(output["nested"]["secret"], "[REDACTED]");
        assert_eq!(output, expected);
        let text = event.redact_as_string();
        assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), expected);
        assert_eq!(serde_json::to_value(&event).unwrap(), original);
    }
    #[test]
    fn retained_records_use_their_own_types() {
        verify::<FixtureEventV1>(include_str!("../fixtures/event-v1.json"), false);
        verify::<FixtureEventV2>(include_str!("../fixtures/event-v2.json"), true);
        verify::<FixtureDataV1>(include_str!("../fixtures/data-v1.json"), false);
        verify::<FixtureDataV2>(include_str!("../fixtures/data-v2.json"), false);
        verify::<FixtureDataV3>(include_str!("../fixtures/data-v3.json"), true);
    }
}
