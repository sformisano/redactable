use std::fmt::{Debug, Display, Formatter, Result as FmtResult};

use redactable::{
    BypassDisplayRedaction, Pii, RedactedValue, Secret, Sensitive, SensitiveDisplay, SensitiveDual,
    Redactable,
};
use serde::{Serialize, Serializer};

#[derive(Clone, Serialize, Sensitive)]
pub struct OwnershipOutput {
    #[sensitive(Secret)]
    pub owner_name: String,
    #[not_sensitive]
    pub approved: bool,
}

#[derive(Debug, Serialize)]
pub struct ForeignPublic {
    pub status: &'static str,
    pub attempt: u64,
}

impl Display for ForeignPublic {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.write_str(self.status)
    }
}

// Nominal private state follows Axis's
// crates/framework/internal/domain/contracts/src/aggregate/entity_id.rs,
// revision 14417ae77286e45a7d4dbbd8e674a9a6cc091397.
// The producer exposes the selected label without changing wire state.
#[derive(Clone)]
pub struct AccountId {
    raw: String,
}

impl AccountId {
    pub fn new(raw: &str) -> Self {
        Self {
            raw: raw.to_owned(),
        }
    }
}

impl Redactable for AccountId {
    fn to_redacted(&self) -> RedactedValue {
        struct AccountLabel;
        impl redactable::RedactionPolicy<()> for AccountLabel {
            fn redact(_: &()) -> std::borrow::Cow<'_, str> {
                "<redacted-aggregate-id>".into()
            }
        }
        redactable::SensitiveValue::<(), AccountLabel>::from(()).to_redacted()
    }
}

impl Debug for AccountId {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_tuple("AggregateId")
            .field(&self.redact_as_string())
            .finish()
    }
}

impl Serialize for AccountId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

// The nominal ID owns its diagnostic representation and its wire format.
#[derive(Clone, Serialize, Sensitive)]
pub struct AccountInput {
    pub account_id: AccountId,
    #[sensitive(Secret)]
    pub owner_name: String,
    #[not_sensitive]
    pub request_kind: &'static str,
}

#[derive(SensitiveDisplay)]
/// account_id={account_id}
pub struct EventSummary {
    pub account_id: AccountId,
    pub omitted_source: ForeignError,
}

#[derive(Debug)]
pub struct ForeignError(pub String);

// Source omission follows EndpointCommandError in Axis's
// crates/reference/library/application/src/use_cases/account_onboarding/create_account_endpoint.rs
// at revision 14417ae77286e45a7d4dbbd8e674a9a6cc091397.
#[derive(SensitiveDisplay)]
#[error("account command failed")]
pub struct EndpointError {
    pub source: ForeignError,
}

#[derive(Clone, Serialize, SensitiveDual)]
/// owner={owner_name}
pub struct DualOutput {
    #[sensitive(Secret)]
    pub owner_name: String,
    #[not_sensitive]
    pub approved: bool,
}

pub struct ManualOutput;

impl Redactable for ManualOutput {
    fn to_redacted(&self) -> RedactedValue {
        BypassDisplayRedaction("SELECTED".to_owned()).to_redacted()
    }
}

// Axis's ChangeOwnerNameOutput uses Pii but logs a full mask.
// Source: crates/reference/library/application/src/use_cases/account_profile_management/change_owner_name.rs
// at revision 14417ae77286e45a7d4dbbd8e674a9a6cc091397.
//
// The log audience gets a separate view that hides the entire owner name.
#[derive(Clone, Serialize, Sensitive)]
pub struct FullMaskOutput {
    pub account_id: AccountId,
    #[sensitive(Pii)]
    pub owner_name: String,
}

#[derive(Clone, Serialize, Sensitive)]
pub struct FullMaskLogView {
    pub account_id: AccountId,
    #[sensitive(Secret)]
    pub owner_name: String,
}

impl From<&FullMaskOutput> for FullMaskLogView {
    fn from(output: &FullMaskOutput) -> Self {
        Self {
            account_id: output.account_id.clone(),
            owner_name: output.owner_name.clone(),
        }
    }
}
