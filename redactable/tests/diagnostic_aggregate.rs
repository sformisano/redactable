#![cfg(feature = "redaction")]
// Adapted from Kit's transparent generated aggregate and its conditionally observable carrier.
use redactable::{Redactable, RedactedValue, Secret, Sensitive};
use serde::Serialize;
use serde_json::{json, to_value};

#[derive(Serialize, Sensitive)]
#[serde(crate = "serde", transparent)]
struct AccountId(#[not_sensitive] u64);
#[derive(Serialize, Sensitive)]
struct Profile {
    #[not_sensitive]
    role: String,
    #[sensitive(Secret)]
    owner: String,
}
#[derive(Serialize)]
struct Aggregate<Id, Data> {
    id: Id,
    version: u64,
    data: Data,
}
impl<Id: Redactable, Data: Redactable> Redactable for Aggregate<Id, Data> {
    fn to_redacted(&self) -> RedactedValue {
        #[derive(Sensitive)]
        struct Summary<'a, I: Redactable, D: Redactable> {
            id: &'a I,
            #[not_sensitive]
            version: u64,
            data: &'a D,
        }
        Summary {
            id: &self.id,
            version: self.version,
            data: &self.data,
        }
        .to_redacted()
    }
}
#[derive(Serialize, Sensitive)]
#[serde(crate = "serde", transparent)]
struct Account {
    aggregate: Aggregate<AccountId, Profile>,
}

#[test]
fn explicit_transparency_and_conditional_producers() {
    struct BusinessOnly;
    let ordinary = Aggregate {
        id: BusinessOnly,
        version: 0,
        data: BusinessOnly,
    };
    assert_eq!(ordinary.version, 0);
    let account = Account {
        aggregate: Aggregate {
            id: AccountId(17),
            version: 3,
            data: Profile {
                role: "operator".into(),
                owner: "private-owner".into(),
            },
        },
    };
    let expected = json!({"id":17,"version":3,"data":{"role":"operator","owner":"[REDACTED]"}});
    assert_eq!(account.to_redacted().json(), expected);
    assert_eq!(
        to_value(&account).unwrap(),
        json!({"id":17,"version":3,"data":{"role":"operator","owner":"private-owner"}})
    );
    assert!(!format!("{account:?}").contains("private-owner"));
    assert_eq!(vec![account].to_redacted().json(), json!([expected]));
}
