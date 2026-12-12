use redactable::{BypassDisplayRedaction, Email, Redactable, RedactedValue, Secret, Sensitive};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{Value, json};
use std::fmt;

#[derive(Serialize, Eq, PartialEq, Ord, PartialOrd, redactable::NotSensitive)]
pub(super) struct Label(pub(super) &'static str);
mod money {
    use super::*;
    #[derive(Serialize, Sensitive, Deserialize, Eq, PartialEq, Ord, PartialOrd, Hash)]
    #[serde(try_from = "u64")]
    pub struct PositiveAmountMinor(#[sensitive(Secret)] u64);
    impl TryFrom<u64> for PositiveAmountMinor {
        type Error = &'static str;
        fn try_from(value: u64) -> Result<Self, Self::Error> {
            if value == 0 {
                return Err("zero");
            }
            Ok(Self(value))
        }
    }
    impl PositiveAmountMinor {
        pub fn get(&self) -> u64 {
            self.0
        }
    }
    impl Drop for PositiveAmountMinor {
        fn drop(&mut self) {
            assert_ne!(self.0, 0, "invalid amount constructed")
        }
    }
}

pub(super) use money::PositiveAmountMinor as Amount;
pub(super) fn money(n: u64) -> Amount {
    Amount::try_from(n).unwrap()
}

#[derive(Serialize, Sensitive)]
pub(super) struct EmailAddress(#[sensitive(Email)] pub(super) String);

#[derive(Debug, Serialize)]
pub(super) struct Reference(&'static str);
impl fmt::Display for Reference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl Redactable for Reference {
    fn to_redacted(&self) -> RedactedValue {
        BypassDisplayRedaction("issued").to_redacted()
    }
}

#[derive(Serialize, Sensitive)]
pub(super) struct PaymentReceived {
    pub(super) amount: Amount,
    email: EmailAddress,
    pub(super) reference: Reference,
    #[not_sensitive]
    attempt_count: u32,
    #[not_sensitive]
    active: bool,
}

pub(super) fn payment() -> PaymentReceived {
    PaymentReceived {
        amount: money(129900),
        email: EmailAddress("alice@example.com".into()),
        reference: Reference("raw-reference"),
        attempt_count: 3,
        active: true,
    }
}

pub(super) fn expected() -> Value {
    json!({
        "amount": "[REDACTED]",
        "email": "al***@example.com",
        "reference": {"message": "issued"},
        "attempt_count": 3,
        "active": true,
    })
}

#[derive(Serialize, Sensitive)]
pub(super) enum Event<T: Redactable> {
    Received(T),
    Empty,
    Named {
        payload: T,
        #[not_sensitive]
        version: u32,
    },
    Pair(T, T),
}

#[derive(Sensitive)]
pub(super) struct Hidden<T>(#[sensitive(Secret)] pub(super) T);

/// None of these methods should run inside a secret field.
pub(super) struct Trap;
impl fmt::Debug for Trap {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        panic!("debug")
    }
}

impl fmt::Display for Trap {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        panic!("display")
    }
}

impl Serialize for Trap {
    fn serialize<S: Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
        panic!("serde")
    }
}

impl Redactable for Trap {
    fn to_redacted(&self) -> RedactedValue {
        panic!("producer")
    }
}
