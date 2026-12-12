//! Built-in policies and configurable text masking.
#[cfg(feature = "ip-address")]
mod ip;
pub mod policies;
pub mod text;
pub use policies::{
    BlockchainAddress, CreditCard, Email, IpAddress, PhoneNumber, Pii, RedactionPolicy, Secret,
    Token,
};
pub use text::{
    EmailConfig, KeepConfig, MASK_CHAR, MaskConfig, REDACTED_PLACEHOLDER, TextRedactionPolicy,
};
