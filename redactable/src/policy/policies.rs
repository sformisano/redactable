//! A policy selects the text a single field may disclose.
use super::text::{REDACTED_PLACEHOLDER, TextRedactionPolicy};
use std::borrow::Cow;

/// Decide what may be shown for one borrowed input.
///
/// Return a fixed or borrowed string when possible. A policy is trusted to protect its entire input.
/// For structured output, implement `Redactable` on a local type instead.
#[diagnostic::on_unimplemented(
    message = "policy `{Self}` cannot be applied directly to `{T}`",
    note = "for partial disclosure in a container, put the policy on the element, such as Option<EmailAddress> or Vec<SensitiveValue<String, Email>>"
)]
pub trait RedactionPolicy<T: ?Sized> {
    /// Return the approved diagnostic string.
    #[must_use]
    fn redact(value: &T) -> Cow<'_, str>;
}

/// Hide the whole field, including presence, length, keys and variants.
#[derive(Clone, Copy)]
pub struct Secret;

impl<T: ?Sized> RedactionPolicy<T> for Secret {
    fn redact(_: &T) -> Cow<'_, str> {
        Cow::Borrowed(REDACTED_PLACEHOLDER)
    }
}

macro_rules! text_policy {
    ($(#[$attr:meta])* $policy:ident, $config:expr) => {
        $(#[$attr])*
        #[derive(Clone, Copy)]
        pub struct $policy;

        impl $policy {
            /// The text masking configuration for this policy.
            #[must_use]
            pub fn policy() -> TextRedactionPolicy { $config }
        }

        impl RedactionPolicy<str> for $policy {
            fn redact(value: &str) -> Cow<'_, str> { Cow::Owned(Self::policy().apply_to(value)) }
        }
        impl RedactionPolicy<String> for $policy {
            fn redact(value: &String) -> Cow<'_, str> { Self::redact(value.as_str()) }
        }
        impl RedactionPolicy<&str> for $policy {
            fn redact<'a>(value: &'a &str) -> Cow<'a, str> { Self::redact(*value) }
        }
        impl RedactionPolicy<Cow<'_, str>> for $policy {
            fn redact<'a>(value: &'a Cow<'_, str>) -> Cow<'a, str> { Self::redact(value.as_ref()) }
        }
    };
}

text_policy!(
    /// Keep up to six trailing characters.
    BlockchainAddress, TextRedactionPolicy::keep_last(6));
text_policy!(
    /// Keep up to four trailing characters.
    CreditCard, TextRedactionPolicy::keep_last(4));
text_policy!(
    /// Preserve the domain and up to two leading local characters.
    Email, TextRedactionPolicy::email_local(2));
text_policy!(
    /// Keep the last four characters of text. Enable `ip-address` for typed addresses.
    #[derive(Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
    IpAddress, TextRedactionPolicy::keep_last(4));
text_policy!(
    /// Keep up to four trailing characters.
    PhoneNumber, TextRedactionPolicy::keep_last(4));
text_policy!(
    /// Keep up to two trailing characters.
    Pii, TextRedactionPolicy::keep_last(2));
text_policy!(
    /// Keep up to four trailing characters.
    Token, TextRedactionPolicy::keep_last(4));
#[cfg(test)]
mod tests {
    use super::{BlockchainAddress, CreditCard, Email, PhoneNumber, Pii, Token};

    #[test]
    fn builtin_policies_use_expected_defaults() {
        let policy = Token::policy();
        // Token keeps last 4
        assert_eq!(policy.apply_to("sk_live_abc123"), "**********c123");

        let policy = BlockchainAddress::policy();
        assert_eq!(policy.apply_to("0x1234567890abcdef"), "************abcdef");

        let policy = CreditCard::policy();
        assert_eq!(policy.apply_to("4111111111111111"), "************1111");
        assert_eq!(policy.apply_to("1234"), "****");

        let policy = Email::policy();
        assert_eq!(policy.apply_to("alice@example.com"), "al***@example.com");

        let policy = PhoneNumber::policy();
        // PhoneNumber keeps last 4
        assert_eq!(policy.apply_to("+1-555-123-4567"), "***********4567");

        let policy = Pii::policy();
        // Pii keeps last 2
        assert_eq!(policy.apply_to("John Doe"), "******oe");
    }
}
