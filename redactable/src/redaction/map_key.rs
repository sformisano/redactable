/// Approve the key's serialized scalar spelling for diagnostic maps.
///
/// Derive `NotSensitive` for a public key newtype or implement this marker on
/// a reviewed local key. Raw numbers and strings have no implicit approval.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not declared public as a map key",
    note = "use a public key newtype, project entries individually, or hide the entire map with #[sensitive(Secret)]"
)]
pub trait PublicMapKey {}
impl<K: PublicMapKey + ?Sized> PublicMapKey for &K {}
