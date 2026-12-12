//! Each fixture has one expected outcome. Keep feature-dependent diagnostics
//! separate so a disabled backend cannot make the general cases disappear.

use trybuild::TestCases;

#[test]
fn disclosure_declarations() {
    let cases = TestCases::new();
    cases.pass("tests/ui/pass/*/*.rs");
    cases.compile_fail("tests/ui/fail/*/*.rs");
    #[cfg(feature = "tracing")]
    cases.compile_fail("tests/ui/features/tracing/*.rs");
    #[cfg(feature = "ip-address")]
    cases.compile_fail("tests/ui/features/ip_address/*.rs");
    #[cfg(feature = "slog")]
    cases.compile_fail("tests/ui/features/slog/*.rs");
}
