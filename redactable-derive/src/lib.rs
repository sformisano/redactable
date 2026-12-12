//! Derive diagnostic representations for the `redactable` crate.
//!
//! Import derives and policies from `redactable`. Choose one derive per
//! type. See the [guide](https://github.com/sformisano/redactable/blob/main/README.md)
//! for runnable examples and the [reference](https://github.com/sformisano/redactable/blob/main/docs/reference.md#what-each-derive-generates)
//! for output shapes and trait requirements.

// <https://doc.rust-lang.org/rustc/lints/listing/allowed-by-default.html>
#![warn(
    anonymous_parameters,
    bare_trait_objects,
    elided_lifetimes_in_paths,
    missing_copy_implementations,
    rust_2018_idioms,
    trivial_casts,
    trivial_numeric_casts,
    unreachable_pub,
    unsafe_code,
    unused_extern_crates,
    unused_import_braces
)]
// <https://rust-lang.github.io/rust-clippy/stable>
#![warn(
    clippy::all,
    clippy::cargo,
    clippy::dbg_macro,
    clippy::float_cmp_const,
    clippy::get_unwrap,
    clippy::mem_forget,
    clippy::nursery,
    clippy::pedantic,
    clippy::todo,
    clippy::unwrap_used,
    clippy::uninlined_format_args
)]
// Allow some clippy lints
#![allow(
    clippy::default_trait_access,
    clippy::doc_markdown,
    clippy::if_not_else,
    clippy::module_name_repetitions,
    clippy::multiple_crate_versions,
    clippy::must_use_candidate,
    clippy::needless_pass_by_value,
    clippy::needless_ifs,
    clippy::use_self,
    clippy::cargo_common_metadata,
    clippy::missing_errors_doc,
    clippy::enum_glob_use,
    clippy::struct_excessive_bools,
    clippy::missing_const_for_fn,
    clippy::redundant_pub_crate,
    clippy::result_large_err,
    clippy::future_not_send,
    clippy::option_if_let_else,
    clippy::from_over_into,
    clippy::manual_inspect
)]
// Allow some lints while testing
#![cfg_attr(test, allow(clippy::non_ascii_literal, clippy::unwrap_used))]

#[allow(unused_extern_crates)]
extern crate proc_macro;

use proc_macro::TokenStream;
use syn::{DeriveInput, parse_macro_input};

mod adapters;
mod crate_paths;
mod fresh_ident;
mod not_sensitive;
mod projection;
mod redacted_display;
mod sensitive;
mod strategy;

use not_sensitive::{expand_not_sensitive, expand_not_sensitive_display};
use sensitive::{Expansion, expand};

/// Project every field into structured diagnostics and generate conservative Debug.
///
/// An unannotated field delegates to its own `Redactable` implementation.
/// `#[not_sensitive]` admits the entire field serializer. `#[sensitive(P)]`
/// applies one policy to the borrowed field. Debug hides all policy results.
/// See [structured diagnostics](https://github.com/sformisano/redactable/blob/main/README.md#structured-diagnostics).
#[proc_macro_derive(Sensitive, attributes(sensitive, not_sensitive))]
pub fn derive_sensitive_container(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    expand(input, Expansion::Sensitive)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

/// Produce diagnostic text and Debug from `#[error("...")]` or a doc comment.
///
/// Only referenced fields need disclosure decisions. JSON wraps the message
/// in an object. See [formatted diagnostics](https://github.com/sformisano/redactable/blob/main/README.md#formatted-diagnostics).
#[proc_macro_derive(SensitiveDisplay, attributes(sensitive, not_sensitive, error))]
pub fn derive_sensitive_display(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    expand(input, Expansion::SensitiveDisplay)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

/// Produce template text and a structured diagnostic from the same field declarations.
///
/// Every field needs a decision, including fields omitted from the template.
/// See [dual output](https://github.com/sformisano/redactable/blob/main/README.md#text-and-structured-fields-together).
#[proc_macro_derive(SensitiveDual, attributes(sensitive, not_sensitive, error))]
pub fn derive_sensitive_dual(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    expand(input, Expansion::Dual)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

/// Approve the type's Serde representation for diagnostic JSON.
///
/// This also implements `PublicMapKey`. Review all nested data and the key
/// spelling before using this derive. Map key masking applies when enabled.
#[proc_macro_derive(NotSensitive, attributes(sensitive, not_sensitive))]
pub fn derive_not_sensitive(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    expand_not_sensitive(input)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

/// Approve the type's complete `Display` output as diagnostic text.
///
/// JSON carries the selected text in a `message` field.
#[proc_macro_derive(NotSensitiveDisplay, attributes(sensitive, not_sensitive))]
pub fn derive_not_sensitive_display(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    expand_not_sensitive_display(input)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}
#[cfg(all(test, feature = "slog"))]
mod generated_dependency_tests;

#[cfg(all(test, feature = "slog"))]
#[test]
fn generated_dependency_roots() {
    generated_dependency_tests::run_generated_dependency_roots();
}
