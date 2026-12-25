//! Whole-type approvals use only the selected public format.
use crate::{
    adapters::{self, Native},
    crate_paths::{crate_root, isolate_generated_items},
    fresh_ident::FreshIdentAllocator,
};
use proc_macro2::TokenStream;
use quote::quote;
use syn::{Attribute, Data, DeriveInput, Error, Result, parse_quote, spanned::Spanned};

/// Rejects `#[sensitive]` and `#[not_sensitive]` attributes on a non-sensitive type.
///
/// Checks container-level, variant-level, and field-level attributes. `#[sensitive]`
/// is wrong because the type is explicitly non-sensitive; `#[not_sensitive]` is
/// redundant because the entire type is already non-sensitive.
fn reject_sensitivity_attrs(attrs: &[Attribute], data: &Data, macro_name: &str) -> Result<()> {
    let check_attr = |attr: &Attribute| -> Result<()> {
        if attr.path().is_ident("sensitive") {
            return Err(Error::new(
                attr.span(),
                format!(
                    "`#[sensitive]` attributes are not allowed on `{macro_name}` types; derive `Sensitive` and declare its fields when traversal is needed"
                ),
            ));
        }
        if attr.path().is_ident("not_sensitive") {
            return Err(Error::new(
                attr.span(),
                format!(
                    "`#[not_sensitive]` attributes are not needed on `{macro_name}` types (the entire type is already non-sensitive)"
                ),
            ));
        }
        Ok(())
    };

    for attr in attrs {
        check_attr(attr)?;
    }

    match data {
        Data::Struct(data) => {
            for field in &data.fields {
                for attr in &field.attrs {
                    check_attr(attr)?;
                }
            }
        }
        Data::Enum(data) => {
            for variant in &data.variants {
                for attr in &variant.attrs {
                    check_attr(attr)?;
                }
                for field in &variant.fields {
                    for attr in &field.attrs {
                        check_attr(attr)?;
                    }
                }
            }
        }
        Data::Union(union) => {
            return Err(Error::new(union.union_token.span, "unions are unsupported"));
        }
    }

    Ok(())
}

pub(crate) fn expand_not_sensitive(input: DeriveInput) -> Result<TokenStream> {
    expand(input, false)
}
pub(crate) fn expand_not_sensitive_display(input: DeriveInput) -> Result<TokenStream> {
    expand(input, true)
}

fn expand(input: DeriveInput, display: bool) -> Result<TokenStream> {
    let root = crate_root();
    let mut fresh = FreshIdentAllocator::new(&input);
    let name = &input.ident;
    let mut generics = input.generics.clone();
    reject_sensitivity_attrs(
        &input.attrs,
        &input.data,
        if display {
            "NotSensitiveDisplay"
        } else {
            "NotSensitive"
        },
    )?;
    let bound = if display {
        parse_quote!(Self: ::core::fmt::Display)
    } else {
        parse_quote!(Self: #root::__private::serde::Serialize)
    };
    generics.make_where_clause().predicates.push(bound);
    let (ig, tg, wc) = generics.split_for_impl();
    let native = adapters::expand(
        &mut fresh,
        &generics,
        name,
        if display {
            Native::Text
        } else {
            Native::Public
        },
    );
    let body = if display {
        quote! {
            impl #ig #root::Redactable for #name #tg #wc {
                fn to_redacted(&self) -> #root::RedactedValue {
                    #root::Redactable::to_redacted(&#root::BypassDisplayRedaction(self))
                }
                fn __redactable_text(&self) -> ::core::result::Result<::std::string::String, ::core::fmt::Error> {
                    #root::Redactable::__redactable_text(&#root::BypassDisplayRedaction(self))
                }
            }
        }
    } else {
        let ser = fresh.fresh("__RedactableSerializer");
        let s = fresh.fresh("__redactable_serializer");
        quote! {
            impl #ig #root::PublicMapKey for #name #tg #wc {}
            impl #ig #root::__private::DeclaredNotSensitive for #name #tg #wc {}
            impl #ig #root::Redactable for #name #tg #wc {
                fn to_redacted(&self) -> #root::RedactedValue { #root::__private::declared_json(self) }
                fn __redactable_text(&self) -> ::core::result::Result<::std::string::String, ::core::fmt::Error> {
                    #root::Redactable::__redactable_text(&#root::BypassJsonRedaction(self))
                }
                fn __serialize_redacted<#ser: #root::__private::serde::Serializer>(
                    &self, #s: #ser, _: #root::__private::projection::Mode,
                ) -> ::core::result::Result<#ser::Ok, #ser::Error> {
                    #root::__private::serde::Serialize::serialize(&#root::__private::projection::Public(self),#s)
                }
            }
        }
    };
    Ok(isolate_generated_items(quote! {#body #native}, &fresh))
}
