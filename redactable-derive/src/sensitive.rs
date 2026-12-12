//! One producer per declaration. Only structured derives emit a field walk.
use crate::{
    adapters::{self, Native},
    crate_paths::{crate_root, isolate_generated_items},
    fresh_ident::FreshIdentAllocator,
    projection, redacted_display,
};
use proc_macro2::TokenStream;
use quote::quote;
use syn::{DeriveInput, Result};

#[derive(PartialEq, Eq, Clone, Copy)]
pub(crate) enum Expansion {
    Sensitive,
    SensitiveDisplay,
    Dual,
}

pub(crate) fn expand(input: DeriveInput, kind: Expansion) -> Result<TokenStream> {
    let root = crate_root();
    let mut fresh = FreshIdentAllocator::new(&input);
    let name = &input.ident;
    let (ig, tg, wc) = input.generics.split_for_impl();
    for attr in &input.attrs {
        if attr.path().is_ident("sensitive") || attr.path().is_ident("not_sensitive") {
            return Err(syn::Error::new_spanned(
                attr,
                "use field policies on individual fields and SensitiveDual for both outputs",
            ));
        }
    }
    let formatter = fresh.fresh("__redactable_formatter");
    let (snapshot, method, text, debug, native) = if kind == Expansion::SensitiveDisplay {
        let text = redacted_display::expand(&input, &mut fresh)?;
        (
            quote!(#root::__private::template(self)),
            quote! {},
            text,
            template_debug(&formatter),
            Native::Text,
        )
    } else {
        let projection::Projection {
            snapshot,
            text,
            method,
        } = projection::expand(&input, &mut fresh)?;
        if kind == Expansion::Dual {
            let text = redacted_display::expand(&input, &mut fresh)?;
            (
                quote!(#root::__private::dual(self)),
                quote! {
                    #method
                    fn redact_as_json(&self) -> #root::__private::Value {
                        #root::__private::projection::json(self)
                    }
                },
                text,
                template_debug(&formatter),
                Native::Placeholder,
            )
        } else {
            (
                snapshot,
                method,
                quote!(::core::result::Result::Ok(#text)),
                quote!(#root::__private::projection::debug(self,::core::stringify!(#name),#formatter)),
                Native::Placeholder,
            )
        }
    };
    let adapters = adapters::expand(&mut fresh, &input.generics, name, native);
    Ok(isolate_generated_items(
        quote! {
            impl #ig #root::Redactable for #name #tg #wc {
                fn to_redacted(&self) -> #root::RedactedValue { #snapshot }
                fn __redactable_text(&self) -> ::core::result::Result<::std::string::String, ::core::fmt::Error> {
                    #text
                }
                #method
            }
            impl #ig ::core::fmt::Debug for #name #tg #wc {
                fn fmt(&self, #formatter: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                    #debug
                }
            }
            #adapters
        },
        &fresh,
    ))
}

fn template_debug(formatter: &proc_macro2::Ident) -> TokenStream {
    let root = crate_root();
    quote!(#formatter.write_str(&#root::Redactable::redact_as_string(self)))
}
