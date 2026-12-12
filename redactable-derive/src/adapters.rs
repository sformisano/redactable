//! Generate the markers and native integrations through runtime re-exports.
//! Runtime gates still apply when Cargo unifies derive features independently.
use crate::{crate_paths::crate_root, fresh_ident::FreshIdentAllocator};
use proc_macro2::{Ident, TokenStream};
use quote::quote;
use syn::Generics;

pub(crate) enum Native {
    Placeholder,
    Public,
    Text,
}

pub(crate) fn expand(
    fresh: &mut FreshIdentAllocator,
    generics: &Generics,
    name: &Ident,
    native: Native,
) -> TokenStream {
    let root = crate_root();
    let (ig, tg, wc) = generics.split_for_impl();
    let slog = if cfg!(feature = "slog") {
        let record = fresh.fresh("__redactable_record");
        let key = fresh.fresh("__redactable_key");
        let serializer = fresh.fresh("__redactable_serializer");
        let slog = quote!(#root::__private::slog);
        let body = match native {
            Native::Placeholder => {
                quote!(#slog::Value::serialize(&#root::__private::generated_redacted_json_placeholder(),#record,#key,#serializer))
            }
            Native::Public => {
                quote!(#root::slog::__slog_serialize_not_sensitive(self,#record,#key,#serializer))
            }
            Native::Text => {
                quote!(#serializer.emit_str(#key,&#root::Redactable::redact_as_string(self)))
            }
        };
        quote! {
            impl #ig #slog::Value for #name #tg #wc {
                fn serialize(
                    &self, #record: &#slog::Record<'_>, #key: #slog::Key,
                    #serializer: &mut dyn #slog::Serializer,
                ) -> #slog::Result { #body }
            }
            impl #ig #root::slog::SlogRedacted for #name #tg #wc {}
        }
    } else {
        quote! {}
    };
    let tracing = if cfg!(feature = "tracing") {
        quote!(impl #ig #root::tracing::TracingRedacted for #name #tg #wc {})
    } else {
        quote! {}
    };
    quote! {
        #root::__private::with_slog!{#slog}
        #root::__private::with_tracing!{#tracing}
    }
}
