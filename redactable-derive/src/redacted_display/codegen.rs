use std::collections::BTreeMap;
use syn::Error;

use proc_macro2::{Ident, TokenStream};
use quote::{quote, quote_spanned};
use syn::{Attribute, DataEnum, DataStruct, Fields, LitStr, Result};

use crate::{
    crate_paths::crate_root,
    fresh_ident::{FreshIdentAllocator, canonical_name},
    strategy::{Strategy, reject_variant_sensitivity_attrs},
};

use super::{
    model::{FieldInfo, PlaceholderKey, build_fields_from_syn},
    template::{parse_placeholders, template_from_attrs, validate_positional_placeholders},
};

pub(super) fn derive_struct_display(
    name: &Ident,
    data: &DataStruct,
    attrs: &[Attribute],
    fresh: &mut FreshIdentAllocator,
    projected_field_text: Option<&TokenStream>,
) -> Result<TokenStream> {
    let template = template_from_attrs(attrs, name.span())?;
    let fields = build_fields_from_syn(&data.fields, fresh)?;
    let format_prelude = build_format_args(&template, &fields, projected_field_text)?;
    let pattern = match data.fields {
        Fields::Named(_) => {
            let patterns = fields.iter().map(|field| {
                let ident = &field.ident;
                let binding = &field.binding;
                quote! { #ident: #binding }
            });
            quote! { Self { #(#patterns),* } }
        }
        Fields::Unnamed(_) => {
            let bindings = fields.iter().map(|field| &field.binding);
            quote! { Self ( #(#bindings),* ) }
        }
        Fields::Unit => quote! { Self },
    };
    let body = quote! {
        #[allow(unused_variables, unused_assignments)]
        match self {
            #pattern => {
                #format_prelude
            }
        }
    };
    Ok(body)
}

pub(super) fn derive_enum_display(
    name: &Ident,
    data: &DataEnum,
    fresh: &mut FreshIdentAllocator,
) -> Result<TokenStream> {
    let mut arms = Vec::new();

    for variant in &data.variants {
        reject_variant_sensitivity_attrs(&variant.attrs)?;
        let template = template_from_attrs(&variant.attrs, variant.ident.span())?;
        let fields = build_fields_from_syn(&variant.fields, fresh)?;
        let format_prelude = build_format_args(&template, &fields, None)?;
        let variant_ident = &variant.ident;
        let pattern = match &variant.fields {
            Fields::Named(_) => {
                let patterns = fields.iter().map(|field| {
                    let ident = &field.ident;
                    let binding = &field.binding;
                    quote! { #ident: #binding }
                });
                quote! { #name::#variant_ident { #(#patterns),* } }
            }
            Fields::Unnamed(_) => {
                let bindings = fields.iter().map(|field| &field.binding);
                quote! { #name::#variant_ident ( #(#bindings),* ) }
            }
            Fields::Unit => quote! { #name::#variant_ident },
        };
        arms.push(quote! {
            #pattern => {
                #format_prelude
            }
        });
    }

    let body = if arms.is_empty() {
        quote! {
            #[allow(unused_variables, unused_assignments)]
            match *self {}
        }
    } else {
        quote! {
            #[allow(unused_variables, unused_assignments)]
            match self {
                #(#arms),*
            }
        }
    };

    Ok(body)
}

fn build_format_args(
    template: &LitStr,
    fields: &[FieldInfo<'_>],
    projected_field_text: Option<&TokenStream>,
) -> Result<TokenStream> {
    let placeholders = parse_placeholders(template)?;
    validate_positional_placeholders(&placeholders)?;
    let mut named_args = BTreeMap::new();
    let mut positional_args = Vec::new();
    let mut selected_fields = BTreeMap::new();

    for placeholder in placeholders {
        let field = match placeholder.key {
            PlaceholderKey::Named(name) => {
                let key = canonical_name(&name);
                let (field, ident) = fields
                    .iter()
                    .find_map(|field| {
                        let ident = field.ident.as_ref()?;
                        (canonical_name(ident) == key).then_some((field, ident))
                    })
                    .ok_or_else(|| {
                        Error::new(
                            placeholder.span,
                            format!("unknown field `{name}` in format string"),
                        )
                    })?;
                let binding = &field.binding;
                named_args.insert(key, quote!(#ident = #binding));
                field
            }
            PlaceholderKey::Index(index) => {
                let field = fields.get(index).ok_or_else(|| {
                    Error::new(
                        placeholder.span,
                        format!("unknown positional field index {index} in format string"),
                    )
                })?;
                if positional_args.len() <= index {
                    positional_args.resize(index + 1, None);
                }
                positional_args[index] = Some(&field.binding);
                field
            }
        };
        selected_fields.insert(field.binding.to_string(), field);
    }

    let prelude_bindings = selected_fields.into_values().map(|field| {
        let binding = &field.binding;
        let expr = projected_field_text
            .map_or_else(|| redacted_expr_for_field(field), |text| quote!(#text?));
        quote!(let #binding = #expr;)
    });
    let positional_idents: Vec<_> = positional_args.into_iter().flatten().collect();
    let named_pairs: Vec<_> = named_args.into_values().collect();

    let format_args = match (positional_idents.is_empty(), named_pairs.is_empty()) {
        (true, true) => quote! { ::core::format_args!(#template) },
        (false, true) => quote! { ::core::format_args!(#template, #(#positional_idents),*) },
        (true, false) => quote! { ::core::format_args!(#template, #(#named_pairs),*) },
        (false, false) => {
            quote! { ::core::format_args!(#template, #(#positional_idents),*, #(#named_pairs),*) }
        }
    };

    let root = crate_root();
    Ok(quote! {
        #(#prelude_bindings)*
        #root::__private::format_text(#format_args)
    })
}

fn redacted_expr_for_field(field: &FieldInfo<'_>) -> TokenStream {
    let ident = &field.binding;
    let span = field.span;
    let crate_root = crate_root();
    let ty = field.ty;
    match &field.strategy {
        Strategy::WalkDefault => {
            quote_spanned! {span=> <#ty as #crate_root::Redactable>::__redactable_text(#ident)?}
        }
        Strategy::NotSensitive => quote_spanned! {span=> #ident},
        Strategy::Policy(policy) => {
            quote_spanned! {span=> <#policy as #crate_root::RedactionPolicy<#ty>>::redact(#ident)}
        }
    }
}
