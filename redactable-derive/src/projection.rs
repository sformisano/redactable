//! Generate the borrowed field walk. The method bodies use exactly the
//! caller's bounds, so undeclared fields fail at the definition.
use crate::{
    crate_paths::crate_root,
    fresh_ident::FreshIdentAllocator,
    strategy::{Strategy, parse_field_strategy, reject_variant_sensitivity_attrs},
};
use proc_macro2::{Ident, TokenStream as Tokens};
use quote::{format_ident, quote, quote_spanned};
use syn::{Data, DeriveInput, Fields, spanned::Spanned};

fn check_serde(attrs: &[syn::Attribute], owner: bool) -> syn::Result<bool> {
    let mut transparent = false;
    for a in attrs.iter().filter(|a| a.path().is_ident("serde")) {
        let args = a.parse_args_with(
            syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
        )?;
        for arg in args {
            if owner && arg.path().is_ident("transparent") {
                arg.require_path_only()?;
                transparent = true;
                continue;
            }
            if ![
                "try_from",
                "from",
                "crate",
                "deny_unknown_fields",
                "default",
                "alias",
                "skip_deserializing",
                "deserialize_with",
                "borrow",
                "expecting",
            ]
            .iter()
            .any(|name| arg.path().is_ident(name))
            {
                return Err(syn::Error::new_spanned(
                    arg,
                    "use a separate diagnostic view for this Serde directive",
                ));
            }
        }
    }
    Ok(transparent)
}

fn check_transparency(input: &DeriveInput) -> syn::Result<bool> {
    let transparent = check_serde(&input.attrs, true)?;
    if transparent && !matches!(&input.data, Data::Struct(body) if body.fields.len() == 1) {
        return Err(syn::Error::new_spanned(
            &input.ident,
            "transparency requires one field",
        ));
    }
    Ok(transparent)
}

pub(crate) struct Projection {
    pub(crate) snapshot: Tokens,
    pub(crate) field_text: Option<Tokens>,
    pub(crate) methods: Tokens,
}

pub(crate) fn expand(
    input: &DeriveInput,
    fresh: &mut FreshIdentAllocator,
) -> syn::Result<Projection> {
    let root = crate_root();
    let ser = fresh.fresh("__RedactableSerializer");
    let serializer = fresh.fresh("__redactable_serializer");
    let mode = fresh.fresh("__redactable_mode");
    let walk = Walk {
        serializer: &serializer,
        mode: &mode,
    };
    let transparent = check_transparency(input)?;
    let owner = &input.ident;
    let mut arms = vec![];
    let mut field_text = None;
    let mut snapshot = quote!(#root::__private::projection::snapshot(self));
    let mut json = quote!(#root::__private::projection::json(self));
    let mut body = None;
    match &input.data {
        Data::Struct(fields) => {
            if transparent || matches!(&fields.fields, Fields::Unnamed(f) if f.unnamed.len() == 1) {
                let field = fields.fields.iter().next().expect("single field");
                check_serde(&field.attrs, false)?;
                let member = field
                    .ident
                    .as_ref()
                    .map_or_else(|| quote!(0), |id| quote!(#id));
                let ty = &field.ty;
                let strategy = parse_field_strategy(&field.attrs)?;
                let field_span = match &strategy {
                    Strategy::Policy(policy) => policy.span(),
                    _ => ty.span(),
                };
                // Give each channel's bound check the same source location so rustc
                // reports one error at the field instead of one per generated method.
                let span = proc_macro2::Span::call_site().located_at(field_span);
                let root = crate_path_at(&root, span);
                let selected = match strategy {
                    Strategy::WalkDefault => {
                        Some((quote!(#ty), quote_spanned!(span=> &self.#member)))
                    }
                    Strategy::Policy(policy) => {
                        let ty = quote_spanned!(span=> #root::__private::projection::Field::<#policy, #ty>);
                        let value = quote_spanned!(span=> &#ty::new(
                            &self.#member, #root::__private::projection::Mode::Diagnostic
                        ));
                        Some((ty, value))
                    }
                    Strategy::NotSensitive => None,
                };
                if let Some((ty, value)) = selected {
                    snapshot =
                        quote_spanned!(span=> <#ty as #root::Redactable>::to_redacted(#value));
                    field_text = Some(
                        quote_spanned!(span=> <#ty as #root::Redactable>::__redactable_text(#value)),
                    );
                    json =
                        quote_spanned!(span=> <#ty as #root::Redactable>::redact_as_json(#value));
                    body = Some(
                        quote_spanned!(span=> <#ty as #root::Redactable>::__serialize_redacted(
                            #value, #serializer, #mode
                        )),
                    );
                }
            }
            if body.is_none() {
                arms.push(walk.arm(fresh, owner, None, &fields.fields, transparent)?);
            }
        }
        Data::Enum(data) => {
            for (index, v) in (0u32..).zip(&data.variants) {
                check_serde(&v.attrs, false)?;
                reject_variant_sensitivity_attrs(&v.attrs)?;
                arms.push(walk.arm(fresh, owner, Some((&v.ident, index)), &v.fields, false)?);
            }
        }
        Data::Union(_) => return Err(syn::Error::new_spanned(owner, "unions unsupported")),
    }
    let body = body.unwrap_or_else(|| {
        if arms.is_empty() {
            quote!(match *self {})
        } else {
            quote!(match self {#(#arms),*})
        }
    });
    let methods = quote! {
        fn redact_as_json(&self) -> #root::__private::Value {
            #json
        }

        fn __serialize_redacted<#ser: #root::__private::serde::Serializer>(
            &self, #serializer: #ser, #mode: #root::__private::projection::Mode
        ) -> ::core::result::Result<#ser::Ok, #ser::Error> where Self: ::core::marker::Sized {
            #body
        }
    };
    Ok(Projection {
        snapshot,
        field_text,
        methods,
    })
}

fn crate_path_at(root: &Tokens, span: proc_macro2::Span) -> Tokens {
    root.clone()
        .into_iter()
        .map(|mut token| {
            token.set_span(span);
            token
        })
        .collect()
}

struct Walk<'a> {
    serializer: &'a Ident,
    mode: &'a Ident,
}

impl Walk<'_> {
    fn arm(
        &self,
        fresh: &mut FreshIdentAllocator,
        owner: &Ident,
        variant: Option<(&Ident, u32)>,
        fields: &Fields,
        transparent: bool,
    ) -> syn::Result<Tokens> {
        let root = crate_root();
        let Self { serializer, mode } = self;
        let out = fresh.fresh("__redactable_out");
        let name = owner.to_string();
        let mut pattern = vec![];
        let mut expr = vec![];
        let mut writes = vec![];
        for (i, field) in fields.iter().enumerate() {
            check_serde(&field.attrs, false)?;
            let local = fresh.fresh(&format!("__redactable_field_{i}"));
            let ty = &field.ty;
            if let Some(key) = &field.ident {
                pattern.push(quote!(#key: #local));
            } else {
                pattern.push(quote!(#local));
            }
            let selected = match parse_field_strategy(&field.attrs)? {
                Strategy::WalkDefault => {
                    quote_spanned!(field.span()=> #root::__private::projection::Child::<#ty>(#local, #mode))
                }
                Strategy::NotSensitive => {
                    quote_spanned!(field.span()=> #root::__private::projection::Public::<#ty>(#local))
                }
                Strategy::Policy(policy) => {
                    quote_spanned!(field.span()=> #root::__private::projection::Field::<#policy,#ty>::new(#local, #mode))
                }
            };
            let label = field.ident.as_ref().map(|key| {
                let name = key.to_string().trim_start_matches("r#").to_string();
                quote!(#name,)
            });
            let selected = quote_spanned!(field.span()=>{ #selected });
            writes.push(quote_spanned!(field.span()=> #out.serialize_field(#label &#selected)?;));
            expr.push(selected);
        }
        let count = expr.len();
        let mutable = (!writes.is_empty()).then(|| quote!(mut));
        let (path, extra) = if let Some((v, index)) = variant {
            let tag = v.to_string().trim_start_matches("r#").to_string();
            (quote!(Self::#v), quote!(#index,#tag,))
        } else {
            (quote!(Self), quote!())
        };
        let method = |plain: &str, tagged: &str| {
            format_ident!("{}", if variant.is_some() { tagged } else { plain })
        };
        let (pat, body) = match fields {
            Fields::Unit => {
                let m = method("serialize_unit_struct", "serialize_unit_variant");
                (quote!(), quote!(#serializer.#m(#name, #extra)))
            }
            Fields::Named(_) if transparent => {
                let span = fields.iter().next().expect("single field").ty.span();
                (
                    quote!({#(#pattern),*}),
                    quote_spanned!(span=> #root::__private::serde::Serialize::serialize(&#(#expr)*, #serializer)),
                )
            }
            Fields::Named(_) => {
                let m = method("serialize_struct", "serialize_struct_variant");
                let tr = method("SerializeStruct", "SerializeStructVariant");
                (
                    quote!({#(#pattern),*}),
                    quote!({
                        use #root::__private::serde::ser::#tr as _;
                        let #mutable #out = #serializer.#m(#name, #extra #count)?;
                        #(#writes)*
                        #out.end()
                    }),
                )
            }
            Fields::Unnamed(_) if count == 1 => {
                let m = method("serialize_newtype_struct", "serialize_newtype_variant");
                (quote!((#(#pattern),*)), {
                    let span = fields.iter().next().expect("single field").span();
                    let mut method = m;
                    method.set_span(span);
                    quote_spanned!(span=>#serializer.#method(#name, #extra &#(#expr)*))
                })
            }
            Fields::Unnamed(_) => {
                let m = method("serialize_tuple_struct", "serialize_tuple_variant");
                let tr = method("SerializeTupleStruct", "SerializeTupleVariant");
                (
                    quote!((#(#pattern),*)),
                    quote!({
                        use #root::__private::serde::ser::#tr as _;
                        let #mutable #out = #serializer.#m(#name, #extra #count)?;
                        #(#writes)*
                        #out.end()
                    }),
                )
            }
        };
        Ok(quote!(#path #pat => #body))
    }
}
