//! Template selection is independent of the structured projection.
mod codegen;
mod model;
mod template;

use crate::fresh_ident::FreshIdentAllocator;
use proc_macro2::TokenStream;
use syn::{Data, DeriveInput, Result};

pub(crate) fn expand(input: &DeriveInput, fresh: &mut FreshIdentAllocator) -> Result<TokenStream> {
    match &input.data {
        Data::Struct(body) => {
            codegen::derive_struct_display(&input.ident, body, &input.attrs, fresh)
        }
        Data::Enum(body) => codegen::derive_enum_display(&input.ident, body, fresh),
        Data::Union(_) => Err(syn::Error::new_spanned(
            &input.ident,
            "unions are unsupported",
        )),
    }
}
