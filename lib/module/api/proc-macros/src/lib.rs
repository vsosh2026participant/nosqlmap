use proc_macro::TokenStream;
use syn::{DeriveInput, parse_macro_input};

use crate::{
    exported_function::exported_function_impl,
    exported_function_value::exported_function_value_impl,
    requestable::requestable_impl,
};

mod exported_function;
mod exported_function_value;
mod manifest;
mod requestable;

#[proc_macro]
pub fn protocol(input: TokenStream) -> TokenStream {
    let (name, revision) = parse_macro_input!(input with versioned_name);
    let constant =
        quote::format_ident!("{}_PROTOCOL", name.to_ascii_uppercase());
    quote::quote!(pub const #constant: (&'static str, u8) = (#name, #revision);)
        .into()
}

#[doc(hidden)]
#[proc_macro]
pub fn __operation_name(input: TokenStream) -> TokenStream {
    let (name, revision) = parse_macro_input!(input with versioned_name);
    let export = format!("{name}_v{revision}");
    quote::quote!(#export).into()
}

fn versioned_name(
    input: syn::parse::ParseStream<'_>,
) -> syn::Result<(String, u8)> {
    use syn::{Ident, Token, ext::IdentExt as _};

    let name = input.parse::<Ident>()?;
    input.parse::<Token![,]>()?;
    let version = input.parse::<Ident>()?;
    input.parse::<Option<Token![,]>>()?;
    let spelling = version.to_string();
    let Some(revision) = spelling
        .strip_prefix('v')
        .filter(|digits| digits.bytes().all(|digit| digit.is_ascii_digit()))
        .and_then(|digits| digits.parse::<u8>().ok())
    else {
        return Err(syn::Error::new(
            version.span(),
            "expected v followed by a decimal u8, such as v1",
        ));
    };
    Ok((name.unraw().to_string().to_ascii_lowercase(), revision))
}

#[doc(hidden)]
#[proc_macro]
pub fn __manifest_bytes(input: TokenStream) -> TokenStream {
    match manifest::expand(parse_macro_input!(input as syn::ExprStruct)) {
        Ok(output) => output.into(),
        Err(error) => error.to_compile_error().into(),
    }
}

#[proc_macro_derive(ExportedFunctionValue, attributes(exported_value))]
pub fn derive_exported_function_value(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);

    match exported_function_value_impl(input) {
        Ok(output) => output.into(),
        Err(err) => err.write_errors().into(),
    }
}

#[proc_macro_derive(ExportedFunction, attributes(exported_function))]
pub fn derive_exported_function(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);

    match exported_function_impl(input) {
        Ok(output) => output.into(),
        Err(err) => err.write_errors().into(),
    }
}

#[proc_macro_derive(Requestable)]
pub fn derive_requestable(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);

    match requestable_impl(input) {
        Ok(output) => output.into(),
        Err(err) => err.write_errors().into(),
    }
}
