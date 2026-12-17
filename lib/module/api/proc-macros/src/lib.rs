use proc_macro::TokenStream;
use syn::{DeriveInput, parse_macro_input};

use crate::{
    exported_function::exported_function_impl,
    exported_function_value::exported_function_value_impl,
    requestable::requestable_impl,
};

mod exported_function;
mod exported_function_value;
mod requestable;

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
