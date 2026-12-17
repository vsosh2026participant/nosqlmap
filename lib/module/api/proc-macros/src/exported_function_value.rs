use darling::FromDeriveInput;
use proc_macro2::TokenStream;
use quote::{ToTokens, quote};
use syn::{DeriveInput, Ident};

pub fn exported_function_value_impl(
    input: DeriveInput,
) -> darling::Result<TokenStream> {
    let function_value =
        ExportedFunctionValueReceiver::from_derive_input(&input)?;

    Ok(function_value.to_token_stream())
}

#[derive(FromDeriveInput)]
#[darling(supports(struct_named, enum_any), attributes(exported_value))]
struct ExportedFunctionValueReceiver {
    ident: Ident,
    for_function: Ident,
}

struct ConstTokens<'a> {
    function: &'a Ident,
    arg: &'a Ident,
}

impl ToTokens for ExportedFunctionValueReceiver {
    fn to_tokens(&self, tokens: &mut TokenStream) {
        let consts = ConstTokens {
            function: &self.for_function,
            arg: &self.ident,
        };

        let impl_exported_function_value =
            self.impl_exported_function_value(&consts);

        let derive = quote! {
            #impl_exported_function_value
        };

        tokens.extend(derive);
    }
}

impl ExportedFunctionValueReceiver {
    fn impl_exported_function_value(
        &self,
        consts: &ConstTokens,
    ) -> TokenStream {
        let function_struct = consts.function;
        let args_struct = consts.arg;

        quote! {
            impl nosqlmap_module_api::functions::ExportedFunctionValue<#function_struct>
                for #args_struct
            {
            }
        }
    }
}
