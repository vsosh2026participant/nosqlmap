use darling::{FromDeriveInput, ast::Data};
use heck::{ToKebabCase as _, ToSnakeCase as _};
use proc_macro2::TokenStream;
use quote::{ToTokens, format_ident, quote};
use syn::{DeriveInput, Field, Ident, Type, TypePath, parse_quote};

pub fn exported_function_impl(
    input: DeriveInput,
) -> darling::Result<TokenStream> {
    let function = ExportedFunctionReceiver::from_derive_input(&input)?;

    function.validate()?;

    Ok(function.to_token_stream())
}

#[derive(FromDeriveInput)]
#[darling(supports(struct_tuple), attributes(exported_function))]
struct ExportedFunctionReceiver {
    ident: Ident,
    module: String,
    input: Option<TypePath>,
    output: Option<TypePath>,
    error: Option<TypePath>,
    data: Data<(), Field>,
}

struct ConstTokens<'a> {
    lib: &'a TokenStream,
    functions_lib: &'a TokenStream,
    module: &'a str,
    function: &'a Ident,
    input: &'a Type,
    output: &'a Type,
    error: &'a Type,
}

impl ToTokens for ExportedFunctionReceiver {
    fn to_tokens(&self, tokens: &mut TokenStream) {
        let lib = quote!(nosqlmap_module_api);
        let unit: Type = parse_quote!(());
        let never: Type = parse_quote!(#lib::Infallible);

        let consts = ConstTokens {
            lib: &lib,
            functions_lib: &quote!(#lib::functions),
            module: &self.module,
            function: &self.ident,
            input: &self.input.clone().map(Type::from).unwrap_or(unit.clone()),
            output: &self
                .output
                .clone()
                .map(Type::from)
                .unwrap_or(unit.clone()),
            error: &self.error.clone().map(Type::from).unwrap_or(never),
        };

        let impl_exported_function = self.impl_exported_function(&consts);
        let function_result_type = self.function_result_type(&consts);
        let function_handler_trait = self.function_handler_trait(&consts);

        let derive = quote! {
            #impl_exported_function

            #function_result_type

            #function_handler_trait
        };

        tokens.extend(derive);
    }
}

impl ExportedFunctionReceiver {
    fn validate(&self) -> darling::Result<()> {
        if let Some(struct_fields) = self.data.as_ref().take_struct() {
            let one_field_err = || {
                darling::Error::custom(
                    "Functon struct must have exactly one field",
                )
            };

            struct_fields
                .fields
                .first()
                .ok_or_else(one_field_err)?
                .ty
                .eq(&parse_quote!(u64))
                .then_some(())
                .ok_or(darling::Error::custom(
                    "Function struct's field type must be u64",
                ))?;

            struct_fields
                .fields
                .len()
                .eq(&1)
                .then_some(())
                .ok_or_else(one_field_err)?;
        }
        Ok(())
    }

    fn impl_exported_function(&self, consts: &ConstTokens) -> TokenStream {
        let lib = consts.lib;
        let functions_lib = consts.functions_lib;

        let function_struct = consts.function;

        let input = consts.input;
        let output = consts.output;
        let error = consts.error;
        let module = consts.module;

        let function = function_struct
            .to_string()
            .strip_suffix("Function")
            .unwrap_or(&consts.function.to_string())
            .to_kebab_case();

        quote! {
            impl #functions_lib::ExportedFunction for #function_struct {
                type Error = #error;
                type Input = #input;
                type Output = #output;

                const MODULE: #lib::Identifier = #lib::Identifier(#module);
                const NAME: #lib::Identifier = #lib::Identifier(#function);

                fn from_id(id: u64) -> Self {
                    Self(id)
                }

                fn id(&self) -> u64 {
                    self.0
                }
            }
        }
    }

    fn function_result_type_ident(consts: &ConstTokens) -> Ident {
        format_ident!("{}Result", consts.function)
    }

    fn function_result_type(&self, consts: &ConstTokens) -> TokenStream {
        let type_name = Self::function_result_type_ident(consts);
        let function = consts.function;
        let functions_lib = consts.functions_lib;

        quote! {
            pub type #type_name = Result<
                <#function as #functions_lib::ExportedFunction>::Output,
                <#function as #functions_lib::ExportedFunction>::Error,
            >;
        }
    }

    fn function_handler_trait(&self, consts: &ConstTokens) -> TokenStream {
        let function_struct = consts.function;
        let trait_name = format_ident!("{}Handler", function_struct);
        let functions_lib = consts.functions_lib;

        let function =
            format_ident!("{}", function_struct.to_string().to_snake_case());

        let result_name = Self::function_result_type_ident(consts);
        let lib = consts.lib;
        let exported_function =
            quote!(<#function_struct as #functions_lib::ExportedFunction>);
        let exported_function_value = quote!(<#exported_function::Input as #functions_lib::ExportedFunctionValue< #function_struct, >>);

        quote! {
            #[#lib::async_trait]
            pub trait #trait_name {
                async fn handle_call(
                    &mut self,
                    caller_id: #lib::Identifier,
                    args: #exported_function::Input,
                ) -> #result_name;

                async fn #function(
                    &mut self,
                    caller_id: #lib::Identifier,
                    args: #functions_lib::FunctionValue,
                ) -> #lib::Result {
                    #lib::ResultExt::serialize(
                        self.handle_call(
                            caller_id,
                            #exported_function_value::deserialize(
                                args
                            )
                        ).await
                    )
                }
            }
        }
    }
}
