use std::ops::Deref;

use darling::{FromDeriveInput, ast::Data};
use proc_macro2::TokenStream;
use quote::{ToTokens, quote};
use syn::{DeriveInput, Field, Ident};

pub fn requestable_impl(input: DeriveInput) -> darling::Result<TokenStream> {
    let receiver = RequestableReceiver::from_derive_input(&input)?;

    receiver.validate()?;

    Ok(receiver.to_token_stream())
}

#[derive(FromDeriveInput)]
#[darling(supports(struct_named))]
struct RequestableReceiver {
    ident: Ident,
    data: Data<(), Field>,
}

struct ConstTokens<'a> {
    functions_lib: &'a TokenStream,
    container: &'a Ident,
    fields: &'a [Field],
}

impl ToTokens for RequestableReceiver {
    fn to_tokens(&self, tokens: &mut TokenStream) {
        let fields: Vec<_> = self
            .data
            .as_ref()
            .take_struct()
            .unwrap()
            .fields
            .iter()
            .map(Deref::deref)
            .cloned()
            .collect();

        let consts = ConstTokens {
            functions_lib: &quote!(nosqlmap_module_api::functions),
            container: &self.ident,
            fields: &fields,
        };

        let impl_requestable = self.impl_requestable(&consts);

        let derive = quote! {
            #impl_requestable
        };

        tokens.extend(derive);
    }
}

impl RequestableReceiver {
    fn validate(&self) -> darling::Result<()> {
        Ok(())
    }

    fn impl_requestable(&self, consts: &ConstTokens) -> TokenStream {
        let functions_lib = consts.functions_lib;
        let container = consts.container;

        let fields = consts.fields.iter().map(|field| {
            let field_name = field.ident.as_ref().unwrap();
            let field_type = &field.ty;

            quote! {
                #field_name: <#field_type as #functions_lib::Requestable>::request().await
            }
        });

        quote! {
            #[nosqlmap_module_api::async_trait]
            impl #functions_lib::Requestable for #container {
                async fn request() -> Self {
                    Self {
                        #(#fields,)*
                    }
                }
            }
        }
    }
}
