use wit::*;

mod nosqlmap_module_api {
    pub use nosqlmap_module::{
        Result, ResultExt, async_trait,
        manifest::Identifier,
    };
    pub use nosqlmap_module_api_proc_macros::*;
    pub use rmp_serde;

    pub use crate::{
        discovery::*,
        functions,
        infallible::Infallible,
        module_mod::{Module, register_module},
    };
}

#[doc(hidden)]
pub use const_manifest::{
    const_manifest_len, encode_const_manifest,
};
#[doc(hidden)]
pub use manifest_bytes::{
    MANIFEST_HEADER, ManifestPart, encode_manifest,
    manifest_len,
};
#[doc(hidden)]
pub use module_mod::{
    MODULE_PACKAGE_PREFIX, module_id_bytes,
};
pub use nosqlmap_module_api::*;

use crate::{functions::Function, module_mod::module};

mod const_manifest;
pub mod discovery;
pub mod functions;
mod infallible;
pub mod manifest;
mod manifest_bytes;
mod module_mod;
pub mod report;
pub mod wit_helpers;

pub const API_VERSION: &str = env!("CARGO_PKG_VERSION");

#[macro_export]
macro_rules! operation {
    ($name:ident, $version:ident $(,)?) => {
        pub const $name: $crate::Identifier =
            $crate::Identifier($crate::__operation_name!(
                $name, $version
            ));
    };
}

#[cfg(target_arch = "wasm32")]
#[unsafe(link_section = "nosqlmap:api-version")]
#[doc(hidden)]
pub static NOSQLMAP_API_VERSION: [u8; 6] = *include_bytes!(
    concat!(env!("OUT_DIR"), "/version_bytes")
);

mod wit {
    wit_bindgen::generate!({
        skip: ["init-module"],
        path: "./wit",
        async: [
            "request-function",
            "call-function",
            "execute-injection",
        ],
    });
}

wit::export!(Component);

struct Component;

impl wit::Guest for Component {
    fn function_call(
        caller_id: String,
        function_name: String,
        args: Vec<u8>,
    ) -> Result {
        wit_bindgen::block_on(async move {
            match function_name.as_str() {
                crate::discovery::INJECTION_FUNCTION_NAME => {
                    let (handle, payload): (u64, Vec<u8>) =
                        rmp_serde::from_slice(&args).unwrap();
                    module().handle_injection(handle, payload).await
                },
                _ => {
                    module()
                        .handle_function_call(
                            caller_id.into(),
                            Function {
                                name: function_name.into(),
                            },
                            args.into(),
                        )
                        .await
                },
            }
        })
    }

    fn discover(
        input: Vec<u8>,
    ) -> std::result::Result<Vec<u8>, Vec<u8>> {
        wit_bindgen::block_on(async move {
            let discovery_input =
                rmp_serde::from_slice(&input).expect(
                    "Failed to deserialize discovery input",
                );
            module().handle_discovery(discovery_input).await
        })
    }

    fn explore(
        target: Vec<u8>,
    ) -> std::result::Result<Vec<u8>, Vec<u8>> {
        wit_bindgen::block_on(async move {
            let entry_point =
                rmp_serde::from_slice(&target).expect(
                    "Failed to deserialize exploration \
                     input",
                );
            module().handle_exploration(entry_point).await
        })
    }

    fn generate_repro(
        handle: u64,
        payload: Vec<u8>,
    ) -> std::result::Result<String, Vec<u8>> {
        wit_bindgen::block_on(async move {
            module()
                .handle_generate_repro(handle, payload)
                .await
        })
    }
}
