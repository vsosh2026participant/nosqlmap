use nosqlmap_module::{async_trait, manifest::Identifier};

use crate::{
    Result,
    discovery::{DiscoveryInput, EntryPoint},
    functions::{Function, FunctionValue},
};

#[async_trait]
pub trait Module: Send + Sync {
    async fn new() -> Self
    where
        Self: Sized;

    async fn handle_function_call(
        &mut self,
        _caller_id: Identifier,
        _function: Function,
        _args: FunctionValue,
    ) -> Result {
        Err(rmp_serde::to_vec("Not implemented").unwrap())
    }

    async fn handle_discovery(
        &mut self,
        _input: DiscoveryInput,
    ) -> Result {
        Err(rmp_serde::to_vec(
            "This module does not support discovery phase",
        )
        .unwrap())
    }

    async fn handle_exploration(
        &mut self,
        _target: EntryPoint,
    ) -> Result {
        Err(rmp_serde::to_vec(
            "This module does not support exploration \
             phase",
        )
        .unwrap())
    }

    async fn handle_injection(
        &mut self,
        _handle: u64,
        _payload: Vec<u8>,
    ) -> Result {
        Err(rmp_serde::to_vec("Not implemented").unwrap())
    }

    async fn handle_generate_repro(
        &mut self,
        _handle: u64,
        _payload: Vec<u8>,
    ) -> std::result::Result<String, Vec<u8>> {
        Err(rmp_serde::to_vec(
            "Reproduction not supported by this module",
        )
        .unwrap())
    }
}

#[doc(hidden)]
pub const MODULE_PACKAGE_PREFIX: &str = "nosqlmap-module-";

#[doc(hidden)]
pub const fn module_id_bytes<const N: usize>(
    package: &str,
) -> [u8; N] {
    let Some((prefix, name)) = package
        .as_bytes()
        .split_first_chunk::<{ MODULE_PACKAGE_PREFIX.len() }>()
    else {
        panic!("module package must be named nosqlmap-module-<name>");
    };
    assert!(
        matches!(prefix, b"nosqlmap-module-"),
        "module package must be named \
         nosqlmap-module-<name>"
    );
    assert!(name.len() == N, "invalid module ID length");
    let mut id = [0; N];
    let mut index = 0;
    while index < N {
        let byte = name[index];
        assert!(
            byte != b'_',
            "module package name must use kebab-case"
        );
        id[index] = if byte == b'-' { b'_' } else { byte };
        index += 1;
    }
    let Ok(value) = core::str::from_utf8(&id) else {
        panic!(
            "module package name must use ASCII kebab-case"
        );
    };
    assert!(
        nosqlmap_module::manifest::is_module_id(value),
        "module package must derive a valid snake_case \
         module ID"
    );
    id
}

#[macro_export]
macro_rules! register_module {
    ($module_type:ty, manifest = $manifest:ident { $($fields:tt)* } $(,)?) => {
        $crate::register_module!($module_type);
        const _: $crate::manifest::Manifest = $manifest { $($fields)* };
        #[cfg(target_arch = "wasm32")]
        const _: () = {
            const DECLARATION: &[$crate::ManifestPart] =
                $crate::__manifest_bytes!($manifest { $($fields)* });
            const PACKAGE: &str = env!("CARGO_PKG_NAME");
            const ID_LEN: usize = PACKAGE.len().saturating_sub($crate::MODULE_PACKAGE_PREFIX.len());
            const ID_BYTES: [u8; ID_LEN] = $crate::module_id_bytes(PACKAGE);
            const ID: &str = match core::str::from_utf8(&ID_BYTES) {
                Ok(id) => id,
                Err(_) => unreachable!(),
            };
            const HEADER: &[$crate::ManifestPart] = &[
                ($crate::MANIFEST_HEADER, None, None),
                (b"", Some(ID), None),
                (b"", Some(env!("CARGO_PKG_VERSION")), None),
                (b"", Some($crate::API_VERSION), None),
            ];
            const PARTS: &[&[$crate::ManifestPart]] = &[HEADER, DECLARATION];
            const LEN: usize = $crate::manifest_len(PARTS);
            #[used]
            #[unsafe(link_section = "nosqlmap:manifest")]
            static MANIFEST: [u8; LEN] = $crate::encode_manifest(PARTS);
        };
    };
    ($module_type:ty, $manifest:expr $(,)?) => {
        $crate::register_module!($module_type);
        const _: () = {
            const DECLARATION: $crate::manifest::Manifest = $manifest;
            #[cfg(target_arch = "wasm32")]
            const _: () = {
                const PACKAGE: &str = env!("CARGO_PKG_NAME");
                const ID_LEN: usize = PACKAGE.len().saturating_sub($crate::MODULE_PACKAGE_PREFIX.len());
                const ID_BYTES: [u8; ID_LEN] = $crate::module_id_bytes(PACKAGE);
                const ID: &str = match core::str::from_utf8(&ID_BYTES) {
                    Ok(id) => id,
                    Err(_) => unreachable!(),
                };
                const VERSION: &str = env!("CARGO_PKG_VERSION");
                const LEN: usize = $crate::const_manifest_len(ID, VERSION, &DECLARATION);
                #[used]
                #[unsafe(link_section = "nosqlmap:manifest")]
                static MANIFEST: [u8; LEN] = $crate::encode_const_manifest(ID, VERSION, &DECLARATION);
            };
        };
    };
    ($module_type:ty) => {
        #[unsafe(export_name = "init-module")]
        pub extern "C" fn __init_module() {
            nosqlmap_module_api::register_module(async move {
                Box::new(
                    <$module_type as nosqlmap_module_api::Module>::new().await,
                ) as Box<dyn nosqlmap_module_api::Module>
            });
        }
    };
}

#[doc(hidden)]
pub fn register_module(
    build_module: impl core::future::Future<
        Output = Box<dyn Module>,
    > + 'static,
) {
    wit_bindgen::block_on(async move {
        unsafe {
            *std::ptr::addr_of_mut!(MODULE) =
                Some(build_module.await)
        }
    });
}

pub(crate) fn module() -> &'static mut dyn Module {
    unsafe {
        (*std::ptr::addr_of_mut!(MODULE))
            .as_deref_mut()
            .unwrap()
    }
}

static mut MODULE: Option<Box<dyn Module>> = None;
