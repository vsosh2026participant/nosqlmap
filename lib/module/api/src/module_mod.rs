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

    async fn handle_discovery(&mut self, _input: DiscoveryInput) -> Result {
        Err(
            rmp_serde::to_vec("This module does not support discovery phase")
                .unwrap(),
        )
    }

    async fn handle_exploration(&mut self, _target: EntryPoint) -> Result {
        Err(
            rmp_serde::to_vec("This module does not support exploration phase")
                .unwrap(),
        )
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
        Err(
            rmp_serde::to_vec("Reproduction not supported by this module")
                .unwrap(),
        )
    }
}

#[macro_export]
macro_rules! register_module {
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
    build_module: impl core::future::Future<Output = Box<dyn Module>> + 'static,
) {
    wit_bindgen::block_on(async move {
        unsafe { *std::ptr::addr_of_mut!(MODULE) = Some(build_module.await) }
    });
}

pub(crate) fn module() -> &'static mut dyn Module {
    unsafe { (*std::ptr::addr_of_mut!(MODULE)).as_deref_mut().unwrap() }
}

static mut MODULE: Option<Box<dyn Module>> = None;
