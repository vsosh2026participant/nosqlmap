use anyhow::Context;
use nosqlmap_module::Module as _;
use wasmtime::component::bindgen;

use crate::{logger, wasm::state::WasmState};

bindgen!({
    path: "../api/wit",
    imports: { default: async | trappable },
    exports: { default: async },
});

impl ModuleImports for WasmState {
    async fn request_function(
        &mut self,
        module_id: String,
        function_name: String,
    ) -> wasmtime::Result<Result<u64, RequestFunctionError>> {
        if function_name.starts_with("__") {
            return Ok(Err(RequestFunctionError::Forbidden));
        }

        let module_id = module_id.into();
        let function_name = function_name.into();

        logger::log_function_request(
            self.manifest.metadata.id,
            module_id,
            function_name,
        );

        if module_id != Self::BUILTIN_FUNCTIONS_MODULE
            && self.host.active_module(module_id).await.is_none()
        {
            return Ok(Err(RequestFunctionError::NotFound));
        }

        Ok(self
            .host
            .functions
            .read()
            .await
            .find_id(&(module_id, function_name))
            .ok_or(RequestFunctionError::NotFound))
    }

    async fn call_function(
        &mut self,
        function_id: u64,
        args: Vec<u8>,
    ) -> wasmtime::Result<Result<Vec<u8>, Vec<u8>>> {
        let caller_id = self.manifest.metadata.id;

        let (module_id, function_name) = self
            .host
            .functions
            .read()
            .await
            .find_ref(&function_id)
            .context(format!(
                "while trying to find function with id {function_id}"
            ))?;

        if module_id == Self::BUILTIN_FUNCTIONS_MODULE {
            return Ok(self
                .call_builtin_function(
                    caller_id,
                    function_name.into(),
                    args.into(),
                )
                .await);
        }

        self.host
            .active_module(module_id)
            .await
            .context(format!(
                "while trying to find module with id {module_id}"
            ))?
            .function_call(caller_id, function_name, args)
            .await
    }

    async fn execute_injection(
        &mut self,
        provider: String,
        handle: u64,
        payload: Vec<u8>,
    ) -> wasmtime::Result<Result<Vec<u8>, Vec<u8>>> {
        let caller_id = self.manifest.metadata.id;
        let provider_id = nosqlmap_module_api::Identifier::from(provider);

        let args =
            nosqlmap_module_api::rmp_serde::to_vec(&(handle, payload)).unwrap();

        self.host
            .active_module(provider_id)
            .await
            .context(format!(
                "while trying to find provider module with id {provider_id}"
            ))?
            .function_call(
                caller_id,
                nosqlmap_module_api::Identifier::from(
                    nosqlmap_module_api::discovery::INJECTION_FUNCTION_NAME,
                ),
                args,
            )
            .await
    }
}
