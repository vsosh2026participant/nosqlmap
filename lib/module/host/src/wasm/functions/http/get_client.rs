use async_trait::async_trait;
use nosqlmap_module_api::{
    Identifier,
    functions::{
        ExportedFunction,
        http::{
            DropHttpClientFunction, ExecuteRequestFunction,
            GetHttpClientFunctionError, GetHttpClientFunctionHandler,
            GetHttpClientFunctionInput, GetHttpClientFunctionOutput,
            GetHttpClientFunctionResult, HttpClient,
        },
    },
};

use crate::wasm::state::WasmState;

#[async_trait]
impl GetHttpClientFunctionHandler for WasmState {
    async fn handle_call(
        &mut self,
        caller_id: Identifier,
        GetHttpClientFunctionInput {}: GetHttpClientFunctionInput,
    ) -> GetHttpClientFunctionResult {
        let user_agent = self.user_agent.clone();
        let client_id = self
            .http_clients
            .register_client_for_module(caller_id, user_agent)
            .await
            .map_err(|_| GetHttpClientFunctionError::FailedToBuild)?;

        let functions = self.host.functions.read().await;

        let execute_fn_id = functions
            .find_id(&(
                Self::BUILTIN_FUNCTIONS_MODULE,
                ExecuteRequestFunction::NAME,
            ))
            .expect("ExecuteRequestFunction should be registered as builtin");

        let drop_fn_id = functions
            .find_id(&(
                Self::BUILTIN_FUNCTIONS_MODULE,
                DropHttpClientFunction::NAME,
            ))
            .expect("DropHttpClientFunction should be registered as builtin");

        Ok(GetHttpClientFunctionOutput {
            client: HttpClient {
                __id: client_id,
                __execute_fn_id: execute_fn_id,
                __drop_fn_id: drop_fn_id,
            },
        })
    }
}
