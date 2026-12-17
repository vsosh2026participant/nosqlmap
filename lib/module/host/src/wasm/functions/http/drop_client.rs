use async_trait::async_trait;
use nosqlmap_module_api::{
    Identifier,
    functions::http::{
        DropHttpClientFunctionHandler, DropHttpClientFunctionInput,
        DropHttpClientFunctionResult,
    },
};

use crate::wasm::state::WasmState;

#[async_trait]
impl DropHttpClientFunctionHandler for WasmState {
    async fn handle_call(
        &mut self,
        caller_id: Identifier,
        DropHttpClientFunctionInput {
            __client_id,
        }: DropHttpClientFunctionInput,
    ) -> DropHttpClientFunctionResult {
        self.http_clients.remove(caller_id, __client_id).await;
        Ok(())
    }
}
