use async_trait::async_trait;
use nosqlmap_module_api::{
    Identifier,
    functions::io::{
        PrintFunctionHandler, PrintFunctionInput, PrintFunctionResult,
    },
};

use crate::wasm::state::WasmState;

#[async_trait]
impl PrintFunctionHandler for WasmState {
    async fn handle_call(
        &mut self,
        _caller_id: Identifier,
        PrintFunctionInput {
            text,
        }: PrintFunctionInput,
    ) -> PrintFunctionResult {
        print!("{text}");

        Ok(())
    }
}
