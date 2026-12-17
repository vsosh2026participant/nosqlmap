use nosqlmap_module_api_proc_macros::{
    ExportedFunction, ExportedFunctionValue,
};
use serde::{Deserialize, Serialize};

use crate::nosqlmap_module_api;

#[derive(Serialize, Deserialize, ExportedFunctionValue)]
#[exported_value(for_function = PrintFunction)]
pub struct PrintFunctionInput {
    pub text: String,
}

#[derive(ExportedFunction)]
#[exported_function(
    module = "nosqlmap",
    input = PrintFunctionInput
)]
pub struct PrintFunction(u64);

impl Default for PrintFunction {
    fn default() -> Self {
        wit_bindgen::block_on(async {
            <Self as crate::functions::Requestable>::request().await
        })
    }
}
