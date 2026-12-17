use nosqlmap_module_api_proc_macros::{
    ExportedFunction, ExportedFunctionValue,
};
use serde::{Deserialize, Serialize};

use crate::nosqlmap_module_api::{self, Identifier};

#[derive(Debug, Clone, Serialize, Deserialize, ExportedFunctionValue)]
#[exported_value(for_function = DropHttpClientFunction)]
pub struct DropHttpClientFunctionInput {
    pub __client_id: Identifier,
}

#[derive(ExportedFunction)]
#[exported_function(
    module = "nosqlmap",
    input = DropHttpClientFunctionInput
)]
pub struct DropHttpClientFunction(pub u64);
