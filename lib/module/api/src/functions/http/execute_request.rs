use nosqlmap_module_api_proc_macros::{
    ExportedFunction, ExportedFunctionValue,
};
use serde::{Deserialize, Serialize};

use super::types::{HttpRequest, HttpResponse};
use crate::nosqlmap_module_api::{self, Identifier};

#[derive(Debug, Clone, Serialize, Deserialize, ExportedFunctionValue)]
#[exported_value(for_function = ExecuteRequestFunction)]
pub struct ExecuteRequestFunctionInput {
    pub __client_id: Identifier,
    pub request: HttpRequest,
}

#[derive(Debug, Clone, Serialize, Deserialize, ExportedFunctionValue)]
#[exported_value(for_function = ExecuteRequestFunction)]
pub struct ExecuteRequestFunctionOutput {
    pub response: HttpResponse,
}

#[derive(Debug, Clone, Serialize, Deserialize, ExportedFunctionValue)]
#[exported_value(for_function = ExecuteRequestFunction)]
pub enum ExecuteRequestFunctionError {
    ClientNotFound,
    RequestFailed(String),
}

#[derive(ExportedFunction)]
#[exported_function(
    module = "nosqlmap",
    input = ExecuteRequestFunctionInput,
    output = ExecuteRequestFunctionOutput,
    error = ExecuteRequestFunctionError
)]
pub struct ExecuteRequestFunction(pub u64);
