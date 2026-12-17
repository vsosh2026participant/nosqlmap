use nosqlmap_module_api_proc_macros::{
    ExportedFunction, ExportedFunctionValue,
};
use serde::{Deserialize, Serialize};

use super::client::HttpClient;
use crate::nosqlmap_module_api;

#[derive(Debug, Clone, Serialize, Deserialize, ExportedFunctionValue)]
#[exported_value(for_function = GetHttpClientFunction)]
pub struct GetHttpClientFunctionInput {}

#[derive(Debug, Clone, Serialize, Deserialize, ExportedFunctionValue)]
#[exported_value(for_function = GetHttpClientFunction)]
pub struct GetHttpClientFunctionOutput {
    pub client: HttpClient,
}

#[derive(Debug, Clone, Serialize, Deserialize, ExportedFunctionValue)]
#[exported_value(for_function = GetHttpClientFunction)]
pub enum GetHttpClientFunctionError {
    FailedToBuild,
}

#[derive(ExportedFunction)]
#[exported_function(
    module = "nosqlmap",
    input = GetHttpClientFunctionInput,
    output = GetHttpClientFunctionOutput,
    error = GetHttpClientFunctionError
)]
pub struct GetHttpClientFunction(pub u64);
