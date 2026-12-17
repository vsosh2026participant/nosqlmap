use std::collections::HashMap;

use nosqlmap_module_api_proc_macros::ExportedFunctionValue;
use serde::{Deserialize, Serialize};

use super::execute_request::ExecuteRequestFunction;
use crate::nosqlmap_module_api;

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    ExportedFunctionValue,
)]
#[exported_value(for_function = ExecuteRequestFunction)]
pub enum Method {
    GET,
    POST,
    PUT,
    DELETE,
    HEAD,
    OPTIONS,
    PATCH,
}

#[derive(Debug, Clone, Serialize, Deserialize, ExportedFunctionValue)]
#[exported_value(for_function = ExecuteRequestFunction)]
pub struct HttpRequest {
    pub method: Method,
    pub url: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ExportedFunctionValue)]
#[exported_value(for_function = ExecuteRequestFunction)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub duration_ms: u64,
}
