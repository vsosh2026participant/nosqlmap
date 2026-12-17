use std::collections::HashMap;

use nosqlmap_module_api_proc_macros::ExportedFunctionValue;
use serde::{Deserialize, Serialize};

use super::{
    drop_client::{DropHttpClientFunction, DropHttpClientFunctionInput},
    execute_request::{
        ExecuteRequestFunction, ExecuteRequestFunctionError,
        ExecuteRequestFunctionInput,
    },
    get_client::GetHttpClientFunction,
    types::{HttpRequest, HttpResponse, Method},
};
use crate::{
    functions::ExportedFunction as _,
    nosqlmap_module_api::{self, Identifier},
};

#[derive(Debug, Clone, Serialize, Deserialize, ExportedFunctionValue)]
#[exported_value(for_function = GetHttpClientFunction)]
pub struct HttpClient {
    pub __id: Identifier,
    pub __execute_fn_id: u64,
    pub __drop_fn_id: u64,
}

impl HttpClient {
    pub async fn get(
        &self,
        url: &str,
    ) -> Result<HttpResponse, ExecuteRequestFunctionError> {
        self.execute(Method::GET, url, HashMap::new(), Vec::new())
            .await
    }

    pub async fn post(
        &self,
        url: &str,
        body: Vec<u8>,
    ) -> Result<HttpResponse, ExecuteRequestFunctionError> {
        self.execute(Method::POST, url, HashMap::new(), body).await
    }

    pub async fn execute(
        &self,
        method: Method,
        url: &str,
        headers: HashMap<String, String>,
        body: Vec<u8>,
    ) -> Result<HttpResponse, ExecuteRequestFunctionError> {
        let execute_fn = ExecuteRequestFunction(self.__execute_fn_id);
        let output = execute_fn
            .call(ExecuteRequestFunctionInput {
                __client_id: self.__id,
                request: HttpRequest {
                    method,
                    url: url.to_string(),
                    headers,
                    body,
                },
            })
            .await?;
        Ok(output.response)
    }

    pub async fn close(&self) {
        let drop_fn = DropHttpClientFunction(self.__drop_fn_id);
        drop_fn
            .call(DropHttpClientFunctionInput {
                __client_id: self.__id,
            })
            .await
            .ok();
    }
}
