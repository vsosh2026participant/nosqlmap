use std::collections::HashMap;

use async_trait::async_trait;
use nosqlmap_module_api::{
    Identifier,
    functions::http::{
        ExecuteRequestFunctionError, ExecuteRequestFunctionHandler,
        ExecuteRequestFunctionInput, ExecuteRequestFunctionOutput,
        ExecuteRequestFunctionResult, HttpRequest, HttpResponse, Method,
    },
};

use crate::wasm::state::WasmState;

#[async_trait]
impl ExecuteRequestFunctionHandler for WasmState {
    async fn handle_call(
        &mut self,
        caller_id: Identifier,
        ExecuteRequestFunctionInput {
            __client_id,
            request,
        }: ExecuteRequestFunctionInput,
    ) -> ExecuteRequestFunctionResult {
        if !self.manifest.metadata.capabilities.contains("network") {
            return Err(ExecuteRequestFunctionError::RequestFailed(
                "Module does not have 'network' capability".to_string(),
            ));
        }

        let client = self
            .http_clients
            .get_client(caller_id, __client_id)
            .await
            .ok_or(ExecuteRequestFunctionError::ClientNotFound)?;

        let HttpRequest {
            method,
            url,
            headers,
            body,
        } = request;

        let method = match method {
            Method::GET => reqwest::Method::GET,
            Method::POST => reqwest::Method::POST,
            Method::PUT => reqwest::Method::PUT,
            Method::DELETE => reqwest::Method::DELETE,
            Method::HEAD => reqwest::Method::HEAD,
            Method::OPTIONS => reqwest::Method::OPTIONS,
            Method::PATCH => reqwest::Method::PATCH,
        };

        let mut rb = client.request(method, url);

        for (k, v) in headers {
            rb = rb.header(k, v);
        }

        let start = std::time::Instant::now();
        let response = rb.body(body).send().await.map_err(|e| {
            ExecuteRequestFunctionError::RequestFailed(e.to_string())
        })?;
        let duration_ms = start.elapsed().as_millis() as u64;

        let status = response.status().as_u16();
        let mut response_headers = HashMap::new();

        for (k, v) in response.headers() {
            if let Ok(v) = v.to_str() {
                response_headers.insert(k.to_string(), v.to_string());
            }
        }

        let body = response
            .bytes()
            .await
            .map_err(|e| {
                ExecuteRequestFunctionError::RequestFailed(e.to_string())
            })?
            .to_vec();

        Ok(ExecuteRequestFunctionOutput {
            response: HttpResponse {
                status,
                headers: response_headers,
                body,
                duration_ms,
            },
        })
    }
}
