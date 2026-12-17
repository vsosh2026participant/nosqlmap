use std::collections::HashMap;
use crate::{DiscoveryInput, DiscoveryOutput, EntryPoint, GenericResponse};
use nosqlmap_module::manifest::Identifier;

pub async fn request_discovery(
    module: &Identifier,
    input: DiscoveryInput,
) -> Result<DiscoveryOutput, String> {
    let args = rmp_serde::to_vec(&input).unwrap();
    crate::wit::call_function(0 , args)
        .await
        .map(|res| rmp_serde::from_slice(&res).unwrap())
        .map_err(|e| String::from_utf8_lossy(&e).to_string())
}

pub async fn execute_injection(
    provider: &Identifier,
    handle: u64,
    payload: Vec<u8>,
) -> Result<GenericResponse, String> {
    crate::wit::execute_injection(provider.as_ref(), handle, &payload)
        .await
        .map(|res| rmp_serde::from_slice(&res).unwrap())
}
