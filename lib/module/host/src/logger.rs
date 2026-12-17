use nosqlmap_module_api::Identifier;

pub fn log_function_request(
    requester_id: Identifier,
    module_id: Identifier,
    function_name: Identifier,
) {
    tracing::debug!("{requester_id} requested {module_id}::{function_name}",);
}

pub fn log_function_call(
    caller_id: Identifier,
    module_id: Identifier,
    function_name: Identifier,
) {
    tracing::debug!("{caller_id} calls {module_id}::{function_name}",);
}
