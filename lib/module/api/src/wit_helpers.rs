use nosqlmap_module::manifest::Identifier;

use crate::discovery::{EntryPoint, GenericResponse, Observation, TestCase};

pub async fn execute_injection(
    provider: &Identifier,
    handle: u64,
    payload: Vec<u8>,
) -> Result<GenericResponse, Vec<u8>> {
    crate::wit::execute_injection(
        provider.as_ref().to_string(),
        handle,
        payload,
    )
    .await
    .map(|res: Vec<u8>| {
        rmp_serde::from_slice::<GenericResponse>(&res)
            .expect("Failed to deserialize generic response")
    })
}

pub async fn run_test_case(
    target: &EntryPoint,
    test: &TestCase,
) -> Result<Option<Observation>, Vec<u8>> {
    match execute_injection(
        &target.provider,
        target.handle,
        test.payload.clone(),
    )
    .await
    {
        Ok(response) => {
            if response.status == 200 {
                Ok(Some(test.to_observation(&response, true)))
            } else {
                Ok(None)
            }
        },
        Err(e) => Err(e),
    }
}
