use nosqlmap_module::{async_trait, manifest::Identifier};
use serde::{Deserialize, Serialize};

use crate::{
    Infallible,
    wit::{call_function, request_function},
};

pub mod http;
pub mod io;

pub struct Function {
    pub name: Identifier,
}

impl From<Identifier> for Function {
    fn from(name: Identifier) -> Self {
        Self {
            name,
        }
    }
}

pub struct FunctionValue(Vec<u8>);

impl FunctionValue {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for FunctionValue {
    fn from(serialized: Vec<u8>) -> Self {
        Self(serialized)
    }
}

pub trait ExportedFunctionValue<F>:
    Serialize + for<'de> Deserialize<'de> + Send + Sync
where
    F: ExportedFunction,
{
    fn serialize(self) -> FunctionValue {
        rmp_serde::to_vec(&self)
            .unwrap_or_else(|e| {
                panic!(
                    "Serialize error for type {}: {}",
                    core::any::type_name::<Self>(),
                    e
                )
            })
            .into()
    }

    fn deserialize(bytes: FunctionValue) -> Self {
        rmp_serde::from_slice(&bytes.0).unwrap_or_else(|e| {
            panic!(
                "Deserialize error for type {}: {}",
                core::any::type_name::<Self>(),
                e
            )
        })
    }
}

#[async_trait]
pub trait ExportedFunction: Sized {
    type Input: ExportedFunctionValue<Self>;
    type Output: ExportedFunctionValue<Self>;
    type Error: ExportedFunctionValue<Self>;

    const MODULE: Identifier;
    const NAME: Identifier;

    fn from_id(id: u64) -> Self;

    fn id(&self) -> u64;

    async fn call(
        &self,
        args: Self::Input,
    ) -> Result<Self::Output, Self::Error> {
        call_function(self.id(), args.serialize().0)
            .await
            .map(|o| {
                <Self::Output as ExportedFunctionValue<Self>>::deserialize(
                    o.into(),
                )
            })
            .map_err(|e| {
                <Self::Error as ExportedFunctionValue<Self>>::deserialize(
                    e.into(),
                )
            })
    }
}

impl<F> ExportedFunctionValue<F> for () where F: ExportedFunction {}
impl<F> ExportedFunctionValue<F> for Infallible where F: ExportedFunction {}

#[async_trait]
pub trait Requestable {
    async fn request() -> Self;
}

#[async_trait]
impl<F> Requestable for Option<F>
where
    F: ExportedFunction,
{
    async fn request() -> Self {
        F::MODULE
            .validate()
            .expect("Function module identifier should be valid");
        F::NAME
            .validate()
            .expect("Function name identifier should be valid");

        request_function(
            F::MODULE.as_ref().to_string(),
            F::NAME.as_ref().to_string(),
        )
        .await
        .map(F::from_id)
        .ok()
    }
}

#[async_trait]
impl<F> Requestable for F
where
    F: ExportedFunction,
{
    async fn request() -> Self {
        Option::<F>::request().await.unwrap()
    }
}
