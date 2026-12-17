use std::sync::Arc;

pub use async_trait::async_trait;

use crate::manifest::Identifier;
pub use crate::{
    manifest::ModuleManifest,
    result::{Result, ResultExt},
};

pub mod manifest;
mod result;

#[async_trait]
pub trait Module: Send + Sync + 'static {
    fn manifest(&self) -> Arc<ModuleManifest>;

    async fn function_call<A>(
        &self,
        caller_id: Identifier,
        function_name: Identifier,
        args: A,
    ) -> anyhow::Result<Result>
    where
        A: Into<Vec<u8>> + Send + Sync + 'static;
}
