use std::{collections::HashMap, sync::Arc};

use anyhow::Result;
use async_trait::async_trait;
use futures::FutureExt;
use nosqlmap_module::{Module, ModuleManifest, ResultExt as _};
use nosqlmap_module_api::{
    Identifier,
    functions::{
        ExportedFunction, Function, FunctionValue,
        http::{
            DropHttpClientFunction, DropHttpClientFunctionHandler as _,
            ExecuteRequestFunction, ExecuteRequestFunctionHandler as _,
            GetHttpClientFunction, GetHttpClientFunctionHandler as _,
        },
        io::{PrintFunction, PrintFunctionHandler as _},
    },
    rmp_serde,
};
use serde::Serialize;
use tokio::sync::RwLock;

use crate::{
    logger,
    wasm::{module::WasmModule, state::WasmState},
};

pub(crate) mod http;
mod io;

type FunctionRef = (Identifier, Identifier);
type FunctionId = u64;

#[derive(Debug)]
pub struct WasmFunctions {
    ref_id: HashMap<FunctionRef, FunctionId>,
    id_ref: HashMap<FunctionId, FunctionRef>,
}

impl WasmFunctions {
    pub fn init() -> RwLock<Self> {
        let mut this = Self {
            ref_id: HashMap::new(),
            id_ref: HashMap::new(),
        };

        for function_name in WasmState::BUILTIN_FUNCTIONS {
            this.insert((WasmState::BUILTIN_FUNCTIONS_MODULE, *function_name));
        }

        this.into()
    }

    pub fn insert(
        &mut self,
        (module_name, function_name): (Identifier, Identifier),
    ) {
        let id = self.ref_id.len().try_into().unwrap_or(FunctionId::MAX);
        let r#ref = (module_name, function_name);
        self.ref_id.insert(r#ref, id);
        self.id_ref.insert(id, r#ref);
    }

    pub fn find_id(&self, r#ref: &FunctionRef) -> Option<FunctionId> {
        self.ref_id.get(r#ref).copied()
    }

    pub fn find_ref(&self, id: &FunctionId) -> Option<FunctionRef> {
        self.id_ref.get(id).cloned()
    }
}

#[async_trait]
impl Module for WasmModule {
    fn manifest(&self) -> Arc<ModuleManifest> {
        self.manifest.clone()
    }

    async fn function_call<A>(
        &self,
        caller_id: Identifier,
        function_name: Identifier,
        args: A,
    ) -> Result<nosqlmap_module::Result>
    where
        A: Into<Vec<u8>> + Send + Sync + 'static,
    {
        logger::log_function_call(
            caller_id,
            self.manifest.metadata.id,
            function_name,
        );
        self.call(move |module, store| {
            async move {
                module
                    .call_function_call(
                        store,
                        caller_id.as_ref(),
                        function_name.as_ref(),
                        &args.into(),
                    )
                    .await
            }
            .boxed()
        })
        .await?
    }
}

impl WasmModule {
    pub async fn call_function<A>(
        &self,
        function_name: Identifier,
        args: A,
    ) -> Result<nosqlmap_module::Result>
    where
        A: Serialize,
    {
        self.function_call(
            WasmState::BUILTIN_FUNCTIONS_MODULE,
            function_name,
            rmp_serde::to_vec(&args)?,
        )
        .await
    }
}

impl WasmState {
    pub const BUILTIN_FUNCTIONS: &[Identifier] = &[
        PrintFunction::NAME,
        GetHttpClientFunction::NAME,
        DropHttpClientFunction::NAME,
        ExecuteRequestFunction::NAME,
    ];
    pub const BUILTIN_FUNCTIONS_MODULE: Identifier = Identifier("nosqlmap");

    pub async fn call_builtin_function(
        &mut self,
        caller_id: Identifier,
        function: Function,
        args: FunctionValue,
    ) -> nosqlmap_module_api::Result {
        logger::log_function_call(
            caller_id,
            Self::BUILTIN_FUNCTIONS_MODULE,
            function.name,
        );
        match function.name {
            PrintFunction::NAME => self.print_function(caller_id, args).await,
            GetHttpClientFunction::NAME => {
                self.get_http_client_function(caller_id, args).await
            },
            DropHttpClientFunction::NAME => {
                self.drop_http_client_function(caller_id, args).await
            },
            ExecuteRequestFunction::NAME => {
                self.execute_request_function(caller_id, args).await
            },
            _ => nosqlmap_module_api::Result::unknown_function(function.name),
        }
    }
}
