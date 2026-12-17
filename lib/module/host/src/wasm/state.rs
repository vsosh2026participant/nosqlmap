use std::sync::Arc;

use nosqlmap_module::ModuleManifest;
use wasmtime::component::HasData;
use wasmtime_wasi::{ResourceTable, WasiCtx, WasiCtxView, WasiView};

use crate::wasm::{host::WasmHost, http_registry::HttpClientRegistry};

pub struct WasmState {
    pub(crate) manifest: Arc<ModuleManifest>,
    pub(crate) table: ResourceTable,
    pub(crate) ctx: WasiCtx,
    pub(crate) host: Arc<WasmHost>,
    pub http_clients: HttpClientRegistry,
    pub user_agent: String,
}

impl WasiView for WasmState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.ctx,
            table: &mut self.table,
        }
    }
}

impl HasData for WasmState {
    type Data<'a> = Self;
}
