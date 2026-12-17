use std::{path::Path, sync::Arc};

use anyhow::{Context as _, Result, anyhow};
use futures::{
    FutureExt as _,
    channel::{mpsc::UnboundedSender, oneshot},
    future::BoxFuture,
};
use nosqlmap_module::ModuleManifest;
use tokio::{fs::File, io::AsyncReadExt as _, task::JoinHandle};
use wasmtime::Store;

use crate::wasm::{host::WasmHost, state::WasmState, wit::Module};

#[derive(Clone)]
pub struct WasmModule {
    pub(crate) tx: UnboundedSender<ModuleCall>,
    pub(crate) manifest: Arc<ModuleManifest>,
    pub(crate) _task: Arc<JoinHandle<()>>,
}

pub(crate) type ModuleCall = Box<
    dyn Send
        + for<'a> FnOnce(
            &'a mut Module,
            &'a mut Store<WasmState>,
        ) -> BoxFuture<'a, ()>,
>;

impl WasmModule {
    pub fn id(&self) -> nosqlmap_module_api::Identifier {
        self.manifest.metadata.id
    }

    pub async fn load(
        module_dir: &Path,
        manifest: &Arc<ModuleManifest>,
        wasm_host: Arc<WasmHost>,
        user_agent: String,
    ) -> Result<Arc<Self>> {
        let path = module_dir.join("module.wasm");

        let mut wasm_file = File::open(&path)
            .await
            .context(format!("opening wasm file, path: {path:?}"))?;

        let mut wasm_bytes = Vec::new();
        wasm_file
            .read_to_end(&mut wasm_bytes)
            .await
            .context(format!("reading wasm file, path: {path:?}"))?;

        if let Some(exports) = &manifest.exports {
            for function in &exports.functions {
                wasm_host
                    .functions
                    .write()
                    .await
                    .insert((manifest.metadata.id, *function));
            }
        }

        wasm_host
            .load_module(wasm_bytes, manifest, user_agent)
            .await
            .with_context(|| {
                format!("loading wasm module: {}", manifest.metadata.id)
            })?
    }

    pub async fn call<T, Fn>(&self, f: Fn) -> Result<T>
    where
        T: 'static + Send,
        Fn: 'static
            + Send
            + for<'a> FnOnce(
                &'a mut Module,
                &'a mut Store<WasmState>,
            ) -> BoxFuture<'a, T>,
    {
        let (return_tx, return_rx) = oneshot::channel();
        let id = self.id();
        self.tx
            .unbounded_send(Box::new(move |extension, store| {
                async move {
                    tracing::debug!("starting call to module {}", id);
                    let result = f(extension, store).await;
                    tracing::debug!("finished call to module {}", id);
                    return_tx.send(result).ok();
                }
                .boxed()
            }))
            .map_err(|_| {
                anyhow!(
                    "wasm extension channel should not be closed yet, extension {} (id {})",
                    self.manifest.metadata.name,
                    self.manifest.metadata.id,
                )
            })?;
        return_rx.await.with_context(|| {
            format!(
                "wasm extension channel, extension {} (id {})",
                self.manifest.metadata.name, self.manifest.metadata.id,
            )
        })
    }

    pub async fn call_discover(
        &self,
        input: Vec<u8>,
    ) -> Result<std::result::Result<Vec<u8>, Vec<u8>>> {
        self.call(move |module, store| {
            async move {
                module
                    .call_discover(store, &input)
                    .await
                    .map_err(|e| anyhow!(e))
            }
            .boxed()
        })
        .await?
    }

    pub async fn call_explore(
        &self,
        target: Vec<u8>,
    ) -> Result<std::result::Result<Vec<u8>, Vec<u8>>> {
        self.call(move |module, store| {
            async move {
                module
                    .call_explore(store, &target)
                    .await
                    .map_err(|e| anyhow!(e))
            }
            .boxed()
        })
        .await?
    }

    pub async fn call_generate_repro(
        &self,
        handle: u64,
        payload: Vec<u8>,
    ) -> Result<std::result::Result<String, Vec<u8>>> {
        self.call(move |module, store| {
            async move {
                module
                    .call_generate_repro(store, handle, &payload)
                    .await
                    .map_err(|e| anyhow!(e))
            }
            .boxed()
        })
        .await?
    }
}
