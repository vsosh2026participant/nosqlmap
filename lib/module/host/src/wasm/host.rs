use std::{
    borrow::Cow,
    collections::HashMap,
    sync::{Arc, LazyLock, OnceLock, Weak},
};

use anyhow::{Context as _, Result};
use futures::{StreamExt as _, channel::mpsc};
use moka::sync::Cache;
use nosqlmap_module::ModuleManifest;
use nosqlmap_module_api::Identifier;
use tokio::{
    sync::RwLock,
    task::JoinHandle,
    time::{Duration, interval},
};
use wasmtime::{
    CacheStore, Engine, Store,
    component::{Component, HasSelf, Linker},
};
use wasmtime_wasi::{ResourceTable, WasiCtx, WasiCtxBuilder};

use crate::wasm::{
    functions::WasmFunctions,
    module::{ModuleCall, WasmModule},
    state::WasmState,
    wit::Module,
};

pub struct WasmHost {
    engine: Engine,
    pub functions: RwLock<WasmFunctions>,
    modules: Arc<RwLock<HashMap<Identifier, Weak<WasmModule>>>>,
}

impl WasmHost {
    pub fn new() -> Arc<Self> {
        WasmState::BUILTIN_FUNCTIONS_MODULE.validate().expect(
            "builtin functions module name should be a valid identifier",
        );

        Arc::new(Self {
            engine: wasm_engine(),
            functions: WasmFunctions::init(),
            modules: Arc::new(HashMap::new().into()),
        })
    }

    pub async fn active_module(
        &self,
        id: Identifier,
    ) -> Option<Arc<WasmModule>> {
        self.modules
            .read()
            .await
            .get(&id)?
            .upgrade()
            .filter(|module| !module.tx.is_closed())
    }

    pub fn load_module(
        self: &Arc<Self>,
        wasm_bytes: Arc<[u8]>,
        manifest: &Arc<ModuleManifest>,
        user_agent: String,
    ) -> JoinHandle<Result<Arc<WasmModule>>> {
        let this = self.clone();
        let manifest = manifest.clone();

        let compile_task = {
            let engine = this.engine.clone();

            tokio::spawn(async move {
                let component = Component::from_binary(&engine, &wasm_bytes)
                    .context("failed to compile wasm component")?;

                anyhow::Ok(component)
            })
        };

        let load_module = |component| async move {
            let wasi_ctx = this.build_wasi_ctx(&manifest).await?;

            let mut store = Store::new(
                &this.engine,
                WasmState {
                    ctx: wasi_ctx,
                    manifest: manifest.clone(),
                    table: ResourceTable::new(),
                    host: this.clone(),
                    http_clients:
                        crate::wasm::http_registry::HttpClientRegistry::default(
                        ),
                    user_agent,
                },
            );
            store.set_fuel(1_000_000_000)?;
            store.set_epoch_deadline(1);
            store.epoch_deadline_async_yield_and_update(1);

            static LINKER: OnceLock<Linker<WasmState>> = OnceLock::new();
            let linker = LINKER.get_or_init(new_linker);

            let mut module =
                Module::instantiate_async(&mut store, &component, linker)
                    .await?;

            module
                .call_init_module(&mut store)
                .await
                .context("failed to initialize wasm extension")?;

            let (tx, mut rx) = mpsc::unbounded::<ModuleCall>();
            let module_task = async move {
                while let Some(call) = rx.next().await {
                    if !(call)(&mut module, &mut store).await {
                        break;
                    }
                }
            };

            anyhow::Ok((module_task, manifest.clone(), tx))
        };

        let host = self.clone();
        tokio::spawn(async move {
            let component = compile_task.await??;

            let (module_task, manifest, tx) = load_module(component).await?;

            let id = manifest.metadata.id;
            let mut modules = host.modules.write().await;
            if id == WasmState::BUILTIN_FUNCTIONS_MODULE
                || modules.get(&id).and_then(Weak::upgrade).is_some()
            {
                anyhow::bail!("duplicate or reserved module id: {id}");
            }
            if let Some(exports) = &manifest.exports {
                let mut functions = host.functions.write().await;
                for function in &exports.functions {
                    functions.insert((id, *function));
                }
            }
            let task = tokio::spawn(module_task);

            let module = Arc::new(WasmModule {
                manifest: manifest.clone(),
                tx,
                task,
            });

            modules.insert(id, Arc::downgrade(&module));

            Ok(module)
        })
    }

    async fn build_wasi_ctx(
        &self,
        _manifest: &Arc<ModuleManifest>,
    ) -> Result<WasiCtx> {
        let mut ctx = WasiCtxBuilder::new();

        Ok(ctx.build())
    }
}

fn wasm_engine() -> Engine {
    static WASM_ENGINE: OnceLock<Engine> = OnceLock::new();
    WASM_ENGINE
        .get_or_init(|| {
            let mut config = wasmtime::Config::new();
            config.wasm_component_model(true);
            config.async_support(true);
            config.wasm_component_model_async(true);
            config.consume_fuel(true);
            config
                .enable_incremental_compilation(cache_store())
                .unwrap();
            config.epoch_interruption(true);

            let engine = Engine::new(&config).unwrap();

            let engine_ref = engine.weak();
            tokio::spawn(async move {
                const EPOCH_INTERVAL: Duration = Duration::from_millis(100);
                let mut interval = interval(EPOCH_INTERVAL);
                loop {
                    interval.tick().await;
                    let Some(engine) = engine_ref.upgrade() else {
                        break;
                    };
                    engine.increment_epoch();
                }
            });

            engine
        })
        .clone()
}

pub fn new_linker() -> Linker<WasmState> {
    let mut linker = Linker::new(&wasm_engine());
    wasmtime_wasi::p2::add_to_linker_async(&mut linker).unwrap();
    Module::add_to_linker::<_, HasSelf<_>>(&mut linker, |state| state).unwrap();
    linker
}

fn cache_store() -> Arc<IncrementalCompilationCache> {
    static CACHE_STORE: LazyLock<Arc<IncrementalCompilationCache>> =
        LazyLock::new(|| Arc::new(IncrementalCompilationCache::new()));
    CACHE_STORE.clone()
}

#[derive(Debug)]
struct IncrementalCompilationCache {
    cache: Cache<Vec<u8>, Vec<u8>>,
}

impl IncrementalCompilationCache {
    fn new() -> Self {
        let cache = Cache::builder()
            .max_capacity(32 * 1024 * 1024)
            .weigher(|k: &Vec<u8>, v: &Vec<u8>| {
                (k.len() + v.len()).try_into().unwrap_or(u32::MAX)
            })
            .build();
        Self {
            cache,
        }
    }
}

impl CacheStore for IncrementalCompilationCache {
    fn get(&self, key: &[u8]) -> Option<Cow<'_, [u8]>> {
        self.cache.get(key).map(|v| v.into())
    }

    fn insert(&self, key: &[u8], value: Vec<u8>) -> bool {
        self.cache.insert(key.to_vec(), value);
        true
    }
}
