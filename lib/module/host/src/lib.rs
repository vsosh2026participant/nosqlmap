use std::{path::Path, sync::Arc, time::Instant};

use colored::Colorize;
use futures::future::join_all;
use nosqlmap_module::{ModuleManifest, manifest::Identifier};
use tokio::{fs::File, io::AsyncReadExt as _};
use tracing::info;

use crate::wasm::{WasmHost, WasmModule};

mod logger;
mod user_agents;
mod wasm;

pub enum UserAgentPolicy {
    Default,
    Custom(String),
    Random,
}

pub struct ModuleHost {
    pub wasm_host: Arc<WasmHost>,
    pub wasm_modules: Vec<(Arc<ModuleManifest>, Arc<WasmModule>)>,
    pub user_agent: String,
}

impl ModuleHost {
    pub async fn init(
        config_dir: &Path,
        user_agent_policy: UserAgentPolicy,
    ) -> Self {
        info!("initializing nosqlmap engine...");
        let start_time = Instant::now();

        let user_agent = match user_agent_policy {
            UserAgentPolicy::Custom(ua) => ua,
            UserAgentPolicy::Random => {
                let ua = user_agents::get_random_agent();
                info!("using random User-Agent: {}", ua);
                ua
            },
            UserAgentPolicy::Default => {
                format!("nosqlmap/{}", env!("CARGO_PKG_VERSION"))
            },
        };

        let modules_dir = config_dir.join("modules");

        let mut entries = Vec::new();
        if let Ok(mut read_dir) = tokio::fs::read_dir(&modules_dir).await {
            while let Ok(Some(entry)) = read_dir.next_entry().await {
                let path = entry.path();
                if path.is_dir() {
                    entries.push(path);
                }
            }
        }

        let manifest_futures = entries.into_iter().map(|entry| async move {
            let manifest_path = entry.join(ModuleManifest::FILE_NAME);
            let mut file = File::open(manifest_path).await.ok()?;
            let mut buf = Vec::new();
            file.read_to_end(&mut buf).await.ok()?;
            let manifest: ModuleManifest = toml::from_slice(&buf).ok()?;
            Some((entry, manifest))
        });

        let mut loaded_manifests = Vec::new();

        for m in join_all(manifest_futures).await.into_iter().flatten() {
            loaded_manifests.push(m);
        }

        let mut finalized_modules = Vec::new();
        for (entry, mut manifest) in loaded_manifests {
            let allowed_path = entry.join("allowed_capabilities.toml");
            let mut allowed: std::collections::HashSet<String> =
                if let Ok(content) = std::fs::read_to_string(&allowed_path) {
                    let table: toml::Table =
                        toml::from_str(&content).unwrap_or_default();
                    table
                        .get("capabilities")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| {
                                    v.as_str().map(|s| s.to_string())
                                })
                                .collect()
                        })
                        .unwrap_or_default()
                } else {
                    std::collections::HashSet::new()
                };

            let mut new_allowed = false;
            for cap in &manifest.metadata.capabilities {
                if !allowed.contains(cap) {
                    use dialoguer::{Confirm, theme::ColorfulTheme};
                    println!(
                        "\n{} Module '{}' requests capability: {}",
                        "Security:".bold().red(),
                        manifest.metadata.id.as_ref().bold().cyan(),
                        cap.yellow()
                    );
                    if Confirm::with_theme(&ColorfulTheme::default())
                        .with_prompt("Do you want to grant this permission?")
                        .default(true)
                        .interact()
                        .unwrap_or(false)
                    {
                        allowed.insert(cap.clone());
                        new_allowed = true;
                    }
                }
            }

            if new_allowed {
                let mut table = toml::Table::new();
                let array: Vec<_> =
                    allowed.iter().cloned().map(toml::Value::String).collect();
                table.insert(
                    "capabilities".to_string(),
                    toml::Value::Array(array),
                );
                let _ = std::fs::write(
                    &allowed_path,
                    toml::to_string(&table).unwrap_or_default(),
                );
            }

            manifest.metadata.capabilities = allowed;
            finalized_modules.push((entry, Arc::new(manifest)));
        }

        let wasm_host = WasmHost::new();

        let mut available_versions: std::collections::BTreeMap<_, _> =
            finalized_modules
                .iter()
                .map(|(_, m)| (m.metadata.id, m.metadata.version.clone()))
                .collect();
        available_versions.insert(
            Identifier::from("nosqlmap"),
            semver::Version::new(0, 0, 1),
        );

        let user_agent_clone = user_agent.clone();
        let instantiation_futures = finalized_modules
            .into_iter()
            .filter(|(_, m)| m.check_dependencies(&available_versions).is_ok())
            .map(|(entry, manifest)| {
                let host = wasm_host.clone();
                let ua = user_agent_clone.clone();
                async move {
                    let module = WasmModule::load(&entry, &manifest, host, ua)
                        .await
                        .ok()?;
                    Some((manifest, module))
                }
            });

        let wasm_modules: Vec<_> = join_all(instantiation_futures)
            .await
            .into_iter()
            .flatten()
            .collect();

        let elapsed = start_time.elapsed();
        info!("loaded {} module(s) in {:.2?}", wasm_modules.len(), elapsed);

        Self {
            wasm_host,
            wasm_modules,
            user_agent,
        }
    }

    pub async fn check_availability(
        &self,
        url: &str,
        method: &str,
        ignore_codes: &[u16],
        timeout: u64,
        retries: u8,
    ) -> anyhow::Result<()> {
        crate::wasm::functions::http::check_availability::check_availability(
            url,
            method,
            ignore_codes,
            timeout,
            retries,
            self.user_agent.clone(),
        )
        .await
    }
}
