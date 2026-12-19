use std::{path::Path, sync::Arc, time::Instant};

use colored::Colorize;
use futures::future::join_all;
use nosqlmap_module::ModuleManifest;
use tracing::info;

use crate::wasm::{WasmHost, WasmModule};

mod dependencies;
mod embedded_manifest;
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
            match embedded_manifest::read_artifact(&entry).await {
                Ok((manifest, wasm)) => Some((entry, manifest, wasm)),
                Err(error) => {
                    tracing::warn!(path = %entry.display(), error = %format_args!("{error:#}"), "module metadata rejected");
                    None
                },
            }
        });

        let mut loaded_manifests = Vec::new();

        for m in join_all(manifest_futures).await.into_iter().flatten() {
            loaded_manifests.push(m);
        }

        let mut finalized_modules = Vec::new();
        for (entry, mut manifest, wasm) in loaded_manifests {
            let allowed_path = entry.join("allowed_capabilities.toml");
            let mut decisions: toml::Table = match tokio::fs::read_to_string(&allowed_path).await {
                Ok(content) => toml::from_str(&content).unwrap_or_else(|err| {
                    tracing::warn!(path = %allowed_path.display(), %err, "invalid module capability decisions");
                    toml::Table::new()
                }),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => toml::Table::new(),
                Err(err) => {
                    tracing::warn!(path = %allowed_path.display(), %err, "could not read module capability decisions");
                    toml::Table::new()
                }
            };
            let read_decisions = |key| -> std::collections::HashSet<String> {
                decisions
                    .get(key)
                    .and_then(toml::Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(toml::Value::as_str)
                    .map(str::to_owned)
                    .collect()
            };
            let mut allowed = read_decisions("capabilities");
            let mut denied = read_decisions("denied");
            let mut changed = false;
            for cap in &manifest.metadata.capabilities {
                if !allowed.contains(cap) && !denied.contains(cap) {
                    use dialoguer::{Confirm, theme::ColorfulTheme};
                    println!(
                        "\n{} Module '{}' requests capability: {}",
                        "Security:".bold().red(),
                        manifest.metadata.id.as_ref().bold().cyan(),
                        cap.yellow()
                    );
                    match Confirm::with_theme(&ColorfulTheme::default())
                        .with_prompt("Do you want to grant this permission?")
                        .default(false)
                        .interact()
                    {
                        Ok(granted) => {
                            if granted {
                                allowed.insert(cap.clone());
                            } else {
                                denied.insert(cap.clone());
                            }
                            changed = true;
                        },
                        Err(err) => tracing::warn!(
                            module = %manifest.metadata.id, capability = %cap, %err,
                            "could not ask for module permission"
                        ),
                    }
                }
            }

            if changed {
                for (key, values) in
                    [("capabilities", &allowed), ("denied", &denied)]
                {
                    let mut values: Vec<_> = values.iter().cloned().collect();
                    values.sort_unstable();
                    decisions.insert(
                        key.to_owned(),
                        toml::Value::Array(
                            values
                                .into_iter()
                                .map(toml::Value::String)
                                .collect(),
                        ),
                    );
                }
                match toml::to_string(&decisions) {
                    Ok(content) => {
                        if let Err(err) =
                            tokio::fs::write(&allowed_path, content).await
                        {
                            tracing::warn!(path = %allowed_path.display(), %err, "could not save module capability decisions");
                        }
                    },
                    Err(err) => {
                        tracing::warn!(%err, "could not serialize module capability decisions")
                    },
                }
            }

            manifest
                .metadata
                .capabilities
                .retain(|cap| allowed.contains(cap) && !denied.contains(cap));
            finalized_modules.push((entry, Arc::new(manifest), wasm));
        }

        let wasm_host = WasmHost::new();

        let wasm_modules = dependencies::load_modules(
            finalized_modules,
            &wasm_host,
            &user_agent,
        )
        .await;

        let elapsed = start_time.elapsed();
        info!("loaded {} module(s) in {:.2?}", wasm_modules.len(), elapsed);

        Self {
            wasm_host,
            wasm_modules,
            user_agent,
        }
    }

    pub fn report_renderer(&self) -> Option<(&ModuleManifest, &WasmModule)> {
        self.wasm_modules.iter().find_map(|(manifest, module)| {
            dependencies::is_report_renderer(manifest)
                .then_some((manifest.as_ref(), module.as_ref()))
        })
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
