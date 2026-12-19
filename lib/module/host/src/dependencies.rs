use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::Arc,
};

use futures::future::join_all;
use nosqlmap_module::{ModuleManifest, manifest::Identifier};
use nosqlmap_module_api::report::{
    RENDER_REPORT, SCAN_REPORT_PROTOCOL, TEXT_REPORT_PROTOCOL,
};
use semver::Version;

use crate::wasm::{WasmHost, WasmModule, state::WasmState};

type Candidate = (PathBuf, Arc<ModuleManifest>, Arc<[u8]>);

pub(crate) async fn load_modules(
    candidates: Vec<Candidate>,
    host: &Arc<WasmHost>,
    user_agent: &str,
) -> Vec<(Arc<ModuleManifest>, Arc<WasmModule>)> {
    let builtin = WasmState::BUILTIN_FUNCTIONS_MODULE;
    let builtin_version = Version::parse(env!("CARGO_PKG_VERSION"))
        .expect("Cargo package versions are SemVer");
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    for (path, manifest, wasm) in candidates {
        groups
            .entry(manifest.metadata.id)
            .or_default()
            .push((path, manifest, wasm));
    }
    let catalog: BTreeMap<_, _> = groups.into_iter().filter_map(|(id, mut entries)| {
        if id == builtin || entries.len() != 1 {
            let paths: Vec<_> = entries.iter().map(|(path, _, _)| path).collect();
            tracing::warn!(module = %id, ?paths, "duplicate or reserved module id");
            return None;
        }
        entries.pop().map(|entry| (id, entry))
    }).collect();

    let mut pending = BTreeMap::new();
    for (&id, (path, manifest, wasm)) in &catalog {
        match validate(manifest, &catalog, &builtin_version) {
            Ok(()) => {
                pending.insert(id, (path, manifest, wasm));
            },
            Err(error) => {
                tracing::warn!(module = %id, %error, "module dependencies not satisfied")
            },
        }
    }

    let rejected = conflicting_modules(
        pending.values().map(|(_, manifest, _)| manifest.as_ref()),
    );
    pending.retain(|id, _| !rejected.contains(id));

    let mut loaded = Vec::new();
    let mut available = BTreeSet::from([builtin]);
    while !pending.is_empty() {
        let ready: Vec<_> = pending
            .iter()
            .filter_map(|(&id, (_, manifest, _))| {
                manifest
                    .dependencies
                    .keys()
                    .all(|dep| !pending.contains_key(dep))
                    .then_some(id)
            })
            .collect();
        if ready.is_empty() {
            for (id, (_, manifest, _)) in &pending {
                let blocked_by: Vec<_> = manifest
                    .dependencies
                    .keys()
                    .filter(|dep| pending.contains_key(dep))
                    .collect();
                tracing::warn!(module = %id, ?blocked_by, "module blocked by a dependency cycle");
            }
            break;
        }

        let mut batch = Vec::new();
        for id in ready {
            let (path, manifest, wasm) =
                pending.remove(&id).expect("ready module is pending");
            let unavailable: Vec<_> = manifest
                .dependencies
                .iter()
                .filter_map(|(dep, requirement)| {
                    (!requirement.optional && !available.contains(dep))
                        .then_some(dep)
                })
                .collect();
            if unavailable.is_empty() {
                batch.push(async move {
                    (
                        path,
                        manifest,
                        WasmModule::load(
                            wasm.clone(),
                            manifest,
                            host.clone(),
                            user_agent.to_owned(),
                        )
                        .await,
                    )
                });
            } else {
                tracing::warn!(module = %id, ?unavailable, "required dependencies did not load");
            }
        }
        for (path, manifest, result) in join_all(batch).await {
            match result {
                Ok(module) => {
                    available.insert(manifest.metadata.id);
                    loaded.push((manifest.clone(), module));
                },
                Err(error) => {
                    tracing::warn!(module = %manifest.metadata.id, path = %path.display(), error = %format_args!("{error:#}"), "module failed to load")
                },
            }
        }
    }
    loaded
}

pub(crate) fn is_report_renderer(manifest: &ModuleManifest) -> bool {
    let metadata = &manifest.metadata;
    let (input, input_version) = SCAN_REPORT_PROTOCOL;
    let (output, output_version) = TEXT_REPORT_PROTOCOL;
    !metadata.can_discover
        && !metadata.can_explore
        && metadata.capabilities.is_empty()
        && manifest
            .consumes
            .iter()
            .any(|entry| entry.matches(input, input_version))
        && manifest
            .produces
            .iter()
            .any(|entry| entry.matches(output, output_version))
        && manifest
            .exports
            .as_ref()
            .is_some_and(|exports| exports.functions.contains(&RENDER_REPORT))
}

fn conflicting_modules<'a>(
    manifests: impl Iterator<Item = &'a ModuleManifest>,
) -> BTreeSet<Identifier> {
    let catalog: BTreeMap<_, _> = manifests
        .map(|manifest| (manifest.metadata.id, manifest))
        .collect();
    let mut rejected = BTreeSet::new();
    let mut pairs = BTreeSet::new();
    for (&id, manifest) in &catalog {
        for (&other, conflict) in &manifest.conflicts {
            if let Some(other_manifest) = catalog.get(&other)
                && conflict.matches(&other_manifest.metadata.version)
            {
                if pairs.insert((id.min(other), id.max(other))) {
                    tracing::warn!(module = %id, conflict = %other, "conflicting modules will not load");
                }
                rejected.extend([id, other]);
            }
        }
    }

    let renderers: Vec<_> = catalog
        .iter()
        .filter_map(|(&id, manifest)| {
            (!rejected.contains(&id) && is_report_renderer(manifest))
                .then_some(id)
        })
        .collect();
    if renderers.len() > 1 {
        tracing::warn!(operation = %RENDER_REPORT, modules = ?renderers, "singleton operation conflict; providers will not load");
        rejected.extend(renderers);
    }
    rejected
}

fn validate(
    manifest: &ModuleManifest,
    catalog: &BTreeMap<Identifier, Candidate>,
    builtin_version: &Version,
) -> anyhow::Result<()> {
    let builtin = WasmState::BUILTIN_FUNCTIONS_MODULE;
    anyhow::ensure!(
        !manifest
            .conflicts
            .get(&builtin)
            .is_some_and(|conflict| conflict.matches(builtin_version)),
        "module conflicts with {builtin} {builtin_version}",
    );
    for (id, requirement) in &manifest.dependencies {
        let (version, exports) = if *id == WasmState::BUILTIN_FUNCTIONS_MODULE {
            (builtin_version, None)
        } else if let Some((_, provider, _)) = catalog.get(id) {
            (&provider.metadata.version, provider.exports.as_ref())
        } else if requirement.optional {
            continue;
        } else {
            anyhow::bail!("required module {id} is not in the catalog");
        };
        anyhow::ensure!(
            requirement.version.matches(version),
            "module {id} has version {version}, required {}",
            requirement.version
        );
        if let Some(imports) = &requirement.imports {
            let missing: BTreeSet<_> = imports
                .functions
                .iter()
                .filter(|function| {
                    if *id == WasmState::BUILTIN_FUNCTIONS_MODULE {
                        !WasmState::BUILTIN_FUNCTIONS.contains(function)
                    } else {
                        !exports.is_some_and(|exports| {
                            exports.functions.contains(function)
                        })
                    }
                })
                .collect();
            anyhow::ensure!(
                missing.is_empty(),
                "module {id} does not export {missing:?}"
            );
        }
    }
    Ok(())
}
