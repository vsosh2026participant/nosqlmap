use std::{io::Write as _, path::Path, sync::Arc};

use anyhow::{Context as _, Result, ensure};
use nosqlmap_module::{ModuleManifest, manifest::is_module_id};
use nosqlmap_module_api::{API_VERSION, rmp_serde};
use semver::Version;
use toml::{Table, Value};
use wasmparser::{Parser, Payload};

pub(crate) async fn read_artifact(
    directory: &Path,
) -> Result<(ModuleManifest, Arc<[u8]>)> {
    let wasm_path = directory.join("module.wasm");
    let wasm = tokio::fs::read(&wasm_path)
        .await
        .with_context(|| format!("could not read {}", wasm_path.display()))?;
    let path = directory.join(ModuleManifest::FILE_NAME);
    let embedded = embedded_manifest(&wasm)?;
    let from_wasm = embedded.is_some();
    let manifest = if let Some(manifest) = embedded {
        manifest
    } else {
        let copy = tokio::fs::read(&path).await.with_context(|| {
            format!("no embedded manifest; could not read {}", path.display())
        })?;
        let manifest: ModuleManifest = toml::from_slice(&copy)?;
        ensure!(
            manifest.metadata.api_version.is_none(),
            "module with api_version requires an embedded manifest"
        );
        manifest
    };
    let id = manifest.metadata.id;
    ensure!(
        is_module_id(id.as_ref()),
        "module ID {id:?} must be a snake_case Rust identifier"
    );
    for (field, id) in manifest
        .dependencies
        .keys()
        .map(|id| ("dependency", id))
        .chain(manifest.conflicts.keys().map(|id| ("conflict", id)))
    {
        ensure!(
            is_module_id(id.as_ref()),
            "{field} ID {id:?} must be a snake_case Rust identifier"
        );
    }
    ensure!(
        !manifest.conflicts.contains_key(&id),
        "module {id} cannot conflict with itself"
    );
    if from_wasm && let Err(error) = sync_copy(&path, &manifest).await {
        tracing::warn!(path = %path.display(), %error, "could not refresh manifest copy");
    }
    Ok((manifest, wasm.into()))
}

fn embedded_manifest(wasm: &[u8]) -> Result<Option<ModuleManifest>> {
    let mut embedded = None;
    for payload in Parser::new(0).parse_all(wasm) {
        if let Payload::CustomSection(section) = payload?
            && section.name() == "nosqlmap:manifest"
        {
            ensure!(embedded.is_none(), "duplicate embedded manifests");
            ensure!(
                section.data().len() <= 64 * 1024,
                "embedded manifest exceeds 64 KiB"
            );
            embedded = Some(section.data());
        }
    }
    let Some(bytes) = embedded else {
        return Ok(None);
    };
    let (schema, id, version, api_version, mut manifest): (
        i64,
        String,
        Version,
        Version,
        Table,
    ) = rmp_serde::from_slice(bytes)
        .context("invalid embedded MessagePack manifest")?;
    ensure!(
        schema == i64::from(ModuleManifest::SCHEMA_VERSION),
        "unsupported embedded manifest schema {schema}"
    );
    ensure!(
        api_version == Version::parse(API_VERSION)?,
        "module {id} uses SDK {api_version}; host expects {API_VERSION}"
    );
    let metadata = manifest
        .get_mut("metadata")
        .and_then(Value::as_table_mut)
        .context("embedded manifest is missing metadata")?;
    for (field, value) in [
        ("id", Value::String(id)),
        ("version", Value::String(version.to_string())),
        ("api_version", Value::String(api_version.to_string())),
        ("schema_version", Value::Integer(schema)),
    ] {
        ensure!(
            metadata.insert(field.into(), value).is_none(),
            "duplicate metadata field {field}"
        );
    }
    Ok(Some(
        manifest.try_into().context("invalid module metadata")?,
    ))
}

async fn sync_copy(path: &Path, manifest: &ModuleManifest) -> Result<()> {
    let copy = toml::to_string_pretty(manifest)?;
    if matches!(tokio::fs::read(path).await, Ok(existing) if existing == copy.as_bytes())
    {
        return Ok(());
    }
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || {
        let directory = path.parent().context("manifest path has no parent")?;
        let mut file = tempfile::NamedTempFile::new_in(directory)?;
        file.write_all(copy.as_bytes())?;
        file.persist(path)?;
        anyhow::Ok(())
    })
    .await?
}
