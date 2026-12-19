use std::fs;

use anyhow::{Context as _, Result};
use module_host::ModuleHost;
use nosqlmap_module_api::{
    report::{RENDER_REPORT, SCAN_REPORT_PROTOCOL, TEXT_REPORT_PROTOCOL},
    rmp_serde,
};

use crate::session::SessionManager;

pub async fn publish(
    host: &ModuleHost,
    session: &mut SessionManager,
) -> Result<()> {
    let (input_name, input_version) = SCAN_REPORT_PROTOCOL;
    let (output_name, output_version) = TEXT_REPORT_PROTOCOL;
    let Some((manifest, renderer)) = host.report_renderer() else {
        tracing::warn!(
            input_name,
            input_version,
            output_name,
            output_version,
            "no compatible Wasm report module; session saved without a rendered report"
        );
        return Ok(());
    };
    let document = renderer
        .call_function(RENDER_REPORT, session.report_input()?)
        .await?
        .map_err(|error| {
            anyhow::anyhow!(
                "report module {}: {}",
                manifest.metadata.id,
                String::from_utf8_lossy(&error)
            )
        })?;
    let document: String = rmp_serde::from_slice(&document)
        .context("invalid report module response")?;
    session.record_rendered_report(manifest.metadata.id.as_ref(), &document)?;
    let path = session.report_path();
    fs::write(&path, document).with_context(|| {
        format!("could not write report {}", path.display())
    })?;
    tracing::info!(path = %path.display(), "report saved");
    Ok(())
}
