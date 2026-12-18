pub mod discovery;
pub mod exploration;
pub mod request_file;

use std::path::Path;

use anyhow::Result;
use module_host::ModuleHost;
use tracing::{info, warn};

use self::{discovery::run_discovery, exploration::run_exploration};
use crate::{cli::Cli, session::SessionManager};

pub async fn run_scan_pipeline(
    args: &Cli,
    host: &ModuleHost,
    session_mgr: &mut SessionManager,
    output_dir: &Path,
) -> Result<()> {
    let url = args.target.url.as_ref().unwrap();
    if !host
        .wasm_modules
        .iter()
        .any(|(manifest, _)| manifest.metadata.can_discover)
    {
        anyhow::bail!("could not check target: no discovery module loaded");
    }

    let mut entry_points = run_discovery(args, host).await;
    session_mgr.session.entry_points.clone_from(&entry_points);
    session_mgr.save()?;

    if let Some(p) = &args.injection.parameter {
        let allowed: std::collections::HashSet<_> =
            p.split(',').map(|s| s.trim()).collect();
        entry_points.retain(|ep| {
            allowed.contains(ep.name.as_str())
                || allowed.iter().any(|&a| ep.name.contains(a))
        });
    }

    if entry_points.is_empty() {
        warn!("no entry points available for exploration; no checks performed");
        return Ok(());
    }

    let (findings, checks) = run_exploration(args, host, entry_points).await;

    let host_name = url::Url::parse(url)
        .unwrap()
        .host_str()
        .unwrap_or("unknown")
        .to_string();
    let findings_path = output_dir.join(host_name).join("findings");

    crate::report::print_report(&findings, &checks);
    for f in findings {
        let provider_id = &f.0.provider;
        let mut repro_cmd = "repro not available".to_string();

        if let Some((_, module)) = host
            .wasm_modules
            .iter()
            .find(|(m, _)| &m.metadata.id == provider_id)
        {
            let payload_bytes = f.1.payload.as_bytes().to_vec();
            if let Ok(Ok(cmd)) =
                module.call_generate_repro(f.0.handle, payload_bytes).await
            {
                repro_cmd = cmd;
            }
        }

        crate::reproduce::save_reproduction_artifact(
            output_dir, &f, url, &repro_cmd,
        )?;
        session_mgr.add_finding(f)?;
    }

    if findings_path.is_dir()
        && checks.iter().any(|check| {
            matches!(check.outcome, exploration::CheckOutcome::Indicated)
        })
    {
        info!("detailed reports saved to: {}", findings_path.display());
    }

    Ok(())
}
