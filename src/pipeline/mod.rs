pub mod discovery;
pub mod exploration;
pub mod request_file;

use anyhow::{Context as _, Result};
use module_host::ModuleHost;
use nosqlmap_module_api::report::{
    ObservationSummary, ReportInput, SCAN_OBSERVATIONS_PROTOCOL,
};

use self::{discovery::run_discovery, exploration::run_exploration};
use crate::{cli::Cli, session::SessionManager};

pub async fn run_scan_pipeline(
    args: &Cli,
    host: &ModuleHost,
    session_mgr: &mut SessionManager,
) -> Result<()> {
    if !host
        .wasm_modules
        .iter()
        .any(|(manifest, _)| manifest.metadata.can_discover)
    {
        anyhow::bail!("could not check target: no discovery module loaded");
    }

    session_mgr.begin_run()?;
    let mut entry_points = run_discovery(args, host, session_mgr).await?;

    if let Some(p) = &args.injection.parameter {
        let allowed: std::collections::HashSet<_> =
            p.split(',').map(|s| s.trim()).collect();
        entry_points.retain(|ep| {
            allowed.contains(ep.name.as_str())
                || allowed.iter().any(|&a| ep.name.contains(a))
        });
    }

    let result = if entry_points.is_empty() {
        exploration::ExplorationResult::default()
    } else {
        run_exploration(args, host, entry_points).await
    };
    let mut observations = Vec::new();
    for (producer, summaries) in result.observations {
        let manifest = host
            .wasm_modules
            .iter()
            .find_map(|(manifest, _)| {
                (manifest.metadata.id == producer).then_some(manifest)
            })
            .with_context(|| {
                format!("missing manifest for observation producer {producer}")
            })?;
        if session_mgr.record_module_output(
            manifest,
            SCAN_OBSERVATIONS_PROTOCOL,
            &summaries,
        )? {
            let saved: Vec<ObservationSummary> = session_mgr
                .module_output(manifest, SCAN_OBSERVATIONS_PROTOCOL)?;
            observations.extend(saved);
        }
    }
    for finding in result.findings {
        session_mgr.add_finding(finding)?;
    }
    let input = ReportInput {
        checks: result.checks,
        observations,
    };
    session_mgr.record_report_input(&input)?;
    crate::report::publish(host, session_mgr).await
}
