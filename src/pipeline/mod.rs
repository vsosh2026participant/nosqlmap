pub mod discovery;
pub mod exploration;
pub mod request_file;

use std::path::Path;

use anyhow::Result;
use module_host::ModuleHost;
use tracing::{info, warn};

use self::{discovery::run_discovery, exploration::run_exploration};
use crate::{cli::Cli, logger::ask_user_confirm, session::SessionManager};

pub async fn run_scan_pipeline(
    args: &Cli,
    host: &ModuleHost,
    session_mgr: &mut SessionManager,
    output_dir: &Path,
) -> Result<()> {
    info!("testing connection to the target URL");
    let url = args.target.url.as_ref().unwrap();

    info!("testing if the target URL content is stable");
    let res1 = host
        .check_availability(
            url,
            &args.request.method,
            &args.request.ignore_code,
            args.request.timeout,
            args.request.retries,
        )
        .await;
    let res2 = host
        .check_availability(
            url,
            &args.request.method,
            &args.request.ignore_code,
            args.request.timeout,
            args.request.retries,
        )
        .await;

    match (res1, res2) {
        (Ok(_), Ok(_)) => info!("target URL content is stable"),
        _ => {
            warn!("target URL content appears to be unstable.");
            if !ask_user_confirm(
                "do you want to continue anyway?",
                true,
                args.general.batch,
            ) {
                return Ok(());
            }
        },
    }

    info!("checking if the target is protected by some kind of WAF/IPS");

    let mut entry_points = if !session_mgr.session.entry_points.is_empty()
        && !args.general.fresh_queries
    {
        info!("resuming scan from session file");
        session_mgr.session.entry_points.clone()
    } else {
        let points = run_discovery(args, host).await;
        session_mgr.session.entry_points = points.clone();
        session_mgr.save();
        points
    };

    if let Some(p) = &args.injection.parameter {
        let allowed: std::collections::HashSet<_> =
            p.split(',').map(|s| s.trim()).collect();
        entry_points.retain(|ep| {
            allowed.contains(ep.name.as_str())
                || allowed.iter().any(|&a| ep.name.contains(a))
        });
    }

    if entry_points.is_empty() {
        warn!("no injectable entry points found.");
        return Ok(());
    }

    let findings = run_exploration(args, host, entry_points).await;

    let host_name = url::Url::parse(url)
        .unwrap()
        .host_str()
        .unwrap_or("unknown")
        .to_string();
    let findings_path = output_dir.join(host_name).join("findings");

    for f in findings.clone() {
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
        );
        session_mgr.add_finding(f);
    }

    crate::report::print_report(args, findings, &findings_path);

    Ok(())
}
