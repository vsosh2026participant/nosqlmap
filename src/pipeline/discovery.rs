use std::collections::HashMap;

use module_host::ModuleHost;
use nosqlmap_module_api::{
    discovery::{DiscoveryInput, DiscoveryOutput, EntryPoint},
    report::HTTP_ENTRY_POINTS_PROTOCOL,
    rmp_serde,
};
use tracing::{info, warn};

use crate::{cli::Cli, session::SessionManager, state::PointDescription};

pub async fn run_discovery(
    args: &Cli,
    host: &ModuleHost,
    session: &mut SessionManager,
) -> anyhow::Result<Vec<EntryPoint>> {
    info!("Phase 1: Discovery. Identifying parameters and endpoints...");

    let mut headers = HashMap::new();

    let ua = host.user_agent.clone();
    headers.insert("User-Agent".to_string(), ua);

    for h in &args.request.header {
        if let Some((k, v)) = h.split_once(':') {
            headers.insert(k.trim().to_string(), v.trim().to_string());
        }
    }

    if let Some(cookie) = &args.request.cookie {
        headers.insert("Cookie".to_string(), cookie.clone());
    }

    let body = args.request.data.as_ref().map(|d| d.as_bytes().to_vec());

    let discovery_input = DiscoveryInput {
        url: args.target.url.clone().unwrap(),
        method: args.request.method.clone(),
        headers,
        body,
        level: args.detection.level,
        risk: args.detection.risk,
    };

    let input_bytes = rmp_serde::to_vec(&discovery_input).unwrap();
    let mut all_points = Vec::new();

    for (manifest, module) in &host.wasm_modules {
        match module.call_discover(input_bytes.clone()).await {
            Ok(Ok(points_bytes)) => {
                if let Ok(output) =
                    rmp_serde::from_slice::<DiscoveryOutput>(&points_bytes)
                {
                    let descriptions: Vec<_> = output
                        .entry_points
                        .iter()
                        .map(PointDescription::from)
                        .collect();
                    session.record_module_output(
                        manifest,
                        HTTP_ENTRY_POINTS_PROTOCOL,
                        &descriptions,
                    )?;
                    for mut ep in output.entry_points {
                        info!(
                            "found injectable parameter: '{}' (via {})",
                            ep.name, manifest.metadata.id
                        );
                        ep.provider = manifest.metadata.id;
                        all_points.push(ep);
                    }
                }
            },
            Ok(Err(err_bytes)) => {
                let err_msg = format_error(&err_bytes);
                if err_msg != "This module does not support discovery phase"
                    && err_msg != "Not implemented"
                {
                    warn!(
                        "module '{}' discovery error: {}",
                        manifest.metadata.id, err_msg
                    );
                }
            },
            Err(e) => {
                warn!(
                    "module '{}' discovery critical error: {}",
                    manifest.metadata.id, e
                );
            },
        }
    }

    Ok(all_points)
}

pub fn format_error(bytes: &[u8]) -> String {
    rmp_serde::from_slice::<String>(bytes)
        .unwrap_or_else(|_| "unknown error".to_string())
}
