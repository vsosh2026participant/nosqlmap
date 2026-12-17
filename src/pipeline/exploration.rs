use std::sync::Arc;

use module_host::ModuleHost;
use nosqlmap_module_api::{
    discovery::{EntryPoint, Observation},
    rmp_serde,
};
use tokio::task::JoinSet;
use tracing::{error, info, warn};

use super::discovery::format_error;
use crate::cli::{Cli, EntryPointExt};

pub type Finding = (EntryPoint, Observation);

pub async fn run_exploration(
    args: &Cli,
    host: &ModuleHost,
    entry_points: Vec<EntryPoint>,
) -> Vec<Finding> {
    info!("Phase 2: Exploration. Testing vulnerabilities...");

    let mut join_set = JoinSet::new();
    let host_modules = Arc::new(host.wasm_modules.clone());
    let args_owned = args.clone();

    for ep in entry_points {
        let ep_bytes = rmp_serde::to_vec(&ep).unwrap();
        let modules = host_modules.clone();
        let ep_name = ep.name.clone();
        let ep_type = ep.pt_type_str();
        let delay = args_owned.request.delay;

        join_set.spawn(async move {
            let mut findings = Vec::new();
            let mut errors = Vec::new();

            for (manifest, module) in modules.as_ref() {
                if !manifest.metadata.can_explore { continue; }

                if let Some(d) = delay {
                    tokio::time::sleep(tokio::time::Duration::from_secs_f64(d)).await;
                }

                match module.call_explore(ep_bytes.clone()).await {
                    Ok(Ok(obs_bytes)) => {
                        if let Ok(observations) = rmp_serde::from_slice::<Vec<Observation>>(&obs_bytes) {
                            for obs in observations {
                                if obs.is_vulnerable {
                                    error!("Potential NoSQL injection identified: {}", obs.title);
                                    info!("Parameter: {} ({})", ep_name, ep_type);
                                    info!("Payload: {}", obs.payload);
                                    info!("Evidence: {}", obs.description);
                                    findings.push((ep.clone(), obs));
                                }
                            }
                        }
                    }
                    Ok(Err(err_bytes)) => {
                        let err_msg = format_error(&err_bytes);
                        if err_msg != "This module does not support exploration phase" && err_msg != "Not implemented" {
                            errors.push(format!("module '{}': {}", manifest.metadata.id, err_msg));
                        }
                    }
                    Err(e) => {
                        errors.push(format!("module '{}' critical error: {}", manifest.metadata.id, e));
                    }
                }
            }
            (findings, errors)
        });
    }

    let mut total_findings = Vec::new();
    while let Some(res) = join_set.join_next().await {
        if let Ok((findings, errors)) = res {
            for err in errors {
                warn!("Exploration error: {}", err);
            }
            total_findings.extend(findings);
        }
    }
    total_findings
}
