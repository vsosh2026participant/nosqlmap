use std::{collections::BTreeMap, sync::Arc};

use module_host::ModuleHost;
use nosqlmap_module_api::{
    Identifier,
    discovery::{EntryPoint, Observation},
    report::{CheckOutcome, CheckResult, ObservationSummary},
    rmp_serde,
};
use tokio::task::JoinSet;
use tracing::{error, info};

use super::discovery::format_error;
use crate::cli::{Cli, EntryPointExt};

pub type Finding = (EntryPoint, Observation);

#[derive(Default)]
pub struct ExplorationResult {
    pub findings: Vec<Finding>,
    pub checks: Vec<CheckResult>,
    pub observations: BTreeMap<Identifier, Vec<ObservationSummary>>,
}

pub async fn run_exploration(
    args: &Cli,
    host: &ModuleHost,
    entry_points: Vec<EntryPoint>,
) -> ExplorationResult {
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
            let mut checks = Vec::new();
            let mut summaries = BTreeMap::<_, Vec<_>>::new();

            for (manifest, module) in modules.as_ref() {
                if !manifest.metadata.can_explore { continue; }

                if let Some(d) = delay {
                    tokio::time::sleep(tokio::time::Duration::from_secs_f64(d)).await;
                }

                let previous_count = findings.len();
                let outcome = match module.call_explore(ep_bytes.clone()).await {
                    Ok(Ok(obs_bytes)) => {
                        if let Ok(observations) = rmp_serde::from_slice::<Vec<Observation>>(&obs_bytes) {
                            let summaries = summaries.entry(manifest.metadata.id).or_default();
                            for obs in observations {
                                summaries.push(ObservationSummary {
                                    point: ep_name.clone(),
                                    title: obs.title.clone(),
                                    description: obs.description.clone(),
                                });
                                if obs.is_vulnerable {
                                    error!("Potential NoSQL injection identified: {}", obs.title);
                                    info!("Parameter: {} ({})", ep_name, ep_type);
                                    info!("Payload: {}", obs.payload);
                                    info!("Evidence: {}", obs.description);
                                    findings.push((ep.clone(), obs));
                                }
                            }
                            if findings.len() > previous_count {
                                CheckOutcome::Indicated
                            } else {
                                CheckOutcome::NoIndicators
                            }
                        } else {
                            CheckOutcome::NotChecked("invalid module response".into())
                        }
                    }
                    Ok(Err(err_bytes)) => CheckOutcome::NotChecked(format_error(&err_bytes)),
                    Err(err) => CheckOutcome::NotChecked(err.to_string()),
                };
                checks.push(CheckResult {
                    point: ep_name.clone(),
                    module: Some(manifest.metadata.id.to_string()),
                    outcome,
                });
            }
            if checks.is_empty() {
                checks.push(CheckResult {
                    point: ep_name,
                    module: None,
                    outcome: CheckOutcome::NotChecked("no exploration module loaded".into()),
                });
            }
            ExplorationResult { findings, checks, observations: summaries }
        });
    }

    let mut result = ExplorationResult::default();
    while let Some(res) = join_set.join_next().await {
        match res {
            Ok(batch) => {
                result.findings.extend(batch.findings);
                result.checks.extend(batch.checks);
                for (producer, observations) in batch.observations {
                    result
                        .observations
                        .entry(producer)
                        .or_default()
                        .extend(observations);
                }
            },
            Err(err) => result.checks.push(CheckResult {
                point: "unknown".into(),
                module: None,
                outcome: CheckOutcome::NotChecked(err.to_string()),
            }),
        }
    }
    result
}
