use colored::*;

use crate::{
    cli::EntryPointExt,
    pipeline::exploration::{CheckOutcome, CheckResult, Finding},
};

pub fn print_report(findings: &[Finding], checks: &[CheckResult]) {
    for check in checks {
        let status = match &check.outcome {
            CheckOutcome::Indicated => "indicators found".into(),
            CheckOutcome::NoIndicators => "no indicators reported".into(),
            CheckOutcome::NotChecked(reason) => {
                format!("could not check: {reason}")
            },
        };
        let module = check.module.as_deref().unwrap_or("no module");
        println!("{} [{module}]: {status}", check.point);
    }

    if !findings.is_empty() {
        println!("\n{}", "--- Findings ---".bold().yellow());
        for (ep, obs) in findings {
            println!("{}: {}", "Parameter".bold().blue(), ep.name);
            println!("{}: {}", "Type".bold().blue(), ep.pt_type_str());
            println!("{}: {}", "Title".bold().blue(), obs.title.red());
            println!("{}: {}", "Payload".bold().blue(), obs.payload);
            println!("{}: {}", "Evidence".bold().blue(), obs.description);
            println!("---");
        }
    }
}
