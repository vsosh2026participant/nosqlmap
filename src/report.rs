use std::path::Path;

use colored::*;
use tracing::info;

use crate::{
    cli::{Cli, EntryPointExt},
    pipeline::exploration::Finding,
};

pub fn print_report(_args: &Cli, findings: Vec<Finding>, output_path: &Path) {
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
        info!(
            "detailed reports saved to: {}",
            output_path.to_string_lossy()
        );
    } else {
        info!("scan completed. no vulnerabilities found.");
    }
}
