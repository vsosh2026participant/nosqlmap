use serde::{Deserialize, Serialize};

use crate::Identifier;

pub const RENDER_REPORT: Identifier = Identifier("render-report-v1");
pub const REPORT_INPUT_PROTOCOL: (&str, u32) = ("scan-report", 1);
pub const TEXT_REPORT_PROTOCOL: (&str, u32) = ("text-report", 1);
pub const ENTRY_POINTS_PROTOCOL: (&str, u32) = ("http.entry-points", 1);
pub const OBSERVATIONS_PROTOCOL: (&str, u32) = ("scan-observations", 1);

#[derive(Serialize, Deserialize)]
pub enum CheckOutcome {
    Indicated,
    NoIndicators,
    NotChecked(String),
}

#[derive(Serialize, Deserialize)]
pub struct CheckResult {
    pub point: String,
    pub module: Option<String>,
    pub outcome: CheckOutcome,
}

#[derive(Serialize, Deserialize)]
pub struct ObservationSummary {
    pub point: String,
    pub title: String,
    pub description: String,
}

#[derive(Serialize, Deserialize)]
pub struct ReportInput {
    pub checks: Vec<CheckResult>,
    pub observations: Vec<ObservationSummary>,
}
