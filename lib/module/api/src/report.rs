use serde::{Deserialize, Serialize};

use crate::{operation, protocol};

operation!(RENDER_REPORT, v1);

protocol!(SCAN_REPORT, v1);
protocol!(TEXT_REPORT, v1);
protocol!(HTTP_ENTRY_POINTS, v1);
protocol!(SCAN_OBSERVATIONS, v1);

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
