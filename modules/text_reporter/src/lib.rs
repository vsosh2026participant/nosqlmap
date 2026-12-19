use std::fmt::Write as _;

use nosqlmap_module_api::{
    Identifier, Module, async_trait,
    functions::{Function, FunctionValue},
    report::{
        CheckOutcome, RENDER_REPORT, ReportInput,
        SCAN_REPORT_PROTOCOL, TEXT_REPORT_PROTOCOL,
    },
    rmp_serde,
};

struct TextReporter;

#[async_trait]
impl Module for TextReporter {
    async fn new() -> Self {
        Self
    }

    async fn handle_function_call(
        &mut self,
        _caller: Identifier,
        function: Function,
        args: FunctionValue,
    ) -> nosqlmap_module_api::Result {
        if function.name != RENDER_REPORT {
            return Err(b"unknown report function".to_vec());
        }
        let input = rmp_serde::from_slice(args.as_bytes())
            .map_err(|error| {
                error.to_string().into_bytes()
            })?;
        let document = render(input).map_err(|error| {
            error.to_string().into_bytes()
        })?;
        rmp_serde::to_vec(&document)
            .map_err(|error| error.to_string().into_bytes())
    }
}

fn render(
    input: ReportInput,
) -> Result<String, std::fmt::Error> {
    let mut document = String::new();
    if input.checks.is_empty() {
        writeln!(document, "No checks performed.")?;
    }
    for check in input.checks {
        let status = match check.outcome {
            CheckOutcome::Indicated => {
                "indicators found".into()
            },
            CheckOutcome::NoIndicators => {
                "no indicators reported".into()
            },
            CheckOutcome::NotChecked(reason) => {
                format!("could not check: {reason}")
            },
        };
        let module =
            check.module.as_deref().unwrap_or("no module");
        writeln!(
            document,
            "{} [{module}]: {status}",
            check.point
        )?;
    }
    for observation in input.observations {
        writeln!(
            document,
            "\n{}: {}",
            observation.point, observation.title
        )?;
        writeln!(document, "{}", observation.description)?;
    }
    Ok(document)
}

use nosqlmap_module_api::manifest::{Manifest, Metadata};

nosqlmap_module_api::register_module!(
    TextReporter,
    Manifest::builder()
        .metadata(Metadata::builder("Text report").build())
        .consumes(&[SCAN_REPORT_PROTOCOL])
        .produces(&[TEXT_REPORT_PROTOCOL])
        .exports(&[RENDER_REPORT])
        .build()
);
