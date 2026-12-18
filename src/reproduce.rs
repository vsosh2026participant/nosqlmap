use std::{fs, path::Path};

use crate::pipeline::exploration::Finding;

pub fn save_reproduction_artifact(
    output_dir: &Path,
    finding: &Finding,
    target_url: &str,
    repro_cmd: &str,
) -> anyhow::Result<()> {
    use anyhow::Context as _;
    let (ep, obs) = finding;

    let safe_title = obs.title.replace(|c: char| !c.is_alphanumeric(), "_");
    let safe_param = ep.name.replace(|c: char| !c.is_alphanumeric(), "_");
    let finding_dir_name = format!("{}_{}", safe_param, safe_title);

    let host_name = url::Url::parse(target_url)
        .map(|u| u.host_str().unwrap_or("unknown").to_string())
        .unwrap_or("unknown".to_string());
    let findings_path = output_dir
        .join(host_name)
        .join("findings")
        .join(finding_dir_name);

    fs::create_dir_all(&findings_path).with_context(|| {
        format!("could not create {}", findings_path.display())
    })?;

    let sh_path = findings_path.join("reproduce.sh");
    let sh_content = format!(
        "#!/bin/bash\n# Reproduction for: {}\n# Parameter: {}\n\n{}\n",
        obs.title, ep.name, repro_cmd
    );
    fs::write(&sh_path, sh_content)
        .with_context(|| format!("could not write {}", sh_path.display()))?;

    let md_path = findings_path.join("README.md");
    let mut md_content = format!(
        "# Vulnerability Report: {}\n\n\
        - **Target**: `{}`\n\
        - **Parameter**: `{}`\n\
        - **Type**: `{}`\n\
        - **Evidence**: {}\n\n\
        ## Reproduction\n\
        Run `./reproduce.sh` to trigger the vulnerability.\n\n",
        obs.title, target_url, ep.name, obs.title, obs.description
    );

    if let (Some(t_body), Some(f_body)) =
        (&obs.evidence_true, &obs.evidence_false)
    {
        md_content.push_str("## Differential Analysis\n\n");
        md_content.push_str("### Response (TRUE condition)\n\n```html\n");
        md_content.push_str(
            &String::from_utf8_lossy(t_body)
                .chars()
                .take(1000)
                .collect::<String>(),
        );
        md_content
            .push_str("\n```\n\n### Response (FALSE condition)\n\n```html\n");
        md_content.push_str(
            &String::from_utf8_lossy(f_body)
                .chars()
                .take(1000)
                .collect::<String>(),
        );
        md_content.push_str("\n```\n");
    } else if let Some(body) = &obs.evidence_true {
        md_content.push_str("## Evidence Response\n\n```html\n");
        md_content.push_str(
            &String::from_utf8_lossy(body)
                .chars()
                .take(1000)
                .collect::<String>(),
        );
        md_content.push_str("\n```\n");
    }

    fs::write(&md_path, md_content)
        .with_context(|| format!("could not write {}", md_path.display()))
}
