use std::{
    fs,
    path::{Path, PathBuf},
};

use nosqlmap_module_api::discovery::EntryPoint;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::pipeline::exploration::Finding;

#[derive(Serialize, Deserialize, Debug, Default)]
pub struct Session {
    pub target_url: String,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    reusable: bool,
    pub entry_points: Vec<EntryPoint>,
    pub findings: Vec<Finding>,
}

pub struct SessionManager {
    path: PathBuf,
    pub session: Session,
}

impl SessionManager {
    pub fn init(
        target_url: &str,
        method: &str,
        output_dir: &Path,
        resume: bool,
    ) -> anyhow::Result<Self> {
        use anyhow::Context as _;
        let url = Url::parse(target_url).context("invalid session URL")?;
        let host = url.host_str().context("session URL has no host")?;
        let session_dir = output_dir.join(host);
        fs::create_dir_all(&session_dir).with_context(|| {
            format!("could not create {}", session_dir.display())
        })?;
        let path = session_dir.join("session.json");

        if resume {
            match fs::read_to_string(&path) {
                Ok(data) => {
                    let session: Session = serde_json::from_str(&data)
                        .with_context(|| {
                            format!("invalid session file {}", path.display())
                        })?;
                    if session.reusable
                        && session.target_url == target_url
                        && session.method == method
                    {
                        return Ok(Self {
                            path,
                            session,
                        });
                    }
                },
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {},
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!("could not read {}", path.display())
                    });
                },
            }
        }

        Ok(Self {
            path,
            session: Session {
                target_url: target_url.to_string(),
                method: method.to_owned(),
                reusable: resume,
                ..Default::default()
            },
        })
    }

    pub fn save(&self) -> anyhow::Result<()> {
        use anyhow::Context as _;
        let data = serde_json::to_vec_pretty(&self.session)?;
        fs::write(&self.path, data)
            .with_context(|| format!("could not write {}", self.path.display()))
    }

    pub fn add_finding(&mut self, finding: Finding) -> anyhow::Result<()> {
        if !self
            .session
            .findings
            .iter()
            .any(|f| f.1.title == finding.1.title && f.0.name == finding.0.name)
        {
            self.session.findings.push(finding);
            self.save()?;
        }
        Ok(())
    }
}
