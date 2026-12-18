use std::{
    fs,
    path::{Path, PathBuf},
};

use nosqlmap_module::ModuleManifest;
use nosqlmap_module_api::{
    discovery::Observation,
    report::{REPORT_INPUT_PROTOCOL, ReportInput, TEXT_REPORT_PROTOCOL},
};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    pipeline::exploration::Finding,
    state::{CORE_PRODUCER, CoreState, PointDescription},
};

#[derive(Serialize, Deserialize, Debug, Default)]
pub struct Session {
    pub target_url: String,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    reusable: bool,
    #[serde(default)]
    state: CoreState,
    findings: Vec<(PointDescription, Observation)>,
}

pub struct SessionManager {
    path: PathBuf,
    session: Session,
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

    pub fn record_module_output(
        &mut self,
        producer: &ModuleManifest,
        (protocol, version): (&str, u32),
        payload: &impl Serialize,
    ) -> anyhow::Result<bool> {
        let id = producer.metadata.id;
        if !producer
            .metadata
            .produces
            .iter()
            .any(|entry| entry.matches(protocol, version))
        {
            tracing::warn!(module = %id, protocol, version, "module output not stored: protocol not declared");
            return Ok(false);
        }
        self.session
            .state
            .record(protocol, version, id.as_ref(), payload)?;
        self.save()?;
        Ok(true)
    }

    pub fn module_output<T: serde::de::DeserializeOwned>(
        &self,
        producer: &ModuleManifest,
        (protocol, version): (&str, u32),
    ) -> anyhow::Result<T> {
        let payload = self.session.state.read(
            protocol,
            version,
            producer.metadata.id.as_ref(),
        )?;
        Ok(T::deserialize(payload)?)
    }

    pub fn begin_run(&mut self) -> anyhow::Result<()> {
        self.session.state = CoreState::default();
        self.save()
    }

    pub fn record_report_input(
        &mut self,
        input: &ReportInput,
    ) -> anyhow::Result<()> {
        let (name, version) = REPORT_INPUT_PROTOCOL;
        self.session
            .state
            .record(name, version, CORE_PRODUCER, input)?;
        self.save()
    }

    pub fn report_input(&self) -> anyhow::Result<&serde_json::Value> {
        let (name, version) = REPORT_INPUT_PROTOCOL;
        self.session.state.read(name, version, CORE_PRODUCER)
    }

    pub fn record_rendered_report(
        &mut self,
        producer: &str,
        document: &str,
    ) -> anyhow::Result<()> {
        let (name, version) = TEXT_REPORT_PROTOCOL;
        self.session
            .state
            .record(name, version, producer, &document)?;
        self.save()
    }

    pub fn report_path(&self) -> PathBuf {
        self.path.with_file_name("report.txt")
    }

    fn save(&self) -> anyhow::Result<()> {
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
            let (point, observation) = finding;
            self.session
                .findings
                .push((PointDescription::from(&point), observation));
            self.save()?;
        }
        Ok(())
    }
}
