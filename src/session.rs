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
    pub entry_points: Vec<EntryPoint>,
    pub findings: Vec<Finding>,
}

pub struct SessionManager {
    path: PathBuf,
    pub session: Session,
}

impl SessionManager {
    pub fn init(target_url: &str, output_dir: &Path, flush: bool) -> Self {
        let host = Url::parse(target_url)
            .unwrap()
            .host_str()
            .unwrap_or("unknown")
            .to_string();
        let session_dir = output_dir.join(host);
        fs::create_dir_all(&session_dir).ok();

        let path = session_dir.join("session.json");

        if !flush
            && path.exists()
            && let Ok(data) = fs::read_to_string(&path)
            && let Ok(session) = serde_json::from_str::<Session>(&data)
        {
            return Self {
                path,
                session,
            };
        }

        Self {
            path,
            session: Session {
                target_url: target_url.to_string(),
                ..Default::default()
            },
        }
    }

    pub fn save(&self) {
        if let Ok(data) = serde_json::to_string_pretty(&self.session) {
            fs::write(&self.path, data).ok();
        }
    }

    pub fn add_finding(&mut self, finding: Finding) {
        if !self
            .session
            .findings
            .iter()
            .any(|f| f.1.title == finding.1.title && f.0.name == finding.0.name)
        {
            self.session.findings.push(finding);
            self.save();
        }
    }
}
