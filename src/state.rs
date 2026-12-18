use anyhow::bail;
use nosqlmap_module_api::discovery::{EntryPoint, EntryPointType};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const CORE_PRODUCER: &str = "nosqlmap";

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CoreState(Vec<Record>);

#[derive(Debug, Serialize, Deserialize)]
struct Record {
    protocol: String,
    version: u32,
    producer: String,
    payload: Value,
}

impl Record {
    fn matches(&self, protocol: &str, producer: &str) -> bool {
        self.protocol == protocol && self.producer == producer
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct PointDescription {
    pub name: String,
    pub pt_type: EntryPointType,
    pub path: Vec<String>,
}

impl From<&EntryPoint> for PointDescription {
    fn from(point: &EntryPoint) -> Self {
        Self {
            name: point.name.clone(),
            pt_type: point.pt_type,
            path: point.path.clone(),
        }
    }
}

impl CoreState {
    pub fn record(
        &mut self,
        protocol: &str,
        version: u32,
        producer: &str,
        payload: &impl Serialize,
    ) -> anyhow::Result<()> {
        let payload = serde_json::to_value(payload)?;
        if let Some(record) = self
            .0
            .iter_mut()
            .find(|r| r.matches(protocol, producer) && r.version == version)
        {
            record.payload = payload;
        } else {
            self.0.push(Record {
                protocol: protocol.into(),
                version,
                producer: producer.into(),
                payload,
            });
        }
        Ok(())
    }

    pub fn read(
        &self,
        protocol: &str,
        version: u32,
        producer: &str,
    ) -> anyhow::Result<&Value> {
        let mut available =
            self.0.iter().filter(|r| r.matches(protocol, producer));
        if let Some(record) = available.clone().find(|r| r.version == version) {
            return Ok(&record.payload);
        }
        if available.next().is_some() {
            bail!(
                "state record {protocol} from {producer} has no version {version}"
            );
        }
        bail!("missing state record {protocol} from {producer}");
    }
}
