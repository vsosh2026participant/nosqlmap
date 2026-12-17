use core::fmt;

use semver::Version;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::manifest::Identifier;

#[derive(Debug, PartialEq, Eq, Clone, Serialize, Deserialize)]
pub struct ModuleMetadata {
    pub id: Identifier,
    pub name: String,
    pub version: Version,
    pub schema_version: SchemaVersion,

    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub repository: Option<Url>,
    #[serde(default)]
    pub authors: Option<Vec<String>>,
    #[serde(default)]
    pub capabilities: std::collections::HashSet<String>,
    #[serde(default)]
    pub can_discover: bool,
    #[serde(default)]
    pub can_explore: bool,
}

#[derive(
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Clone,
    Copy,
    Serialize,
    Deserialize,
)]
pub struct SchemaVersion(pub i32);

impl fmt::Display for SchemaVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl SchemaVersion {
    pub const ZERO: Self = Self(0);

    pub fn is_v0(&self) -> bool {
        self == &Self::ZERO
    }
}
