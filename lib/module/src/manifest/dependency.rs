use std::collections::HashSet;

use semver::VersionReq;
use serde::{Deserialize, Serialize};

use crate::manifest::Identifier;

#[derive(Debug, PartialEq, Eq, Clone, Serialize, Deserialize)]
pub struct ModuleDependency {
    pub version: VersionReq,
    #[serde(default)]
    pub optional: bool,
    #[serde(flatten)]
    pub imports: Option<ModuleExports>,
}

#[derive(Debug, PartialEq, Eq, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleConflict {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<VersionReq>,
}

impl ModuleConflict {
    pub fn matches(&self, version: &semver::Version) -> bool {
        self.version
            .as_ref()
            .is_none_or(|requirement| requirement.matches(version))
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Serialize, Deserialize)]
pub struct ModuleExports {
    pub functions: HashSet<Identifier>,
}
