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
pub struct ModuleExports {
    pub functions: HashSet<Identifier>,
}
