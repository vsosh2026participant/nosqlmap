use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub use crate::manifest::{
    dependency::{ModuleConflict, ModuleDependency, ModuleExports},
    identifier::Identifier,
    metadata::{ModuleMetadata, StateProtocol},
    module_id::is_module_id,
};

mod dependency;
mod identifier;
mod metadata;
mod module_id;

#[derive(Debug, PartialEq, Eq, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleManifest {
    pub metadata: ModuleMetadata,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dependencies: BTreeMap<Identifier, ModuleDependency>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub conflicts: BTreeMap<Identifier, ModuleConflict>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub consumes: Vec<StateProtocol>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub produces: Vec<StateProtocol>,
    pub exports: Option<ModuleExports>,
}

impl ModuleManifest {
    pub const FILE_NAME: &str = "manifest.toml";
    pub const SCHEMA_VERSION: u8 = 2;
}
