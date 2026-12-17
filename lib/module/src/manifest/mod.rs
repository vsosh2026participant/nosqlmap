use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub use crate::manifest::{
    dependency::{ModuleDependency, ModuleExports},
    identifier::Identifier,
    metadata::ModuleMetadata,
};

mod dependency;
mod identifier;
mod metadata;

#[derive(Debug, PartialEq, Eq, Clone, Serialize, Deserialize)]
pub struct ModuleManifest {
    pub metadata: ModuleMetadata,
    pub dependencies: BTreeMap<Identifier, ModuleDependency>,
    pub exports: Option<ModuleExports>,
}

impl ModuleManifest {
    pub const FILE_NAME: &str = "manifest.toml";

    pub fn check_dependencies(
        &self,
        available: &BTreeMap<Identifier, semver::Version>,
    ) -> Result<(), Vec<Identifier>> {
        let mut missing = Vec::new();
        for (id, dep) in &self.dependencies {
            if let Some(version) = available.get(id) {
                if !dep.version.matches(version) {
                    missing.push(*id);
                }
            } else if !dep.optional {
                missing.push(*id);
            }
        }

        if missing.is_empty() {
            Ok(())
        } else {
            Err(missing)
        }
    }
}
