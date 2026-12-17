use std::fs;

use nosqlmap_module::ModuleManifest;
use toml::Table;

use crate::{
    helpers::{BuildProfile, build_env, create_out_dir},
    manifest_table_ext::ManifestExt as _,
    table_ext::TableExt as _,
};

pub trait ModuleManifestExt {
    fn from_cargo() -> ModuleManifest;
    fn bundle(self);
}

impl ModuleManifestExt for ModuleManifest {
    fn from_cargo() -> ModuleManifest {
        let path =
            fs::read_to_string(build_env("CARGO_MANIFEST_PATH")).unwrap();

        let cargo_toml = toml::from_str::<Table>(&path).unwrap();

        let package = cargo_toml.get_table("package");

        let metadata = package.get_table("metadata");

        let mut manifest = metadata.get("nosqlmap").unwrap().clone();

        manifest
            .as_table_mut()
            .unwrap()
            .populate_with("metadata.id", package, "name")
            .populate_with("metadata.version", package, "version")
            .populate_with("metadata.version", package, "version")
            .populate_with("metadata.authors", package, "authors")
            .populate_with("metadata.description", package, "description")
            .populate_with("metadata.repository", package, "repository");

        manifest.try_into().unwrap()
    }

    fn bundle(self) {
        if BuildProfile::is_other() {
            return;
        }

        let out_dir = create_out_dir();
        let manifest_path = out_dir.join(ModuleManifest::FILE_NAME);

        let manifest_str = toml::to_string_pretty(&self).unwrap();

        fs::write(&manifest_path, manifest_str).unwrap();

        crate::bundle();
    }
}
