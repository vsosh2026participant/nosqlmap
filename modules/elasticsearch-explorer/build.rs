use nosqlmap_module_build::{ModuleManifest, ModuleManifestExt};

fn main() {
    ModuleManifest::from_cargo().bundle();
}
