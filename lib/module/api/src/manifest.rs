use crate::Identifier;

pub type Protocol = (&'static str, u8);

#[derive(bon::Builder)]
#[builder(const)]
pub struct Manifest {
    pub metadata: Metadata,
    #[builder(default = &[])]
    pub dependencies: &'static [Dependency],
    #[builder(default = &[])]
    pub conflicts: &'static [Conflict],
    #[builder(default = &[])]
    pub consumes: &'static [Protocol],
    #[builder(default = &[])]
    pub produces: &'static [Protocol],
    #[builder(default = Exports { functions: &[] }, with = |functions: &'static [Identifier]| Exports { functions })]
    pub exports: Exports,
}

impl Manifest {
    pub const fn new(metadata: Metadata) -> Self {
        Self {
            metadata,
            dependencies: &[],
            conflicts: &[],
            consumes: &[],
            produces: &[],
            exports: Exports {
                functions: &[],
            },
        }
    }
}

#[derive(bon::Builder)]
#[builder(const)]
pub struct Metadata {
    #[builder(start_fn)]
    pub name: &'static str,
    pub description: Option<&'static str>,
    pub repository: Option<&'static str>,
    #[builder(default = &[])]
    pub authors: &'static [&'static str],
    #[builder(default = &[])]
    pub capabilities: &'static [&'static str],
    #[builder(default = false)]
    pub can_discover: bool,
    #[builder(default = false)]
    pub can_explore: bool,
}

impl Metadata {
    pub const fn new(name: &'static str) -> Self {
        Self {
            name,
            description: None,
            repository: None,
            authors: &[],
            capabilities: &[],
            can_discover: false,
            can_explore: false,
        }
    }
}

pub struct Dependency {
    pub id: &'static str,
    pub version: &'static str,
    pub optional: bool,
    pub functions: &'static [Identifier],
}

impl Dependency {
    pub const fn new(
        id: &'static str,
        version: &'static str,
    ) -> Self {
        Self {
            id,
            version,
            optional: false,
            functions: &[],
        }
    }
}

pub struct Conflict {
    pub id: &'static str,
    pub version: Option<&'static str>,
}

impl Conflict {
    pub const fn new(id: &'static str) -> Self {
        Self {
            id,
            version: None,
        }
    }
}

pub struct Exports {
    pub functions: &'static [Identifier],
}
