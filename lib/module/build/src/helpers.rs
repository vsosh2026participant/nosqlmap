use std::{env, fs, path::PathBuf};

pub fn target_dir() -> PathBuf {
    let mut target_dir: PathBuf = build_env("OUT_DIR").into();
    for _ in 0..3 {
        target_dir.pop();
    }
    target_dir
}

pub fn create_out_dir() -> PathBuf {
    let mut target_dir = target_dir();
    let repetitions = if build_env("TARGET") != build_env("HOST") {
        2
    } else {
        1
    };
    for _ in 0..repetitions {
        target_dir.pop();
    }
    let out_dir = target_dir
        .join("nosqlmap-module")
        .join(build_env("CARGO_PKG_NAME"));

    fs::create_dir_all(&out_dir).unwrap();

    out_dir
}

pub fn build_env(name: &str) -> String {
    env::var(name).unwrap()
}

#[derive(PartialEq, Eq)]
pub enum BuildProfile {
    Bundle,
    Other,
}

impl BuildProfile {
    pub fn get() -> Self {
        let mut profile_dir: PathBuf = build_env("OUT_DIR").into();
        for _ in 0..3 {
            profile_dir.pop();
        }
        let profile = profile_dir.iter().next_back().unwrap().to_str().unwrap();
        match profile {
            "bundle" => Self::Bundle,
            _ => Self::Other,
        }
    }

    pub fn is_other() -> bool {
        Self::get().eq(&Self::Other)
    }
}
