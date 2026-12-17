pub use manifest_ext::ModuleManifestExt;
pub use nosqlmap_module::ModuleManifest;

use crate::helpers::{BuildProfile, build_env, create_out_dir, target_dir};

mod helpers;
mod manifest_ext;
mod manifest_table_ext;
mod table_ext;

fn bundle() {
    if BuildProfile::is_other() {
        return;
    }

    let artifact =
        target_dir().join(format!("{}.wasm", build_env("CARGO_PKG_NAME")));
    let dest = create_out_dir().join("module.wasm");

    #[cfg(unix)]
    {
        use std::process::{Command, Stdio};

        let shell_cmd = format!(
            "while [ ! -f '{a}' ]; do sleep 0.1; done; cp '{a}' '{d}'",
            a = artifact.to_str().unwrap(),
            d = dest.to_str().unwrap()
        );

        let _ = Command::new("sh")
            .arg("-c")
            .arg(shell_cmd)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;

        const DETACHED_PROCESS: u32 = 0x00000008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x00000200;

        let ps_cmd = format!(
            "while (-not (Test-Path '{a}')) {{ Start-Sleep -Milliseconds 100 }}; Copy-Item '{a}' '{d}' -Force",
            a = artifact.to_str().unwrap(),
            d = dest.to_str().unwrap()
        );

        let _ = Command::new("powershell.exe")
            .arg("-NoProfile")
            .arg("-Command")
            .arg(ps_cmd)
            .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
}
