use std::{
    fs,
    path::Path,
    process::{Command, Output},
};
use tempfile::{Builder, TempDir};

pub(super) fn create() -> TempDir {
    let dir = Builder::new()
        .prefix("policy-admission-")
        .tempdir()
        .unwrap();
    let features = if cfg!(feature = "slog") {
        "['ip-address', 'slog']"
    } else {
        "['ip-address']"
    };
    let manifest = format!(
        r#"[package]
name = "policy-admission"
version = "0.0.0"
edition = "2024"
publish = false

[workspace]
[dependencies]
serde = {{ version = "1", features = ["derive"] }}
safe = {{ package = "redactable", path = {:?}, features = {features} }}
"#,
        env!("CARGO_MANIFEST_DIR")
    );
    fs::create_dir(dir.path().join("src")).unwrap();
    fs::write(dir.path().join("Cargo.toml"), manifest).unwrap();
    dir
}

pub(super) fn cargo(dir: &Path, source: &str, args: &[&str]) -> Output {
    fs::write(dir.join("src/main.rs"), source).unwrap();
    Command::new(env!("CARGO"))
        .current_dir(dir)
        .env("CARGO_TARGET_DIR", dir.join("target"))
        .arg("--offline")
        .args(args)
        .output()
        .expect("run generated consumer")
}
