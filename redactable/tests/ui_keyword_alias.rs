//! Downstream compile proof for a Rust-keyword Cargo dependency alias.

use std::{fs, path::Path, process::Command};

use tempfile::Builder;

#[test]
fn keyword_alias_builds_default_slog_and_tracing_generated_paths() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("runtime crate is in the workspace root");
    let fixture_owner = Builder::new()
        .prefix("rd-keyword-")
        .tempdir()
        .expect("create owned keyword alias fixture under TMPDIR");
    let fixture = fixture_owner.path();
    fs::create_dir_all(fixture.join("src")).expect("create keyword alias fixture");

    let runtime_path = workspace.join("redactable");
    let source = r#"
use core::fmt::{Display, Formatter, Result as FmtResult};
use r#alias::{NotSensitive, NotSensitiveDisplay, Redactable, Secret, Sensitive, SensitiveDisplay, SensitiveDual};

#[derive(Sensitive)]
struct SecretValue(#[sensitive(Secret)] String);

#[derive(SensitiveDisplay)]
#[error("{0}")]
struct DisplaySecret(#[sensitive(Secret)] String);

#[derive(SensitiveDual)]
#[error("delivery {0}")]
struct DualSecret(#[sensitive(Secret)] String);

#[derive(serde::Serialize, NotSensitive)]
struct PublicJson(u32);

#[derive(NotSensitiveDisplay)]
struct PublicValue;

impl Display for PublicValue {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        formatter.write_str("public")
    }
}

fn main() {
    assert_eq!(SecretValue("synthetic-value".into()).redact_as_json(), "[REDACTED]");
    assert_eq!(DisplaySecret("synthetic-value".into()).redact_as_string(), "[REDACTED]");
    let dual = DualSecret("synthetic-value".into()).to_redacted();
    assert_eq!(dual.text(), "delivery [REDACTED]");
    assert_eq!(dual.json(), "[REDACTED]");
    assert_eq!(PublicJson(7).redact_as_json(), 7);
    assert_eq!(PublicValue.redact_as_json()["message"], "public");

    #[cfg(feature = "backends")]
    {
        fn backend<T: r#alias::slog::SlogRedacted + r#alias::tracing::TracingRedacted>() {}
        backend::<SecretValue>();
        backend::<DisplaySecret>();
        backend::<DualSecret>();
        backend::<PublicJson>();
        backend::<PublicValue>();
    }
}
"#;
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    for alias in ["type", "gen"] {
        let manifest = format!(
            r#"[package]
name = "keyword-alias-proof"
version = "0.0.0"
edition = "2024"
rust-version = "1.97"

[workspace]

[features]
backends = ["{alias}/log", "{alias}/slog", "{alias}/tracing"]

[dependencies]
serde = {{ version = "1", features = ["derive"] }}

[dependencies.{alias}]
package = "redactable"
path = {runtime_path:?}
"#,
        );
        fs::write(fixture.join("Cargo.toml"), manifest).unwrap();
        fs::write(
            fixture.join("src/main.rs"),
            source.replace("r#alias", &format!("r#{alias}")),
        )
        .unwrap();
        for features in [&[][..], &["--features", "backends"][..]] {
            let output = Command::new(&cargo)
                .args(["run", "--offline", "--quiet", "--manifest-path"])
                .arg(fixture.join("Cargo.toml"))
                .args(features)
                .env("CARGO_TARGET_DIR", fixture.join("target"))
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "keyword alias {alias} with {features:?} failed:\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    fixture_owner
        .close()
        .expect("remove owned keyword alias fixture");
}
