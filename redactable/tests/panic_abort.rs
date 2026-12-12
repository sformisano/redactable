//! Subprocess regression for conflict-safe formatting under `panic = "abort"`.

use std::{path::PathBuf, process::Command};

use tempfile::Builder;

#[test]
fn secret_and_nested_refcell_aliases_are_conflict_safe_with_panic_abort() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../cargo-fixtures/panic-abort-refcell/Cargo.toml");
    // Nested Cargo needs its own target while the parent test holds a target lock.
    let owner = Builder::new().prefix("rd-abort-").tempdir().unwrap();
    let target = owner.path().join("target");
    let output = Command::new(env!("CARGO"))
        .args([
            "run",
            "--locked",
            "--quiet",
            "--manifest-path",
            manifest.to_str().expect("UTF-8 fixture manifest path"),
        ])
        .env("CARGO_TARGET_DIR", target)
        .output()
        .expect("panic-abort fixture cargo run executes");

    assert!(
        output.status.success(),
        "panic-abort RefCell formatting failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    for stream in [&output.stdout, &output.stderr] {
        assert!(!String::from_utf8_lossy(stream).contains("borrowed-adapter-panic-abort-canary"));
    }
    owner.close().expect("remove target after child exits");
}
