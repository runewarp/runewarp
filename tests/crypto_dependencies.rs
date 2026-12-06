//! aws-lc-rs is Runewarp's only TLS crypto provider. A feature change in any TLS crate could
//! quietly compile ring back in, so check the resolved graph for this host.

use std::process::Command;

#[test]
fn ring_is_absent_from_the_normal_and_dev_dependency_graphs() {
    let output = Command::new(env!("CARGO"))
        .args(["tree", "--locked", "--offline", "--edges", "normal,dev"])
        .args(["--invert", "ring", "--manifest-path"])
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .output()
        .expect("cargo runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    // Cargo prints nothing when ring is locked only for other targets, and fails to match the
    // package when it is not locked at all. Both mean ring is not built.
    let absent = output.status.success() || stderr.contains("did not match any packages");
    assert!(
        absent && stdout.trim().is_empty(),
        "ring is in the dependency graph:\n{stdout}{stderr}"
    );
}
