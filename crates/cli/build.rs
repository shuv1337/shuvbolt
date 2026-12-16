//! Stamps a build id into the binary so the CLI can tell when a running
//! daemon comes from a different build, even if the crate version is the same,
//! and stamps the release channel it was built for (`DEADBOLT_BUILD_CHANNEL`).
//! Both show in `--version` (`DEADBOLT_LONG_VERSION`); `-V` stays the bare
//! crate version.
//! The Touch ID helper and its pin come from `crates/enclave`.

use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[expect(
    clippy::disallowed_methods,
    reason = "build-time composition root reads Cargo target env and stamps the binary identity"
)]
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-env-changed=DEADBOLT_BUILD_CHANNEL");

    let commit = Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .unwrap_or_else(|| "unknown".into());
    let built = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let build = format!("{commit}.{built}");
    println!("cargo:rustc-env=DEADBOLT_BUILD={build}");

    // The release channel this build is published on (docs/releasing.md);
    // empty for local builds. `--version` says the version, then the channel
    // and build in parentheses, so its second word stays the version that
    // `shuvbolt update` and the release checks compare.
    let channel = std::env::var("DEADBOLT_BUILD_CHANNEL").unwrap_or_default();
    assert!(
        matches!(channel.as_str(), "" | "dev" | "beta" | "stable"),
        "DEADBOLT_BUILD_CHANNEL must be dev, beta or stable, not {channel:?}"
    );
    let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_default();
    let long_version = if channel.is_empty() {
        format!("{version} ({build})")
    } else {
        format!("{version} ({channel}, {build})")
    };
    println!("cargo:rustc-env=DEADBOLT_BUILD_CHANNEL={channel}");
    println!("cargo:rustc-env=DEADBOLT_LONG_VERSION={long_version}");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        // Windows MSVC defaults to a 1 MiB main-thread stack (vs 8 MiB on
        // macOS/Linux), which debug async futures in `deadbolt daemon` exceed.
        println!("cargo:rustc-link-arg=/STACK:8388608");
    }
}
