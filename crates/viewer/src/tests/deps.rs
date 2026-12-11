//! The viewer runs inside a mobile extension's memory budget. Check the
//! shipping dependency trees: Cargo.lock also includes Windows-only edges
//! that cannot reach the iOS and Android extensions.

use std::process::Command;

const BANNED: [&str; 9] = [
    "argon2",
    "tokio",
    "iroh",
    "reqwest",
    "hyper",
    "redb",
    "rune",
    "wgpu",
    "deadbolt-net",
];

#[test]
fn nothing_heavy_reaches_the_viewer() {
    for target in ["aarch64-apple-ios", "aarch64-linux-android"] {
        let output = Command::new(env!("CARGO"))
            .args([
                "tree",
                "-p",
                "deadbolt-viewer",
                "--locked",
                "--target",
                target,
                "--edges",
                "normal",
                "--prefix",
                "none",
            ])
            .output()
            .expect("cargo tree");
        assert!(
            output.status.success(),
            "{target}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let tree = String::from_utf8(output.stdout).unwrap();
        let names: Vec<_> = tree
            .lines()
            .filter_map(|line| line.split_whitespace().next())
            .collect();
        assert!(names.contains(&"deadbolt-pack") && names.contains(&"deadbolt-core"));
        let banned: Vec<_> = names
            .into_iter()
            .filter(|name| {
                BANNED.iter().any(|b| {
                    *name == *b
                        || name
                            .strip_prefix(b)
                            .is_some_and(|suffix| suffix.starts_with(['-', '_']))
                })
            })
            .collect();
        assert!(banned.is_empty(), "{target}: the viewer reaches {banned:?}");
    }
}
