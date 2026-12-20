//! Opt-in cross-build test. All three binaries must be supplied explicitly.
//! Only the disposable stock daemon speaks its own protocol (v48).
use super::*;
use crate::protocol::{Command as RequestCommand, Message, Reply, Request};
use crate::reply::ReplyExt;
use std::io::{BufRead, BufReader};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

fn binary(name: &str, root: &Path) -> Command {
    let mut cmd = Command::new(crate::config::env(name).expect("supply all three binary paths"));
    cmd.current_dir(root)
        .env_clear()
        .env("HOME", root)
        .env("TMPDIR", root)
        .env("XDG_RUNTIME_DIR", root)
        .env("DEADBOLT_HOME", root.join("target"))
        .env("DEADBOLT_KDF", "fast")
        .env("DEADBOLT_NET", "local")
        .env("RUST_LOG", "off");
    cmd
}

fn run_cli(mut cmd: Command, args: &[&str], pass: &str) -> Result<Output> {
    let mut child = cmd
        .arg("reseed")
        .args(args)
        .arg("--passphrase-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    writeln!(child.stdin.take().unwrap(), "{pass}")?;
    Ok(child.wait_with_output()?)
}

struct Daemon(Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        drop(self.0.kill());
        drop(self.0.wait());
    }
}

fn daemon_paths(root: &Path, home: &str) -> Paths {
    Paths::from_vars(|key| match key {
        "DEADBOLT_HOME" => Some(root.join(home).into()),
        "XDG_RUNTIME_DIR" | "HOME" => Some(root.into()),
        _ => None,
    })
}

fn stock(root: &Path, pass: &str, original: &Original) -> Result<()> {
    let socket = daemon_paths(root, "target").socket;
    let mut child = Daemon(
        binary("RESEED_STOCK", root)
            .arg("daemon")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    for _ in 0..200 {
        if socket.exists() {
            break;
        }
        ensure!(child.0.try_wait()?.is_none(), "stock daemon exited");
        std::thread::sleep(Duration::from_millis(25));
    }
    let request = |command| -> Result<Reply> {
        let mut stream = UnixStream::connect(&socket)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.write_all(&deadbolt_client::encode_line(&Request {
            v: 48,
            trace: None,
            profile: None,
            command,
        })?)?;
        let mut line = Zeroizing::new(Vec::new());
        BufReader::new(stream).read_until(b'\n', &mut line)?;
        match serde_json::from_slice::<Message>(&line).ok() {
            Some(Message::Ok { reply }) => Ok(reply),
            Some(Message::Error { code, .. }) => anyhow::bail!("stock request failed: {code:?}"),
            _ => anyhow::bail!("unexpected stock response"),
        }
    };
    request(RequestCommand::Unlock {
        passphrase: crate::protocol::Secret::new(pass),
        timeout_secs: None,
    })?;
    let list = request(RequestCommand::ItemList {
        vault: None,
        query: vec![],
        kind: None,
        tags: vec![],
        deleted: false,
        favorites: false,
    })?
    .items()?;
    assert_eq!(list.len(), original.items.len());
    for old in &original.items {
        let files = old
            .fields
            .iter()
            .filter(|(_, f)| f.kind == FieldType::File)
            .map(|(n, _)| n.clone())
            .collect();
        let got = request(RequestCommand::ItemGet {
            vault: None,
            query: vec![old.id.to_string()],
            otp: true,
            ssh_private: true,
            files,
            deleted: false,
        })?
        .item()?;
        assert!(
            got.id == old.id.to_string() && got.kind == old.kind && got.favorite == old.favorite
        );
        for (name, expected) in &old.fields {
            let field = got.fields.iter().find(|f| f.name == *name);
            if passkeys::private(old, name) {
                assert!(field.is_none());
            } else {
                assert!(
                    field.is_some_and(
                        |f| f.kind == expected.kind.as_str() && f.value == *expected.value
                    ),
                    "stock field mismatch"
                );
            }
        }
    }
    request(RequestCommand::Stop)?;
    assert!(child.0.wait()?.success());
    println!(
        "B stock v48 opened and read {}/{} items, linked-login and sign-count exact, passkey private field withheld",
        list.len(),
        original.items.len()
    );
    Ok(())
}

#[test]
#[ignore = "requires the pre-499, post-499 and stock binaries"]
fn across_builds() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let pass = password();
    let original = fixture(&root.join("source"), pass.as_bytes())?;
    let args = [
        "export", "--home", "source", "--vault", "sample", "--out", "bundle",
    ];
    // The daemon was started with an absolute home, the CLI uses a relative one.
    let paths = daemon_paths(root, "source");
    fs::create_dir_all(paths.lock.parent().unwrap())?;
    let lock = File::create_new(&paths.lock)?;
    lock.try_lock()?;
    let busy = run_cli(binary("RESEED_PRE", root), &args, &pass)?;
    assert!(!busy.status.success() && !root.join("bundle").exists());
    assert!(busy.stderr.starts_with(b"error: daemon lock busy"));
    drop(lock);
    let refused = run_cli(binary("RESEED_POST", root), &args, &pass)?;
    assert!(!refused.status.success() && !root.join("bundle").exists());
    assert!(
        refused.stderr == b"error: cannot open source device\n"
            || refused.stderr == b"error: source vault unavailable or ambiguous\n"
    );
    println!("A source Remove=2 RotateRecovery=2 deleted=1, post-499 refused old vault");
    let exported = run_cli(binary("RESEED_PRE", root), &args, &pass)?;
    assert!(exported.status.success() && exported.stderr.is_empty());
    let imported = run_cli(
        binary("RESEED_POST", root),
        &[
            "import",
            "--bundle",
            "bundle",
            "--target-home",
            "target",
            "--device-name",
            "new",
            "--recovery-out",
            "kit",
            "--wipe-bundle",
        ],
        &pass,
    )?;
    assert!(imported.status.success() && imported.stderr.is_empty());
    assert!(!root.join("bundle").exists());
    let counts = format!(
        "items={} passkeys=1 links=1 files=2 bytes=512",
        original.items.len()
    );
    assert!(exported.stdout == format!("exported {counts}\n").as_bytes());
    assert!(imported.stdout == format!("verified {counts}\n").as_bytes());
    verify(
        &root.join("target"),
        pass.as_bytes(),
        &original,
        &root.join("kit"),
    )?;
    println!(
        "A verified {counts}, full parity, signature valid, counter 41 -> 42, members.log=2 (Create + Add), kit=24 words, wiped"
    );
    stock(root, &pass, &original)
}
