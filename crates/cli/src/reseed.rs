//! Offline bridge between incompatible membership logs. Only live Item views
//! cross this boundary. No frames, device metadata, peers or sync credentials.

mod snapshot;
#[cfg(test)]
mod tests;

use std::fs::{self, File};
use std::io::{self, IsTerminal, Read, Seek, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use deadbolt_client::Paths;
use deadbolt_core::v2::MemberOp;
use deadbolt_os::fs::{open_no_follow, open_read_no_follow, sync_dir, sync_file};

use crate::config::Environment;
use crate::daemon::session::{Loaded, clean_name};
use crate::disk::kdf;
use snapshot::Snapshot;

#[derive(clap::Subcommand)]
pub enum Command {
    /// Export --vault NAME_OR_ID. Pipe the source passphrase with --passphrase-stdin.
    Export {
        #[arg(long)]
        home: PathBuf,
        /// New encrypted file. Its authenticated header includes the vault name.
        #[arg(long)]
        out: PathBuf,
    },
    /// Use the piped bundle passphrase for the new device too. Requires --passphrase-stdin.
    Import {
        #[arg(long)]
        bundle: PathBuf,
        /// Must be empty or absent.
        #[arg(long)]
        target_home: PathBuf,
        #[arg(long)]
        device_name: String,
        /// Save the new recovery words in a new private file. Omit to discard them.
        #[arg(long)]
        recovery_out: Option<PathBuf>,
        /// Zero and unlink the bundle after verifying the new vault.
        #[arg(long)]
        wipe_bundle: bool,
    },
}

pub fn run(command: Command, vaults: Vec<String>, from_stdin: bool) -> Result<()> {
    ensure!(
        from_stdin && !io::stdin().is_terminal(),
        "pipe the passphrase with --passphrase-stdin"
    );
    let pass = crate::prompt::passphrase(true, false)?;
    let pass = pass.as_bytes();
    match command {
        Command::Export { home, out } => {
            ensure!(
                vaults.len() == 1 && !vaults[0].is_empty(),
                "supply exactly one --vault"
            );
            let snapshot = export(&home, &vaults[0], pass)?;
            publish(&out, &seal(&snapshot, pass)?)?;
            snapshot.summary("exported");
        }
        Command::Import {
            bundle,
            target_home,
            device_name,
            recovery_out,
            wipe_bundle,
        } => {
            ensure!(vaults.is_empty(), "import does not take --vault");
            let snapshot = import(
                &bundle,
                &target_home,
                &device_name,
                recovery_out.as_deref(),
                wipe_bundle,
                pass,
            )?;
            snapshot.summary("verified");
        }
    }
    Ok(())
}

// Match the normal daemon's lock even when --home differs from our environment.
// The pack also holds the device LOCK while open.
fn offline(home: &Path) -> Result<File> {
    let home = std::path::absolute(home)?;
    let current = Paths::get();
    let paths = if std::path::absolute(&current.data)? == home {
        current
    } else {
        Paths::from_vars(|key| match key {
            "DEADBOLT_HOME" => Some(home.as_os_str().into()),
            _ => std::env::var_os(key),
        })
    };
    let runtime = paths.lock.parent().context("no runtime directory")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(runtime)?;
    }
    #[cfg(windows)]
    deadbolt_os::fs::create_private_dir_all(runtime)?;
    deadbolt_client::paths::secure_dir(runtime)?;
    let file = open_no_follow(
        File::options().write(true).create(true).truncate(false),
        &paths.lock,
    )?;
    file.try_lock()
        .context("daemon lock busy, stop the daemon before reseeding")?;
    Ok(file)
}

fn export(home: &Path, query: &str, pass: &[u8]) -> Result<Snapshot> {
    ensure!(home.join("device").is_dir(), "source device missing");
    let _lock = offline(home)?;
    let loaded = Loaded::open(home, pass).context("cannot open source device")?;
    let id = loaded
        .resolve(Some(query))
        .context("source vault unavailable or ambiguous")?;
    Snapshot::capture(loaded.vault(&id))
}

// V1 header (all AAD): magic/version, fixed-size Argon2id header, one-byte
// name length, UTF-8 vault name. Then the slot cipher's nonce || ciphertext || tag.
const MAGIC: &[u8] = b"shuvbolt-reseed\x01";

fn seal(snapshot: &Snapshot, pass: &[u8]) -> Result<Vec<u8>> {
    let kdf = kdf::KdfHeader::generate(Environment::load().kdf)?;
    let mut out = MAGIC.to_vec();
    out.extend(kdf.encode());
    out.push(u8::try_from(snapshot.name.len())?);
    out.extend(snapshot.name.as_bytes());
    let plain = snapshot.encode()?;
    let encrypted = kdf::seal(&*kdf.derive(pass)?, &out, &plain)?;
    out.extend(encrypted);
    Ok(out)
}

fn open(bytes: &[u8], pass: &[u8]) -> Result<Snapshot> {
    let rest = bytes
        .strip_prefix(MAGIC)
        .context("unsupported reseed bundle")?;
    let (header, rest) = rest
        .split_at_checked(kdf::ENCODED_LEN)
        .context("short header")?;
    let kdf = kdf::KdfHeader::decode(header)?;
    let (&len, rest) = rest.split_first().context("missing name")?;
    let (name, sealed) = rest
        .split_at_checked(usize::from(len))
        .context("short name")?;
    let aad = &bytes[..bytes.len() - sealed.len()];
    let plain =
        kdf::open(&*kdf.derive(pass)?, aad, sealed).context("bundle authentication failed")?;
    Snapshot::decode(name, &plain)
}

// A dangling symlink occupies an output path too. Only absence is safe.
fn entry(path: &Path) -> io::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn import(
    bundle: &Path,
    home: &Path,
    device: &str,
    recovery: Option<&Path>,
    wipe: bool,
    pass: &[u8],
) -> Result<Snapshot> {
    let device = clean_name(device);
    ensure!(!device.is_empty(), "the device name cannot be empty");
    let _lock = offline(home)?;
    if let Some(meta) = entry(home)? {
        ensure!(
            meta.is_dir() && fs::read_dir(home)?.next().is_none(),
            "target home must be empty or absent"
        );
    }
    if let Some(path) = recovery {
        ensure!(entry(path)?.is_none(), "recovery output already exists");
    }
    let mut file = if wipe {
        open_no_follow(File::options().read(true).write(true), bundle)?
    } else {
        open_read_no_follow(bundle)?
    };
    let meta = file.metadata()?;
    ensure!(meta.is_file(), "expected a regular bundle file");
    #[cfg(unix)]
    if wipe {
        use std::os::unix::fs::MetadataExt;
        ensure!(meta.nlink() == 1, "refusing to wipe a hard-linked bundle");
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    let snapshot = open(&bytes, pass).context("cannot authenticate or decode bundle")?;
    drop(bytes);

    let mut loaded = Loaded::setup(home, pass, &device, Environment::load().kdf)
        .context("cannot initialize target device")?;
    let (id, kit) = loaded
        .create_vault_with_kit(&snapshot.name)
        .context("vault creation failed")?;
    snapshot
        .write(&mut loaded, id)
        .context("cannot restore all items")?;
    drop(loaded);

    let reopened = Loaded::open(home, pass).context("cannot reopen target device")?;
    ensure!(
        reopened.meta.default_vault == Some(id) && reopened.meta.device_name == device,
        "device verification failed"
    );
    let vault = reopened.held(&id).context("new vault unavailable")?;
    // A fresh membership log needs both the root Create and the device Add.
    let members = || vault.frames().filter_map(|f| f.member_body());
    ensure!(
        members().any(|b| matches!(b.op, Some(MemberOp::Create { .. })))
            && members().any(
                |b| matches!(&b.op, Some(MemberOp::Add { device, .. }) if *device == reopened.id)
            )
            && members().count() == 2,
        "unexpected membership history"
    );
    ensure!(
        snapshot == Snapshot::capture(vault)?,
        "live item verification failed"
    );
    sync_dir(home)?;
    sync_dir(parent(home))?;
    if let Some(path) = recovery {
        publish(path, kit.as_bytes()).context("cannot save recovery kit")?;
    }
    if wipe {
        file.rewind()?;
        let written = io::copy(&mut io::repeat(0).take(meta.len()), &mut file)?;
        ensure!(written == meta.len(), "short bundle wipe");
        sync_file(&file)?;
        unlink_wiped(bundle, &meta)?;
    }
    Ok(snapshot)
}

fn unlink_wiped(bundle: &Path, _opened: &fs::Metadata) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let current = fs::symlink_metadata(bundle)?;
        ensure!(
            (current.dev(), current.ino()) == (_opened.dev(), _opened.ino()),
            "bundle path changed, refusing to unlink"
        );
    }
    fs::remove_file(bundle)?;
    sync_dir(parent(bundle))?;
    Ok(())
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

#[cfg(windows)]
fn publish(path: &Path, bytes: &[u8]) -> Result<()> {
    use deadbolt_os::fs::{create_private_temp_file, delete_posix, persist_file_noclobber};
    let dir = parent(path);
    let (mut file, tmp) = create_private_temp_file(dir, ".reseed-")?;
    let result = (|| -> Result<()> {
        file.write_all(bytes)?;
        sync_file(&file)?;
        drop(file);
        persist_file_noclobber(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        drop(delete_posix(&tmp));
    }
    result
}

#[cfg(not(windows))]
fn publish(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = parent(path);
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(bytes)?;
    sync_file(tmp.as_file())?;
    tmp.persist_noclobber(path)
        .context("cannot publish private file without overwriting")?;
    sync_dir(dir)?;
    Ok(())
}
