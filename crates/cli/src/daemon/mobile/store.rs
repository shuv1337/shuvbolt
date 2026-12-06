//! On-disk registry (`phones.json`) and pre-sealed `DBMX` ciphertext cache
//! (`cache/<vault_id>/<phone_fp>.{dbmx,meta.json}`) under
//! `<data>/mobile-sync/`.
//!
//! Neither `phones.json` nor the cached `DBMX` files hold any daemon secret:
//! `phones.json` holds only public keys (`dbphone1…`, `dbauth1…`) and
//! authorized vault IDs, and each `.dbmx` blob is already sealed to that
//! phone's X25519 key. All files are written atomically with mode `0600` in
//! `0700` directories, so the loopback sync server can authenticate and serve
//! cached vaults even while the daemon is locked.
//!
//! An in-memory `Arc<PhoneRegistry>` behind an `RwLock` serves HTTP auth
//! lookups with zero disk I/O and zero contention with `.dbmx` cache writes.

use std::collections::BTreeSet;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use anyhow::{Context, Result, bail};
use deadbolt_proto::daemon::MobilePhoneInfo;
use serde::{Deserialize, Serialize};

use crate::lock;

const ROOT_DIR: &str = "mobile-sync";
const PHONES_FILE: &str = "phones.json";
const CACHE_DIR: &str = "cache";

/// A paired phone persisted in `phones.json` (public keys + metadata only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedPhone {
    pub fingerprint: String,
    pub name: String,
    pub phone_key: String,
    pub auth_key: String,
    pub vault_ids: Vec<String>,
    pub paired_unix: u64,
}

/// Non-secret metadata for one pre-sealed `DBMX` ciphertext blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheMeta {
    pub vault_id: String,
    pub vault_name: String,
    pub generation: u64,
    pub pack_hash: String,
    pub expires_unix: u64,
    pub sealed_unix: u64,
}

/// Immutable in-memory snapshot of `phones.json` for non-blocking HTTP auth.
#[derive(Debug, Default, Clone)]
pub struct PhoneRegistry {
    phones: Vec<PairedPhone>,
}

impl PhoneRegistry {
    pub fn find_by_auth_key(&self, auth_key: &str) -> Option<PairedPhone> {
        self.phones.iter().find(|p| p.auth_key == auth_key).cloned()
    }

    pub fn is_empty(&self) -> bool {
        self.phones.is_empty()
    }

    pub fn phones(&self) -> &[PairedPhone] {
        &self.phones
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct RegistryFile {
    #[serde(default = "default_version")]
    version: u32,
    #[serde(default)]
    phones: Vec<PairedPhone>,
}

fn default_version() -> u32 {
    1
}

/// Manages `phones.json` and `cache/` under `<data>/mobile-sync/`, serializing
/// file updates in-process so `.dbmx` and `.meta.json` are never read torn and
/// keeping an in-memory `Arc<PhoneRegistry>` for lock-free HTTP auth lookups.
pub struct MobileSyncStore {
    root: PathBuf,
    io: Mutex<()>,
    registry: RwLock<Arc<PhoneRegistry>>,
}

impl MobileSyncStore {
    pub fn new(data_dir: &Path) -> Self {
        let root = data_dir.join(ROOT_DIR);
        let initial = read_phones_from_path(&root.join(PHONES_FILE)).unwrap_or_default();
        Self {
            root,
            io: Mutex::new(()),
            registry: RwLock::new(Arc::new(PhoneRegistry { phones: initial })),
        }
    }

    fn phones_path(&self) -> PathBuf {
        self.root.join(PHONES_FILE)
    }

    fn cache_root(&self) -> PathBuf {
        self.root.join(CACHE_DIR)
    }

    fn cache_paths(&self, vault_id: &str, fingerprint: &str) -> Result<(PathBuf, PathBuf)> {
        validate_vault_id(vault_id)?;
        validate_fingerprint(fingerprint)?;
        let dir = self.cache_root().join(vault_id);
        Ok((
            dir.join(format!("{fingerprint}.dbmx")),
            dir.join(format!("{fingerprint}.meta.json")),
        ))
    }

    /// Returns a lock-free snapshot of the paired phone registry (zero disk I/O).
    pub fn registry_snapshot(&self) -> Arc<PhoneRegistry> {
        self.registry
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Reads all paired phones from the in-memory registry snapshot.
    pub fn list_phones(&self) -> Vec<PairedPhone> {
        self.registry_snapshot().phones().to_vec()
    }

    /// Finds a paired phone by its exact canonical `dbauth1…` key in memory.
    pub fn find_by_auth_key(&self, auth_key: &str) -> Option<PairedPhone> {
        self.registry_snapshot().find_by_auth_key(auth_key)
    }

    /// Pairs (or adds `vault_id` to) a phone in `phones.json` and refreshes
    /// the in-memory registry.
    pub fn upsert_phone(
        &self,
        fingerprint: String,
        name: String,
        phone_key: String,
        auth_key: String,
        vault_id: String,
        now_unix: u64,
    ) -> Result<PairedPhone> {
        validate_vault_id(&vault_id)?;
        validate_fingerprint(&fingerprint)?;
        let _guard = lock(&self.io);
        let mut phones = self.read_phones_unlocked()?;
        if let Some(existing) = phones
            .iter_mut()
            .find(|p| p.fingerprint == fingerprint || p.auth_key == auth_key)
        {
            if existing.fingerprint != fingerprint || existing.auth_key != auth_key {
                bail!(
                    "a phone with conflicting encryption or auth key is already paired as '{}'; \
                     revoke it first",
                    existing.name
                );
            }
            existing.name = name;
            existing.phone_key = phone_key;
            if !existing.vault_ids.iter().any(|id| id == &vault_id) {
                existing.vault_ids.push(vault_id);
                existing.vault_ids.sort();
            }
            let updated = existing.clone();
            self.write_phones_unlocked(&phones)?;
            return Ok(updated);
        }
        let entry = PairedPhone {
            fingerprint,
            name,
            phone_key,
            auth_key,
            vault_ids: vec![vault_id],
            paired_unix: now_unix,
        };
        phones.push(entry.clone());
        phones.sort_by(|a, b| (&a.name, &a.fingerprint).cmp(&(&b.name, &b.fingerprint)));
        self.write_phones_unlocked(&phones)?;
        Ok(entry)
    }

    /// Revokes a paired phone (or removes one `vault_id` from it when `Some`),
    /// deleting all matching cached `.dbmx` and `.meta.json` files and updating
    /// the in-memory registry.
    pub fn revoke_phone(&self, selector: &str, vault_id: Option<&str>) -> Result<(String, String)> {
        let query = selector.trim();
        if query.is_empty() {
            bail!("phone selector cannot be empty");
        }
        let _guard = lock(&self.io);
        let mut phones = self.read_phones_unlocked()?;
        let matched = find_matching_index(&phones, query)?;
        let fingerprint = phones[matched].fingerprint.clone();
        let name = phones[matched].name.clone();

        match vault_id {
            Some(vid) => {
                let target_vault = resolve_phone_vault(&phones[matched].vault_ids, vid)?;
                phones[matched].vault_ids.retain(|id| id != &target_vault);
                self.remove_cache_entry_unlocked(&target_vault, &fingerprint);
                if phones[matched].vault_ids.is_empty() {
                    phones.remove(matched);
                }
            }
            None => {
                let removed = phones.remove(matched);
                for vid in &removed.vault_ids {
                    self.remove_cache_entry_unlocked(vid, &fingerprint);
                }
                self.purge_phone_cache_unlocked(&fingerprint);
            }
        }
        self.write_phones_unlocked(&phones)?;
        Ok((fingerprint, name))
    }

    /// Removes any vault ID not in `retained_vaults` from all phone records in
    /// `phones.json` (dropping phones whose vault list becomes empty) and
    /// deletes `cache/<vault_id>/` for every removed vault.
    pub fn prune_vaults_not_in(&self, retained_vaults: &BTreeSet<String>) -> Result<usize> {
        let _guard = lock(&self.io);
        let mut phones = self.read_phones_unlocked()?;
        let mut pruned_vaults: BTreeSet<String> = BTreeSet::new();
        let mut changed = false;

        for phone in &mut phones {
            let before = phone.vault_ids.len();
            phone.vault_ids.retain(|vid| {
                if retained_vaults.contains(vid) {
                    true
                } else {
                    pruned_vaults.insert(vid.clone());
                    false
                }
            });
            if phone.vault_ids.len() != before {
                changed = true;
            }
        }
        let phones_before = phones.len();
        phones.retain(|p| !p.vault_ids.is_empty());
        if phones.len() != phones_before {
            changed = true;
        }
        let retained_pairs: BTreeSet<(String, String)> = phones
            .iter()
            .flat_map(|p| {
                p.vault_ids
                    .iter()
                    .map(|vid| (vid.clone(), p.fingerprint.clone()))
            })
            .collect();

        // Remove cache directories for every pruned vault and any orphaned
        // vault directories or per-phone cache files while leaving live
        // paired `(vault_id, fingerprint)` entries (and in-flight `.tmp`
        // staging files) untouched.
        for vid in &pruned_vaults {
            if validate_vault_id(vid).is_ok() {
                fs::remove_dir_all(self.cache_root().join(vid)).ok();
            }
        }
        if let Ok(entries) = fs::read_dir(self.cache_root()) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir()
                    && let Some(name) = path.file_name().and_then(|n| n.to_str())
                {
                    if !retained_vaults.contains(name) {
                        fs::remove_dir_all(&path).ok();
                        pruned_vaults.insert(name.to_owned());
                    } else if let Ok(files) = fs::read_dir(&path) {
                        for file in files.flatten() {
                            let file_path = file.path();
                            let Some(fname) = file_path.file_name().and_then(|n| n.to_str()) else {
                                continue;
                            };
                            let fp = fname
                                .strip_suffix(".dbmx")
                                .or_else(|| fname.strip_suffix(".meta.json"));
                            if let Some(fp) = fp
                                && !retained_pairs.contains(&(name.to_owned(), fp.to_owned()))
                            {
                                fs::remove_file(&file_path).ok();
                            }
                        }
                        fs::remove_dir(&path).ok();
                    }
                }
            }
        }

        if changed {
            self.write_phones_unlocked(&phones)?;
        }
        Ok(pruned_vaults.len())
    }

    /// Reads the cached `.meta.json` (only if the companion `.dbmx` also exists).
    pub fn read_cache_meta(&self, vault_id: &str, fingerprint: &str) -> Result<Option<CacheMeta>> {
        let _guard = lock(&self.io);
        self.read_cache_meta_unlocked(vault_id, fingerprint)
    }

    /// Reads both `.meta.json` and `.dbmx` atomically under the store lock.
    pub fn read_cache(
        &self,
        vault_id: &str,
        fingerprint: &str,
    ) -> Result<Option<(CacheMeta, Vec<u8>)>> {
        let _guard = lock(&self.io);
        let (dbmx_path, meta_path) = self.cache_paths(vault_id, fingerprint)?;
        let meta_bytes = match fs::read(&meta_path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("reading {}", meta_path.display())),
        };
        let meta: CacheMeta = match serde_json::from_slice(&meta_bytes) {
            Ok(meta) => meta,
            Err(_) => return Ok(None),
        };
        let dbmx = match fs::read(&dbmx_path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("reading {}", dbmx_path.display())),
        };
        Ok(Some((meta, dbmx)))
    }

    /// Writes `.dbmx` and `.meta.json` atomically (`0600`), re-checking under
    /// the `io` lock that `auth_key` is still authorized for `meta.vault_id`
    /// before renaming into place so a concurrent revoke cannot be resurrected.
    /// Returns `Ok(true)` if committed, or `Ok(false)` if skipped due to revoke.
    pub fn write_cache(
        &self,
        meta: &CacheMeta,
        fingerprint: &str,
        auth_key: &str,
        dbmx: &[u8],
    ) -> Result<bool> {
        let (dbmx_path, meta_path) = self.cache_paths(&meta.vault_id, fingerprint)?;
        let meta_json = serde_json::to_vec_pretty(meta).context("serializing cache metadata")?;

        // Stage temp files before taking the `io` lock so large writes do not
        // hold the mutex, then atomically verify pairing and commit under `io`.
        let parent = dbmx_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let dbmx_tmp = stage_temp_0600(parent, dbmx)?;
        let meta_tmp = match stage_temp_0600(parent, &meta_json) {
            Ok(path) => path,
            Err(error) => {
                fs::remove_file(&dbmx_tmp).ok();
                return Err(error);
            }
        };

        let _guard = lock(&self.io);
        let still_paired = self.read_phones_unlocked()?.iter().any(|p| {
            p.auth_key == auth_key
                && p.fingerprint == fingerprint
                && p.vault_ids.iter().any(|v| v == &meta.vault_id)
        });
        if !still_paired {
            fs::remove_file(&dbmx_tmp).ok();
            fs::remove_file(&meta_tmp).ok();
            fs::remove_dir(parent).ok();
            return Ok(false);
        }

        let committed = (|| -> Result<()> {
            fs::rename(&dbmx_tmp, &dbmx_path)
                .with_context(|| format!("renaming to {}", dbmx_path.display()))?;
            fs::rename(&meta_tmp, &meta_path)
                .with_context(|| format!("renaming to {}", meta_path.display()))?;
            deadbolt_os::fs::sync_dir(parent)
                .with_context(|| format!("syncing {}", parent.display()))
        })();
        if committed.is_err() {
            fs::remove_file(&dbmx_tmp).ok();
            fs::remove_file(&meta_tmp).ok();
        }
        committed?;
        Ok(true)
    }

    /// Converts a `PairedPhone` into the protocol's `MobilePhoneInfo`, attaching
    /// cache generation/expiry summary (for `vault_filter`, or across its vaults).
    pub fn to_phone_info(
        &self,
        phone: &PairedPhone,
        vault_filter: Option<&str>,
    ) -> MobilePhoneInfo {
        let _guard = lock(&self.io);
        let mut cached_generation: Option<u64> = None;
        let mut cached_expires_unix: Option<u64> = None;
        let iter = phone
            .vault_ids
            .iter()
            .filter(|id| vault_filter.is_none_or(|f| id.as_str() == f));
        for vid in iter {
            if let Ok(Some(meta)) = self.read_cache_meta_unlocked(vid, &phone.fingerprint) {
                cached_generation = Some(
                    cached_generation.map_or(meta.generation, |prev| prev.max(meta.generation)),
                );
                cached_expires_unix = Some(
                    cached_expires_unix
                        .map_or(meta.expires_unix, |prev| prev.min(meta.expires_unix)),
                );
            }
        }
        MobilePhoneInfo {
            fingerprint: phone.fingerprint.clone(),
            name: phone.name.clone(),
            phone_key: phone.phone_key.clone(),
            auth_key: phone.auth_key.clone(),
            vaults: phone.vault_ids.clone(),
            paired_unix: phone.paired_unix,
            cached_generation,
            cached_expires_unix,
        }
    }

    fn read_phones_unlocked(&self) -> Result<Vec<PairedPhone>> {
        read_phones_from_path(&self.phones_path())
    }

    fn write_phones_unlocked(&self, phones: &[PairedPhone]) -> Result<()> {
        let file = RegistryFile {
            version: 1,
            phones: phones.to_vec(),
        };
        let body = serde_json::to_vec_pretty(&file).context("serializing phones.json")?;
        write_atomic_0600(&self.phones_path(), &body)?;
        *self.registry.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(PhoneRegistry {
            phones: phones.to_vec(),
        });
        Ok(())
    }

    fn read_cache_meta_unlocked(
        &self,
        vault_id: &str,
        fingerprint: &str,
    ) -> Result<Option<CacheMeta>> {
        let (dbmx_path, meta_path) = self.cache_paths(vault_id, fingerprint)?;
        if !dbmx_path.exists() {
            return Ok(None);
        }
        let bytes = match fs::read(&meta_path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("reading {}", meta_path.display())),
        };
        match serde_json::from_slice(&bytes) {
            Ok(meta) => Ok(Some(meta)),
            Err(_) => Ok(None),
        }
    }

    fn remove_cache_entry_unlocked(&self, vault_id: &str, fingerprint: &str) {
        if let Ok((dbmx_path, meta_path)) = self.cache_paths(vault_id, fingerprint) {
            fs::remove_file(&dbmx_path).ok();
            fs::remove_file(&meta_path).ok();
            if let Some(dir) = dbmx_path.parent() {
                fs::remove_dir(dir).ok();
            }
        }
    }

    fn purge_phone_cache_unlocked(&self, fingerprint: &str) {
        let Ok(entries) = fs::read_dir(self.cache_root()) else {
            return;
        };
        for entry in entries.flatten() {
            let dir = entry.path();
            if dir.is_dir() {
                fs::remove_file(dir.join(format!("{fingerprint}.dbmx"))).ok();
                fs::remove_file(dir.join(format!("{fingerprint}.meta.json"))).ok();
                fs::remove_dir(&dir).ok();
            }
        }
    }
}

fn read_phones_from_path(path: &Path) -> Result<Vec<PairedPhone>> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let file: RegistryFile =
        serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", path.display()))?;
    Ok(file.phones)
}

fn find_matching_index(phones: &[PairedPhone], query: &str) -> Result<usize> {
    let lower = query.to_ascii_lowercase();
    if let Some(idx) = phones
        .iter()
        .position(|p| p.fingerprint.eq_ignore_ascii_case(query) || p.auth_key == lower)
    {
        return Ok(idx);
    }
    let name_matches: Vec<usize> = phones
        .iter()
        .enumerate()
        .filter(|(_, p)| p.name.eq_ignore_ascii_case(query))
        .map(|(i, _)| i)
        .collect();
    if name_matches.len() == 1 {
        return Ok(name_matches[0]);
    }
    if name_matches.len() > 1 {
        bail!("multiple paired phones match '{query}'; specify the fingerprint");
    }
    let prefix_matches: Vec<usize> = phones
        .iter()
        .enumerate()
        .filter(|(_, p)| p.fingerprint.to_ascii_lowercase().starts_with(&lower))
        .map(|(i, _)| i)
        .collect();
    match prefix_matches.as_slice() {
        [idx] => Ok(*idx),
        [] => bail!("no paired phone matches '{query}'"),
        _ => bail!("multiple paired phones match prefix '{query}'; specify the full fingerprint"),
    }
}

fn resolve_phone_vault(vault_ids: &[String], query: &str) -> Result<String> {
    let lower = query.trim().to_ascii_lowercase();
    if let Some(exact) = vault_ids.iter().find(|id| id.eq_ignore_ascii_case(&lower)) {
        return Ok(exact.clone());
    }
    let prefixes: Vec<&String> = vault_ids
        .iter()
        .filter(|id| id.starts_with(&lower))
        .collect();
    match prefixes.as_slice() {
        [id] => Ok((*id).clone()),
        [] => bail!("that phone is not paired to vault '{query}'"),
        _ => bail!("ambiguous vault prefix '{query}'"),
    }
}

fn validate_vault_id(vault_id: &str) -> Result<()> {
    if vault_id.len() != 64
        || !vault_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        bail!("invalid vault id");
    }
    Ok(())
}

fn validate_fingerprint(fp: &str) -> Result<()> {
    if fp.is_empty()
        || fp.len() > 32
        || !fp
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f' | b'-'))
    {
        bail!("invalid phone fingerprint");
    }
    Ok(())
}

/// Writes `bytes` to a unique `0600` temp file under `parent` (created `0700`)
/// and syncs its contents to disk.
fn stage_temp_0600(parent: &Path, bytes: &[u8]) -> Result<PathBuf> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)
        .with_context(|| format!("creating {}", parent.display()))?;
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nth = NEXT.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".tmp-{}-{nth}", std::process::id()));
    let written = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("writing {}", tmp.display()))?;
        file.write_all(bytes)
            .with_context(|| format!("writing {}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("syncing {}", tmp.display()))
    })();
    if written.is_err() {
        fs::remove_file(&tmp).ok();
    }
    written?;
    Ok(tmp)
}

/// Atomically writes `bytes` to `path` with mode `0600` (parent dirs `0700`),
/// syncing file contents and the parent directory.
fn write_atomic_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp = stage_temp_0600(parent, bytes)?;
    let committed = (|| -> Result<()> {
        fs::rename(&tmp, path).with_context(|| format!("renaming to {}", path.display()))?;
        deadbolt_os::fs::sync_dir(parent).with_context(|| format!("syncing {}", parent.display()))
    })();
    if committed.is_err() {
        fs::remove_file(&tmp).ok();
    }
    committed
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    const VAULT_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const VAULT_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn registry_and_cache_write_0600_and_revoke_cleans_up() {
        let dir = tempfile::tempdir().unwrap();
        let store = MobileSyncStore::new(dir.path());

        let phone = store
            .upsert_phone(
                "1234-abcd".into(),
                "Kyle's iPhone".into(),
                "dbphone1example".into(),
                "dbauth1example".into(),
                VAULT_A.into(),
                1_700_000_000,
            )
            .unwrap();
        assert_eq!(phone.vault_ids, vec![VAULT_A]);
        assert!(store.find_by_auth_key("dbauth1example").is_some());

        // Adding a second vault appends to the existing phone entry.
        let phone = store
            .upsert_phone(
                "1234-abcd".into(),
                "Kyle's iPhone".into(),
                "dbphone1example".into(),
                "dbauth1example".into(),
                VAULT_B.into(),
                1_700_000_010,
            )
            .unwrap();
        assert_eq!(phone.vault_ids, vec![VAULT_A, VAULT_B]);

        // Check phones.json permissions.
        let mode = fs::metadata(dir.path().join("mobile-sync/phones.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        // Write cache entries for both vaults.
        for (vid, generation) in [(VAULT_A, 1u64), (VAULT_B, 2u64)] {
            let meta = CacheMeta {
                vault_id: vid.into(),
                vault_name: "personal".into(),
                generation,
                pack_hash: "cc".repeat(32),
                expires_unix: 1_702_000_000,
                sealed_unix: 1_700_000_020,
            };
            assert!(
                store
                    .write_cache(&meta, "1234-abcd", "dbauth1example", b"DBMX...")
                    .unwrap()
            );
        }
        let dbmx_mode = fs::metadata(
            dir.path()
                .join(format!("mobile-sync/cache/{VAULT_A}/1234-abcd.dbmx")),
        )
        .unwrap()
        .permissions()
        .mode()
            & 0o777;
        assert_eq!(dbmx_mode, 0o600);

        let (meta, bytes) = store.read_cache(VAULT_A, "1234-abcd").unwrap().unwrap();
        assert_eq!(meta.generation, 1);
        assert_eq!(bytes, b"DBMX...");

        // Revoking a single vault keeps the phone for the remaining vault and removes only VAULT_A cache.
        store.revoke_phone("Kyle's iPhone", Some(VAULT_A)).unwrap();
        assert!(store.read_cache(VAULT_A, "1234-abcd").unwrap().is_none());
        assert!(store.read_cache(VAULT_B, "1234-abcd").unwrap().is_some());
        assert_eq!(store.list_phones()[0].vault_ids, vec![VAULT_B]);

        // Full revoke removes phone and all remaining cache.
        store.revoke_phone("1234-abcd", None).unwrap();
        assert!(store.list_phones().is_empty());
        assert!(store.find_by_auth_key("dbauth1example").is_none());
        assert!(store.read_cache(VAULT_B, "1234-abcd").unwrap().is_none());
    }

    #[test]
    fn write_cache_after_revoke_does_not_recreate_dbmx() {
        let dir = tempfile::tempdir().unwrap();
        let store = MobileSyncStore::new(dir.path());
        store
            .upsert_phone(
                "1234-abcd".into(),
                "iPhone".into(),
                "dbphone1example".into(),
                "dbauth1example".into(),
                VAULT_A.into(),
                1_700_000_000,
            )
            .unwrap();
        store.revoke_phone("1234-abcd", None).unwrap();

        let meta = CacheMeta {
            vault_id: VAULT_A.into(),
            vault_name: "personal".into(),
            generation: 1,
            pack_hash: "aa".repeat(32),
            expires_unix: 1_702_000_000,
            sealed_unix: 1_700_000_010,
        };
        let committed = store
            .write_cache(&meta, "1234-abcd", "dbauth1example", b"DBMX...")
            .unwrap();
        assert!(!committed, "revoked phone cache write must be skipped");
        assert!(store.read_cache(VAULT_A, "1234-abcd").unwrap().is_none());
        assert!(
            !dir.path()
                .join(format!("mobile-sync/cache/{VAULT_A}/1234-abcd.dbmx"))
                .exists()
        );
    }

    #[test]
    fn prune_vaults_removes_missing_vaults_and_cache_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let store = MobileSyncStore::new(dir.path());
        store
            .upsert_phone(
                "1234-abcd".into(),
                "iPhone".into(),
                "dbphone1example".into(),
                "dbauth1example".into(),
                VAULT_A.into(),
                1_700_000_000,
            )
            .unwrap();
        store
            .upsert_phone(
                "1234-abcd".into(),
                "iPhone".into(),
                "dbphone1example".into(),
                "dbauth1example".into(),
                VAULT_B.into(),
                1_700_000_000,
            )
            .unwrap();
        for vid in [VAULT_A, VAULT_B] {
            let meta = CacheMeta {
                vault_id: vid.into(),
                vault_name: "v".into(),
                generation: 1,
                pack_hash: "dd".repeat(32),
                expires_unix: 1_702_000_000,
                sealed_unix: 1_700_000_010,
            };
            store
                .write_cache(&meta, "1234-abcd", "dbauth1example", b"DBMX")
                .unwrap();
        }

        // Retain only VAULT_B -> VAULT_A pruned from phones.json and cache/.
        let retained: BTreeSet<String> = [VAULT_B.to_owned()].into_iter().collect();
        let pruned = store.prune_vaults_not_in(&retained).unwrap();
        assert_eq!(pruned, 1);
        assert_eq!(store.list_phones()[0].vault_ids, vec![VAULT_B]);
        assert!(
            !dir.path()
                .join(format!("mobile-sync/cache/{VAULT_A}"))
                .exists()
        );
        assert!(store.read_cache(VAULT_B, "1234-abcd").unwrap().is_some());

        // Retain nothing -> phone entry removed too and VAULT_B cache removed.
        let pruned_all = store.prune_vaults_not_in(&BTreeSet::new()).unwrap();
        assert_eq!(pruned_all, 1);
        assert!(store.list_phones().is_empty());
        assert!(
            !dir.path()
                .join(format!("mobile-sync/cache/{VAULT_B}"))
                .exists()
        );
    }
}
