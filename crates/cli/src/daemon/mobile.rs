//! Mobile export (`mobile-export`) and authenticated E2EE mobile sync
//! (`mobile-pair`, `mobile-list`, `mobile-revoke`, pre-sealed `DBMX` cache,
//! and loopback HTTP/1.1 sync server).
//!
//! This device checkpoints the vault so its newest pack holds everything,
//! derives that pack's viewer keys (`K_pack`, `K_ix`: never `K_e` or
//! `D_sign`), and seals them to the phone's X25519 key with the pack
//! alongside (`deadbolt_viewer::transfer`).

pub(crate) mod auth;
pub(crate) mod server;
pub(crate) mod store;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use data_encoding::BASE64;
use deadbolt_core::VaultId;
use deadbolt_core::v2::EpochId;
use deadbolt_engine::Changes;
use deadbolt_pack::PackHeader;
use deadbolt_viewer::{
    ViewerKeyBundle, parse_phone_key, phone_key_fingerprint, phone_key_text, seal_export,
};
use serde::Serialize;
use tracing::warn;

use self::auth::parse_auth_key;
use self::server::etag_matches;
use self::store::{CacheMeta, PairedPhone};
use super::Daemon;
use super::session::{Session, clean_name};
use crate::config::Config;
use crate::lock;
use crate::protocol::{Command, ErrorCode, Reply};

/// How long a phone's keys open its pack: past this it asks for a new export.
pub const EXPORT_DAYS: u64 = 30;

/// Re-seal proactively when cached keys have 7 days or fewer remaining.
pub const RENEW_WINDOW_SECS: u64 = 7 * 24 * 60 * 60;

/// Conservative cooldown between edit-triggered background cache refreshes so
/// ordinary edits do not checkpoint on every keystroke or item write.
const CACHE_REFRESH_COOLDOWN: Duration = Duration::from_secs(60);

/// The largest pack an export carries, so its base64 fits in one reply line
/// ([`crate::protocol::MAX_LINE`]).
const MAX_PACK: usize = 40 * 1024 * 1024;

/// One vault entry returned by `GET /v1/vaults`.
#[derive(Debug, Clone, Serialize)]
pub(super) struct VaultSummary {
    pub id: String,
    pub name: String,
    pub generation: u64,
    pub pack_hash: String,
    pub expires_unix: u64,
    pub cached: bool,
}

/// Outcome of `GET /v1/vaults/<vault_id>/export`.
pub(super) enum ExportOutcome {
    NotModified {
        meta: CacheMeta,
        cached: bool,
    },
    Data {
        meta: CacheMeta,
        dbmx: Vec<u8>,
        cached: bool,
    },
    LockedNoCache,
    VaultUnavailable,
}

struct SealedPack {
    meta: CacheMeta,
    dbmx: Vec<u8>,
}

/// Ensures `vault_id` has an up-to-date checkpoint pack in `session` when
/// `force_checkpoint` is true or there are uncommitted WAL frames above the
/// current base checkpoint, then seals a `DBMX` blob for `phone_key`.
fn seal_vault_for_phone(
    s: &mut Session,
    id: VaultId,
    phone_key: &str,
    force_checkpoint: bool,
    now_unix: u64,
) -> Result<SealedPack> {
    let phone = parse_phone_key(phone_key).context("reading the phone key")?;
    let needs_checkpoint = force_checkpoint
        || s.vault(&id).base().is_none()
        || s.vault(&id).tail_size().0 > 1
        || s.store.load_pack(id)?.is_none();
    if needs_checkpoint {
        s.checkpoint(id).context("checkpointing the vault")?;
    }
    let pack = s
        .store
        .load_pack(id)?
        .context("the vault has no pack after its checkpoint")?;
    if pack.len() > MAX_PACK {
        bail!("the vault's pack is too large for a mobile export");
    }
    let header = PackHeader::decode(&pack).context("reading the pack")?;
    let key = s
        .vault(&id)
        .epoch_key(&EpochId::from_bytes(header.epoch))
        .context("no key for the pack's epoch")?
        .clone();
    let kem = s.author().keys().kem_public();
    let expires_unix = now_unix.saturating_add(EXPORT_DAYS * 24 * 60 * 60);
    let bundle = ViewerKeyBundle::derive_for_pack(&key, &header, &kem, expires_unix);
    let dbmx = seal_export(&bundle, &phone, &pack)?;
    let pack_hash = blake3::hash(&pack).to_hex().to_string();
    let vault_name = s.vault_info(&id).name;
    Ok(SealedPack {
        meta: CacheMeta {
            vault_id: id.to_string(),
            vault_name,
            generation: header.generation,
            pack_hash,
            expires_unix,
            sealed_unix: now_unix,
        },
        dbmx,
    })
}

impl Daemon {
    pub(super) fn mobile_command(&self, command: Command) -> Result<Reply> {
        match command {
            Command::MobileExport { vault, phone_key } => self.mobile_export(vault, &phone_key),
            Command::MobilePair {
                vault,
                name,
                phone_key,
                auth_key,
            } => self.mobile_pair(vault, name, &phone_key, &auth_key),
            Command::MobileList { vault } => self.mobile_list(vault),
            Command::MobileRevoke { vault, phone } => self.mobile_revoke(vault, &phone),
            _ => bail!("not a mobile command"),
        }
    }

    fn mobile_export(&self, vault: Option<String>, phone_key: &str) -> Result<Reply> {
        let phone = parse_phone_key(phone_key).context("reading the phone key")?;
        let now = super::session::now();
        self.with(|s| {
            let id = s.resolve(vault.as_deref())?;
            let sealed = seal_vault_for_phone(s, id, phone_key, true, now)?;
            Ok(Reply::MobileExport {
                vault: s.vault_info(&id),
                export: BASE64.encode(&sealed.dbmx),
                generation: sealed.meta.generation,
                expires_unix: sealed.meta.expires_unix,
                fingerprint: phone_key_fingerprint(&phone),
            })
        })
    }

    fn mobile_pair(
        &self,
        vault: Option<String>,
        name: String,
        phone_key: &str,
        auth_key: &str,
    ) -> Result<Reply> {
        let clean = clean_name(&name);
        if clean.is_empty() {
            bail!("the phone name cannot be empty");
        }
        let phone_pub = parse_phone_key(phone_key).context("reading the phone key")?;
        let canonical_phone = phone_key_text(&phone_pub);
        let fingerprint = phone_key_fingerprint(&phone_pub);
        let (_, canonical_auth) = parse_auth_key(auth_key).context("reading the auth key")?;
        let now = super::session::now();
        let config = Config::load(&self.paths.config).unwrap_or_default();
        let cache_enabled = config.mobile_sync_cache_enabled();

        let (vault_info, sealed) = self.with(|s| {
            let id = s.resolve(vault.as_deref())?;
            let sealed = if cache_enabled {
                Some(seal_vault_for_phone(s, id, &canonical_phone, true, now)?)
            } else {
                None
            };
            Ok((s.vault_info(&id), sealed))
        })?;

        let paired = self.mobile_store.upsert_phone(
            fingerprint.clone(),
            clean,
            canonical_phone,
            canonical_auth.clone(),
            vault_info.id.clone(),
            now,
        )?;

        if let Some(sealed) = sealed {
            self.mobile_store
                .write_cache(&sealed.meta, &fingerprint, &canonical_auth, &sealed.dbmx)
                .context("seeding mobile sync cache")?;
        }

        let phone_info = self
            .mobile_store
            .to_phone_info(&paired, Some(&vault_info.id));
        Ok(Reply::MobilePaired {
            phone: phone_info,
            vault: vault_info,
            sync_url: config.mobile_sync_url(),
        })
    }

    fn mobile_list(&self, vault: Option<String>) -> Result<Reply> {
        let vault_id = match vault.as_deref() {
            None => None,
            Some(v) => Some(self.resolve_vault_id_optional_unlock(v)?),
        };
        let config = Config::load(&self.paths.config).unwrap_or_default();
        let phones = self
            .mobile_store
            .list_phones()
            .into_iter()
            .filter(|p| {
                vault_id
                    .as_deref()
                    .is_none_or(|vid| p.vault_ids.iter().any(|id| id == vid))
            })
            .map(|p| self.mobile_store.to_phone_info(&p, vault_id.as_deref()))
            .collect();
        Ok(Reply::MobilePhones {
            phones,
            bind: config.mobile_sync_bind.map(|addr| addr.to_string()),
            sync_url: config.mobile_sync_url(),
        })
    }

    fn mobile_revoke(&self, vault: Option<String>, phone: &str) -> Result<Reply> {
        let vault_id = match vault.as_deref() {
            None => None,
            Some(v) => Some(self.resolve_vault_id_optional_unlock(v)?),
        };
        let (fingerprint, name) = self.mobile_store.revoke_phone(phone, vault_id.as_deref())?;
        Ok(Reply::MobileRevoked { fingerprint, name })
    }

    /// Resolves a vault selector when unlocked; while locked accepts a full or
    /// prefix hex vault ID directly.
    fn resolve_vault_id_optional_unlock(&self, selector: &str) -> Result<String> {
        match self.with(|s| Ok(s.resolve(Some(selector))?.to_string())) {
            Ok(id) => Ok(id),
            Err(error)
                if matches!(
                    crate::client::code(&error),
                    Some(ErrorCode::Locked | ErrorCode::NotInitialized)
                ) =>
            {
                let trimmed = selector.trim().to_ascii_lowercase();
                if !trimmed.is_empty()
                    && trimmed.len() <= 64
                    && trimmed
                        .bytes()
                        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                {
                    Ok(trimmed)
                } else {
                    Err(error)
                }
            }
            Err(error) => Err(error),
        }
    }

    /// Marks vaults touched by `changes` so the background cache refresher
    /// prunes removed vaults promptly and updates pre-sealed `DBMX` blobs on
    /// its conservative cooldown.
    pub(super) fn notify_mobile_cache(&self, changes: &Changes) {
        let mut wake = false;
        if changes.vaults || !changes.devices.is_empty() {
            self.mobile_prune_pending.store(true, Ordering::SeqCst);
            wake = true;
        }
        if !changes.items.is_empty() || !changes.edits.is_empty() {
            let mut dirty = lock(&self.mobile_dirty);
            dirty.extend(changes.items.iter().copied());
            dirty.extend(changes.edits.iter().copied());
            wake = true;
        }
        if wake {
            self.mobile_refresh.notify_one();
        }
    }

    /// Removes any vault this device no longer holds (or was removed from) out
    /// of `phones.json` and deletes its `cache/<vault_id>/` directory.
    ///
    /// Runs under `self.with` (preserving the `session -> mobile_store.io` lock
    /// order) so a concurrent vault creation or `MobilePair` cannot slip
    /// between snapshotting live vault IDs and pruning the mobile store.
    pub(super) fn prune_missing_mobile_vaults(&self) {
        if self.mobile_store.registry_snapshot().is_empty() {
            return;
        }
        let result = self.with(|s| {
            let mut retained: BTreeSet<String> = s
                .vaults
                .iter()
                .filter(|(_, v)| v.is_member(&s.id))
                .map(|(id, _)| id.to_string())
                .collect();
            retained.extend(s.unavailable.keys().map(ToString::to_string));
            self.mobile_store.prune_vaults_not_in(&retained)
        });
        if let Err(error) = result
            && !matches!(
                crate::client::code(&error),
                Some(ErrorCode::Locked | ErrorCode::NotInitialized)
            )
        {
            warn!("pruning removed vaults from mobile sync registry failed: {error:#}");
        }
    }

    /// Flushes pending vault prunes and dirty vaults into the locked-daemon
    /// `.dbmx` cache right before locking so recent edits stay available to
    /// paired phones while locked without scanning untouched vaults.
    pub(super) async fn refresh_mobile_caches_before_lock(self: &Arc<Self>) {
        let prune = self.mobile_prune_pending.swap(false, Ordering::SeqCst);
        let dirty: BTreeSet<VaultId> = std::mem::take(&mut *lock(&self.mobile_dirty));
        if (dirty.is_empty() && !prune) || self.mobile_store.registry_snapshot().is_empty() {
            return;
        }
        let daemon = self.clone();
        if let Err(error) = tokio::task::spawn_blocking(move || {
            if prune {
                daemon.prune_missing_mobile_vaults();
            }
            if !dirty.is_empty() {
                daemon.refresh_mobile_cache_for(Some(&dirty));
            }
        })
        .await
        {
            warn!("pre-lock mobile sync cache refresh task failed: {error}");
        }
    }

    /// Builds the `/v1/vaults` listing for an authenticated `phone`.
    pub(super) fn mobile_vault_summaries(&self, phone: &PairedPhone) -> Vec<VaultSummary> {
        let now = super::session::now();
        let live = self.with(|s| {
            let mut map = std::collections::HashMap::new();
            for vid in &phone.vault_ids {
                let Some(id) = VaultId::from_hex(vid) else {
                    continue;
                };
                if s.held(&id).is_none() || !s.vault(&id).is_member(&s.id) {
                    continue;
                }
                let info = s.vault_info(&id);
                let pack_info = s.store.load_pack(id).ok().flatten().and_then(|pack| {
                    let header = PackHeader::decode(&pack)?;
                    let hash = blake3::hash(&pack).to_hex().to_string();
                    Some((header.generation, hash))
                });
                map.insert(vid.clone(), (info.name, pack_info));
            }
            Ok(map)
        });

        match live {
            Ok(live_names) => phone
                .vault_ids
                .iter()
                .filter_map(|vid| {
                    let (live_name, pack_info) = live_names.get(vid)?;
                    let cache = self
                        .mobile_store
                        .read_cache_meta(vid, &phone.fingerprint)
                        .ok()
                        .flatten();
                    let valid_cache = cache.as_ref().filter(|m| m.expires_unix > now);
                    Some(if let Some(meta) = valid_cache {
                        VaultSummary {
                            id: vid.clone(),
                            name: live_name.clone(),
                            generation: pack_info.as_ref().map_or(meta.generation, |(g, _)| *g),
                            pack_hash: pack_info
                                .as_ref()
                                .map_or_else(|| meta.pack_hash.clone(), |(_, h)| h.clone()),
                            expires_unix: meta.expires_unix,
                            cached: true,
                        }
                    } else {
                        VaultSummary {
                            id: vid.clone(),
                            name: live_name.clone(),
                            generation: pack_info.as_ref().map_or(0, |(g, _)| *g),
                            pack_hash: pack_info
                                .as_ref()
                                .map_or_else(String::new, |(_, h)| h.clone()),
                            expires_unix: 0,
                            cached: false,
                        }
                    })
                })
                .collect(),
            Err(_) => phone
                .vault_ids
                .iter()
                .map(|vid| {
                    let cache = self
                        .mobile_store
                        .read_cache_meta(vid, &phone.fingerprint)
                        .ok()
                        .flatten();
                    let valid_cache = cache.as_ref().filter(|m| m.expires_unix > now);
                    if let Some(meta) = valid_cache {
                        VaultSummary {
                            id: vid.clone(),
                            name: meta.vault_name.clone(),
                            generation: meta.generation,
                            pack_hash: meta.pack_hash.clone(),
                            expires_unix: meta.expires_unix,
                            cached: true,
                        }
                    } else {
                        let fallback_name = cache
                            .map(|m| m.vault_name)
                            .unwrap_or_else(|| super::short_id(vid));
                        VaultSummary {
                            id: vid.clone(),
                            name: fallback_name,
                            generation: 0,
                            pack_hash: String::new(),
                            expires_unix: 0,
                            cached: false,
                        }
                    }
                })
                .collect(),
        }
    }

    /// Serves `GET /v1/vaults/<vault_id>/export` for an authorized `phone`.
    /// When unlocked, checkpoints and refreshes stale/expiring packs on demand;
    /// when locked, serves from the `0600` pre-sealed cache or returns `503`.
    pub(super) fn serve_mobile_export(
        &self,
        phone: &PairedPhone,
        vault_id: &str,
        if_none_match: Option<&str>,
    ) -> Result<ExportOutcome> {
        let now = super::session::now();
        let config = Config::load(&self.paths.config).unwrap_or_default();
        let cache_enabled = config.mobile_sync_cache_enabled();

        let live = self.with(|s| {
            let Some(id) = VaultId::from_hex(vault_id) else {
                return Ok(ExportOutcome::VaultUnavailable);
            };
            if s.held(&id).is_none() || !s.vault(&id).is_member(&s.id) {
                return Ok(ExportOutcome::VaultUnavailable);
            }
            let needs_checkpoint = s.vault(&id).base().is_none()
                || s.vault(&id).tail_size().0 > 1
                || s.store.load_pack(id)?.is_none();
            if needs_checkpoint {
                s.checkpoint(id).context("checkpointing the vault")?;
            }
            let pack = s
                .store
                .load_pack(id)?
                .context("the vault has no pack after its checkpoint")?;
            if pack.len() > MAX_PACK {
                bail!("the vault's pack is too large for a mobile export");
            }
            let header = PackHeader::decode(&pack).context("reading the pack")?;
            let pack_hash = blake3::hash(&pack).to_hex().to_string();
            let vault_name = s.vault_info(&id).name;

            // Reuse existing pre-sealed cache when pack hash, generation, name
            // and 7-day renewal window are all still fresh.
            if let Ok(Some((meta, dbmx))) =
                self.mobile_store.read_cache(vault_id, &phone.fingerprint)
                && meta.pack_hash == pack_hash
                && meta.generation == header.generation
                && meta.vault_name == vault_name
                && meta.expires_unix > now.saturating_add(RENEW_WINDOW_SECS)
            {
                if if_none_match.is_some_and(|tag| etag_matches(tag, &meta.pack_hash)) {
                    return Ok(ExportOutcome::NotModified {
                        meta,
                        cached: false,
                    });
                }
                return Ok(ExportOutcome::Data {
                    meta,
                    dbmx,
                    cached: false,
                });
            }

            // Seal fresh DBMX for this phone.
            let had_expiring_cache = self
                .mobile_store
                .read_cache_meta(vault_id, &phone.fingerprint)
                .ok()
                .flatten()
                .is_some_and(|m| {
                    m.pack_hash == pack_hash
                        && m.expires_unix <= now.saturating_add(RENEW_WINDOW_SECS)
                });
            let sealed = seal_vault_for_phone(s, id, &phone.phone_key, false, now)?;
            if cache_enabled
                && let Err(error) = self.mobile_store.write_cache(
                    &sealed.meta,
                    &phone.fingerprint,
                    &phone.auth_key,
                    &sealed.dbmx,
                )
            {
                warn!(
                    phone = %phone.fingerprint,
                    vault = %super::short_id(vault_id),
                    "writing mobile sync cache failed: {error:#}"
                );
            }
            if !had_expiring_cache
                && !cache_enabled
                && if_none_match.is_some_and(|tag| etag_matches(tag, &sealed.meta.pack_hash))
                && sealed.meta.expires_unix > now.saturating_add(RENEW_WINDOW_SECS)
            {
                return Ok(ExportOutcome::NotModified {
                    meta: sealed.meta,
                    cached: false,
                });
            }
            Ok(ExportOutcome::Data {
                meta: sealed.meta,
                dbmx: sealed.dbmx,
                cached: false,
            })
        });

        match live {
            Ok(outcome) => Ok(outcome),
            Err(error)
                if matches!(
                    crate::client::code(&error),
                    Some(ErrorCode::Locked | ErrorCode::NotInitialized)
                ) =>
            {
                let Some((meta, dbmx)) =
                    self.mobile_store.read_cache(vault_id, &phone.fingerprint)?
                else {
                    return Ok(ExportOutcome::LockedNoCache);
                };
                if meta.expires_unix <= now {
                    return Ok(ExportOutcome::LockedNoCache);
                }
                if if_none_match.is_some_and(|tag| etag_matches(tag, &meta.pack_hash))
                    && meta.expires_unix > now.saturating_add(RENEW_WINDOW_SECS)
                {
                    return Ok(ExportOutcome::NotModified { meta, cached: true });
                }
                Ok(ExportOutcome::Data {
                    meta,
                    dbmx,
                    cached: true,
                })
            }
            Err(error) => Err(error),
        }
    }

    /// Refreshes pre-sealed `DBMX` cache entries for `vault_ids` (all paired
    /// vaults when `vault_ids` is `None`) while unlocked.
    pub(super) fn refresh_mobile_cache_for(&self, vault_ids: Option<&BTreeSet<VaultId>>) {
        let config = Config::load(&self.paths.config).unwrap_or_default();
        if !config.mobile_sync_cache_enabled() {
            return;
        }
        let phones = self.mobile_store.list_phones();
        if phones.is_empty() {
            return;
        }
        let targets: BTreeSet<VaultId> = match vault_ids {
            Some(ids) => ids.clone(),
            None => phones
                .iter()
                .flat_map(|p| p.vault_ids.iter())
                .filter_map(|vid| VaultId::from_hex(vid))
                .collect(),
        };
        let now = super::session::now();
        for id in targets {
            let vid = id.to_string();
            let vault_phones: Vec<&PairedPhone> = phones
                .iter()
                .filter(|p| p.vault_ids.iter().any(|v| v == &vid))
                .collect();
            if vault_phones.is_empty() {
                continue;
            }
            let result = self.with(|s| {
                if s.held(&id).is_none() || !s.vault(&id).is_member(&s.id) {
                    return Ok(());
                }
                let needs_checkpoint = s.vault(&id).base().is_none()
                    || s.vault(&id).tail_size().0 > 1
                    || s.store.load_pack(id)?.is_none();
                if needs_checkpoint {
                    s.checkpoint(id).context("checkpointing for mobile cache")?;
                }
                let Some(pack) = s.store.load_pack(id)? else {
                    return Ok(());
                };
                if pack.len() > MAX_PACK {
                    return Ok(());
                }
                let Some(header) = PackHeader::decode(&pack) else {
                    return Ok(());
                };
                let pack_hash = blake3::hash(&pack).to_hex().to_string();
                let vault_name = s.vault_info(&id).name;

                for phone in &vault_phones {
                    let fresh = self
                        .mobile_store
                        .read_cache_meta(&vid, &phone.fingerprint)
                        .ok()
                        .flatten()
                        .is_some_and(|meta| {
                            meta.pack_hash == pack_hash
                                && meta.generation == header.generation
                                && meta.vault_name == vault_name
                                && meta.expires_unix > now.saturating_add(RENEW_WINDOW_SECS)
                        });
                    if fresh {
                        continue;
                    }
                    match seal_vault_for_phone(s, id, &phone.phone_key, false, now) {
                        Ok(sealed) => {
                            if let Err(error) = self.mobile_store.write_cache(
                                &sealed.meta,
                                &phone.fingerprint,
                                &phone.auth_key,
                                &sealed.dbmx,
                            ) {
                                warn!(
                                    phone = %phone.fingerprint,
                                    vault = %super::short_id(id),
                                    "updating mobile cache failed: {error:#}"
                                );
                            }
                        }
                        Err(error) => {
                            warn!(
                                phone = %phone.fingerprint,
                                vault = %super::short_id(id),
                                "sealing mobile cache failed: {error:#}"
                            );
                        }
                    }
                }
                Ok(())
            });
            if let Err(error) = result {
                if matches!(
                    crate::client::code(&error),
                    Some(ErrorCode::Locked | ErrorCode::NotInitialized)
                ) {
                    return;
                }
                warn!(
                    vault = %super::short_id(id),
                    "mobile cache refresh failed: {error:#}"
                );
            }
        }
    }
}

/// Session-scoped background task that prunes removed vaults promptly and
/// refreshes paired phones' pre-sealed `DBMX` cache on unlock and after a
/// conservative cooldown (`>= 60s`) following vault edits.
pub(super) async fn run_cache_refresher(daemon: Arc<Daemon>) {
    {
        let daemon = daemon.clone();
        drop(
            tokio::task::spawn_blocking(move || {
                daemon.prune_missing_mobile_vaults();
                daemon.refresh_mobile_cache_for(None);
            })
            .await,
        );
    }
    let mut last_edit_refresh = tokio::time::Instant::now();
    loop {
        daemon.mobile_refresh.notified().await;

        if daemon.mobile_prune_pending.swap(false, Ordering::SeqCst) {
            let daemon = daemon.clone();
            drop(tokio::task::spawn_blocking(move || daemon.prune_missing_mobile_vaults()).await);
        }

        if lock(&daemon.mobile_dirty).is_empty() {
            continue;
        }

        // Coalesce edits behind a conservative >= 60s cooldown so ordinary
        // edits do not trigger checkpoints every few hundred milliseconds.
        let due = last_edit_refresh + CACHE_REFRESH_COOLDOWN;
        let now = tokio::time::Instant::now();
        if due > now {
            tokio::time::sleep_until(due).await;
        } else {
            tokio::time::sleep(CACHE_REFRESH_COOLDOWN).await;
        }

        if daemon.mobile_prune_pending.swap(false, Ordering::SeqCst) {
            let daemon = daemon.clone();
            drop(tokio::task::spawn_blocking(move || daemon.prune_missing_mobile_vaults()).await);
        }

        let dirty: BTreeSet<VaultId> = std::mem::take(&mut *lock(&daemon.mobile_dirty));
        if !dirty.is_empty() {
            let daemon = daemon.clone();
            drop(
                tokio::task::spawn_blocking(move || daemon.refresh_mobile_cache_for(Some(&dirty)))
                    .await,
            );
            last_edit_refresh = tokio::time::Instant::now();
        }
    }
}
