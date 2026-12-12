//! One import into one vault. Only IDs and plan ordinals survive preview.
//! The UI can omit duplicates and split a family across progress batches.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use deadbolt_core::import::{AMBIGUOUS_LOGIN, Key, key};
use deadbolt_core::{ItemId, Vault, VaultId, listing, passkeys, webauthn};

use super::MobileSession;
use crate::import::{MobileImportItem, invalid, reason_text};
use crate::types::{MobileError, MobileImportChange, Result};

#[derive(Clone, Copy)]
enum Target {
    Here(ItemId),
    New(u32),
    Ambiguous,
    Missing,
}

#[cfg_attr(feature = "ffi", derive(uniffi::Object))]
pub struct MobileBitwardenImport {
    vault: VaultId,
    duplicates: Vec<u32>,
    logins: Mutex<BTreeMap<u32, Target>>,
    ambiguous: AtomicU32,
    missing: AtomicU32,
    pub(super) counted: Mutex<BTreeSet<ItemId>>,
}

#[cfg_attr(feature = "ffi", uniffi::export)]
impl MobileBitwardenImport {
    pub fn duplicates(&self) -> Vec<u32> {
        self.duplicates.clone()
    }

    pub fn warning(&self) -> Option<String> {
        let missing = (
            "passkey left unlinked because its Bitwarden login could not be saved or is no longer available",
            "passkeys left unlinked because their Bitwarden logins could not be saved or are no longer available",
        );
        let mut warnings = Vec::new();
        for (counter, (one, many)) in [(&self.ambiguous, AMBIGUOUS_LOGIN), (&self.missing, missing)]
        {
            let count = counter.load(Ordering::Relaxed);
            if count > 0 {
                warnings.push(reason_text(count, one, many));
            }
        }
        (!warnings.is_empty()).then(|| warnings.join("\n"))
    }
}

impl MobileBitwardenImport {
    /// Defer counting any warning until the child has actually been written.
    pub(super) fn parent(&self, ordinal: u32, vault: &Vault) -> Result<ItemId, &AtomicU32> {
        let logins = self.logins.lock().unwrap_or_else(PoisonError::into_inner);
        let target = match logins.get(&ordinal) {
            Some(Target::New(first)) => logins.get(first),
            other => other,
        };
        match target {
            Some(Target::Here(id))
                if vault
                    .item_without_files(id)
                    .is_some_and(|i| !i.deleted && i.kind == "login") =>
            {
                Ok(*id)
            }
            Some(Target::Ambiguous) => Err(&self.ambiguous),
            _ => Err(&self.missing),
        }
    }
}

fn login_key(item: &MobileImportItem) -> Option<Key> {
    let mut fields = BTreeMap::new();
    let mut rejected = false;
    for f in &item.fields {
        if let Ok(field) =
            listing::input_field("login", None, &f.name, f.kind.as_deref(), f.value.clone())
        {
            fields.insert(f.name.clone(), field);
        } else {
            rejected = true;
        }
    }
    // Passwordless logins are keyed by every field. An incomplete key could
    // collapse distinct logins and route their passkeys to the same parent.
    if rejected && !fields.contains_key("password") {
        return None;
    }
    key("login", item.name.as_deref(), &fields)
}

#[cfg_attr(feature = "ffi", uniffi::export)]
impl MobileSession {
    pub fn prepare_bitwarden(
        &self,
        vault: String,
        items: Vec<MobileImportItem>,
    ) -> Result<Arc<MobileBitwardenImport>> {
        let s = self.lock_inner()?;
        let vault = s
            .engine
            .resolve(Some(&vault))
            .map_err(MobileError::from_anyhow)?;
        let v = s.engine.vault(&vault);
        let mut seen = BTreeMap::new();
        let mut counts = BTreeMap::new();
        for item in v.iter_items_of_kind("login") {
            if let Some(k) = key("login", item.name.as_deref(), &item.fields) {
                seen.entry(k)
                    .and_modify(|t| *t = Target::Ambiguous)
                    .or_insert(Target::Here(item.id));
            }
        }
        for item in v.iter_items_of_kind("passkey") {
            if let Some(k) = key("passkey", None, &item.fields) {
                let current = passkeys::stored_sign_count(&item).unwrap_or(0);
                counts.entry(k).or_insert(current);
            }
        }
        let mut duplicates = Vec::new();
        let mut logins = BTreeMap::new();
        for (ordinal, item) in (0u32..).zip(&items) {
            if item.kind == "login" {
                let new = Target::New(ordinal);
                let target = login_key(item).map_or(new, |k| *seen.entry(k).or_insert(new));
                if !matches!(target, Target::New(i) if i == ordinal) {
                    duplicates.push(ordinal);
                }
                logins.insert(ordinal, target);
            } else if let Some(pk) = &item.passkey {
                let k = Key::Passkey {
                    rp_id: pk.rp_id.to_ascii_lowercase(),
                    credential_id: webauthn::b64(&pk.credential_id),
                };
                // A higher counter must reach the writer for the private-key check.
                let incoming = pk.sign_count.unwrap_or(0);
                if counts.get(&k).is_some_and(|&n| n >= incoming) {
                    duplicates.push(ordinal);
                }
            }
        }
        Ok(Arc::new(MobileBitwardenImport {
            vault,
            duplicates,
            logins: Mutex::new(logins),
            ambiguous: AtomicU32::default(),
            missing: AtomicU32::default(),
            counted: Mutex::default(),
        }))
    }

    pub fn import_bitwarden_item(
        &self,
        plan: Arc<MobileBitwardenImport>,
        ordinal: u32,
        item: MobileImportItem,
    ) -> Result<MobileImportChange> {
        let vault = Some(plan.vault.to_string());
        if let Some(pk) = item.passkey {
            return self.save_import(vault, ItemId::random(), pk, Some(&plan));
        }
        if item.kind != "login" {
            return Err(invalid("expected a Bitwarden login"));
        }
        // A failed create (including Skip duplicates off) must not fall back
        // to a preview match. A successful relaxed retry replaces Missing.
        plan.logins
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(ordinal, Target::Missing);
        let created = self.create_item(
            vault,
            item.kind,
            item.name,
            item.fields,
            item.favorite,
            item.tags,
        )?;
        let id = ItemId::from_hex(&created.id).ok_or_else(|| invalid("invalid login id"))?;
        // With Skip duplicates off, prefer the actual create for this source.
        plan.logins
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(ordinal, Target::Here(id));
        Ok(MobileImportChange::Created)
    }
}
