//! One import into one vault. Only IDs and plan ordinals survive preview.
//! The UI can omit duplicates and split a family across progress batches.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use deadbolt_core::import::{AMBIGUOUS_LOGIN, Key, key};
use deadbolt_core::{ItemId, VaultId, listing, passkeys, webauthn};

use super::MobileSession;
use crate::import::{MobileImportItem, invalid, reason_text};
use crate::types::{MobileError, Result};

#[derive(Clone, Copy)]
enum Target {
    Here(ItemId),
    New(u32),
    Ambiguous,
}

#[cfg_attr(feature = "ffi", derive(uniffi::Object))]
pub struct MobileBitwardenImport {
    vault: VaultId,
    duplicates: Vec<u32>,
    logins: Mutex<BTreeMap<u32, Target>>,
    pub(super) ambiguous: AtomicU32,
}

#[cfg_attr(feature = "ffi", uniffi::export)]
impl MobileBitwardenImport {
    pub fn duplicates(&self) -> Vec<u32> {
        self.duplicates.clone()
    }

    pub fn warning(&self) -> Option<String> {
        let count = self.ambiguous.load(Ordering::Relaxed);
        (count > 0).then(|| reason_text(count, AMBIGUOUS_LOGIN.0, AMBIGUOUS_LOGIN.1))
    }
}

impl MobileBitwardenImport {
    pub(super) fn parent(&self, ordinal: u32) -> Result<Option<ItemId>> {
        let logins = self.logins.lock().unwrap_or_else(PoisonError::into_inner);
        let target = match logins.get(&ordinal) {
            Some(Target::New(first)) => logins.get(first),
            other => other,
        };
        match target {
            Some(Target::Here(id)) => Ok(Some(*id)),
            Some(Target::Ambiguous) => Ok(None),
            _ => Err(invalid("source login was not imported")),
        }
    }
}

fn login_key(item: &MobileImportItem) -> Option<Key> {
    let mut fields = BTreeMap::new();
    for f in &item.fields {
        let field =
            listing::input_field("login", None, &f.name, f.kind.as_deref(), f.value.clone())
                .ok()?;
        fields.insert(f.name.clone(), field);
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
                counts
                    .entry(k)
                    .or_insert_with(|| passkeys::stored_sign_count(&item).unwrap_or(0));
            }
        }
        let mut duplicates = Vec::new();
        let mut logins = BTreeMap::new();
        for (index, item) in items.iter().enumerate() {
            let ordinal = index as u32;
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
                if counts
                    .get(&k)
                    .is_some_and(|&n| n >= pk.sign_count.unwrap_or(0))
                {
                    duplicates.push(ordinal);
                }
            }
        }
        Ok(Arc::new(MobileBitwardenImport {
            vault,
            duplicates,
            logins: Mutex::new(logins),
            ambiguous: AtomicU32::default(),
        }))
    }

    pub fn import_bitwarden_item(
        &self,
        plan: Arc<MobileBitwardenImport>,
        ordinal: u32,
        item: MobileImportItem,
    ) -> Result<()> {
        let vault = Some(plan.vault.to_string());
        if let Some(pk) = item.passkey {
            return self.save_import(vault, ItemId::random(), pk, Some(&plan));
        }
        if item.kind != "login" {
            return Err(invalid("expected a Bitwarden login"));
        }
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
        Ok(())
    }
}
