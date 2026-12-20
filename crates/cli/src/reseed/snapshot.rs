//! Version 1 uses compact JSON, items in ID order and all maps and sets
//! ordered. It represents the full live view, never the file-less projection.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use deadbolt_core::{
    DataOp, Field, FieldType, Hash, Item, ItemId, Source, Vault, VaultId, accounts, item,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::daemon::session::Loaded;

#[derive(PartialEq)]
pub(super) struct Snapshot {
    pub name: String,
    items: Vec<Record>,
}

// The password_entry hash identifies a frame in the old vault. A current
// ignore follows the new password frame. Stale and item-wide ignores keep
// their original bytes. This also lets verification compare both live views.
#[derive(PartialEq, Serialize, Deserialize)]
enum Ignore {
    CurrentPassword,
    Fixed([u8; 32]),
}

#[derive(PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    id: [u8; 16],
    kind: String,
    name: Option<String>,
    fields: BTreeMap<String, (String, Zeroizing<String>)>,
    source: Option<(String, String)>,
    favorite: bool,
    tags: BTreeSet<String>,
    has_password_entry: bool,
    password_changed: Option<String>,
    ignored: BTreeMap<String, Ignore>,
}

impl Record {
    fn capture(item: Item) -> Result<Self> {
        let Item {
            id,
            kind,
            name,
            fields,
            source,
            favorite,
            tags,
            password_entry,
            password_changed,
            ignored,
            deleted,
            file_sizes,
        } = item;
        ensure!(
            !deleted && file_sizes.is_empty(),
            "incomplete item projection"
        );
        let fields = fields
            .into_iter()
            .map(|(key, mut f)| {
                (
                    key,
                    (f.kind.as_str().to_owned(), std::mem::take(&mut f.value)),
                )
            })
            .collect();
        let ignored = ignored
            .into_iter()
            .map(|(kind, at)| {
                let target = if Some(at) == password_entry {
                    Ignore::CurrentPassword
                } else {
                    Ignore::Fixed(*at.as_bytes())
                };
                (kind, target)
            })
            .collect();
        Ok(Self {
            id: *id.as_bytes(),
            kind,
            name,
            fields,
            source: source.map(|s| (s.id, s.version)),
            favorite,
            tags,
            has_password_entry: password_entry.is_some(),
            password_changed,
            ignored,
        })
    }

    // An item accumulated over many edits can exceed the per-op budget.
    // Keep required fields in the Create and replay optional fields as edits.
    fn create(&self, edits: &mut Vec<DataOp>) -> (ItemId, DataOp) {
        let id = ItemId::from_bytes(self.id);
        let schema = deadbolt_core::schema(&self.kind);
        let mut fields = BTreeMap::new();
        for (name, (kind, value)) in &self.fields {
            let field = Field {
                kind: FieldType::parse(kind),
                value: value.clone(),
            };
            if schema
                .and_then(|s| s.field(name))
                .is_some_and(|f| f.required)
            {
                fields.insert(name.clone(), field);
            } else {
                edits.push(DataOp::set(id, name, field));
            }
        }
        let mut name = self.name.clone();
        if fields.is_empty() && name.is_none() {
            name = Some("_".into());
            edits.push(DataOp::name(id, None));
        }
        let source = self.source.as_ref().map(|(id, version)| Source {
            id: id.clone(),
            version: version.clone(),
        });
        (
            id,
            DataOp::create_with(
                &self.kind,
                name,
                fields,
                source,
                self.favorite,
                self.tags.clone(),
            ),
        )
    }
}

impl Snapshot {
    pub fn capture(vault: &Vault) -> Result<Self> {
        ensure!(
            vault.is_member(&vault.me()) && vault.sealed_count() == 0 && vault.parked().is_empty(),
            "cannot reseed an incomplete or parked vault"
        );
        Ok(Self {
            name: vault.name().to_owned(),
            items: vault
                .iter_items()
                .map(Record::capture)
                .collect::<Result<_>>()?,
        })
    }

    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        Ok(deadbolt_client::encode_json(b"", &self.items, b"")?)
    }

    pub fn decode(name: &[u8], plain: &[u8]) -> Result<Self> {
        let name = std::str::from_utf8(name)?;
        ensure!(deadbolt_core::valid_name(name), "invalid vault name");
        let items: Vec<Record> = serde_json::from_slice(plain).context("invalid records")?;
        ensure!(
            items.windows(2).all(|pair| pair[0].id < pair[1].id),
            "duplicate or unordered items"
        );
        Ok(Self {
            name: name.to_owned(),
            items,
        })
    }

    pub fn write(&self, loaded: &mut Loaded, vault: VaultId) -> Result<()> {
        loaded.update(vault, |w, author| {
            let mut edits = Vec::new();
            let creates = self
                .items
                .iter()
                .map(|item| item.create(&mut edits))
                .collect();
            w.create_items_as(author, creates)?;
            if !edits.is_empty() {
                w.write(author, std::mem::take(&mut edits))?;
            }
            for item in &self.items {
                let id = ItemId::from_bytes(item.id);
                if let Some(date) = &item.password_changed {
                    edits.push(DataOp::password_changed(id, Some(date.clone())));
                }
                for (kind, at) in &item.ignored {
                    let target = match at {
                        Ignore::CurrentPassword => w
                            .item_without_files(&id)
                            .and_then(|i| i.password_entry)
                            .context("missing password frame")?,
                        Ignore::Fixed(bytes) => Hash::from_bytes(*bytes),
                    };
                    edits.push(DataOp::ignore(id, kind, Some(target)));
                }
            }
            if !edits.is_empty() {
                w.write(author, edits)?;
            }
            Ok(())
        })
    }

    pub fn summary(&self, action: &str) {
        let mut files = 0;
        let mut bytes = 0;
        let mut links = 0;
        let mut passkeys = 0;
        for record in &self.items {
            if record.kind == "passkey" {
                passkeys += 1;
                links += usize::from(record.fields.contains_key(accounts::LINK));
            }
            for (kind, value) in record.fields.values() {
                if kind == "file" {
                    files += 1;
                    bytes += item::file_parts(value)
                        .1
                        .and_then(item::file_size)
                        .unwrap_or_default();
                }
            }
        }
        println!(
            "{action} items={} passkeys={passkeys} links={links} files={files} bytes={bytes}",
            self.items.len()
        );
    }
}
