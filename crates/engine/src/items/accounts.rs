//! Group only for presentation. Queries used for writes still name raw items.

use super::*;
use deadbolt_core::accounts::{AccountIndex, LINK, LoginMatch, linked_login, match_login, text};
use deadbolt_proto::daemon::accounts::{Accounts, LinkDecision, LinkedPasskey, PasskeyDecision};

pub fn list(
    s: &Engine,
    vault: Option<&str>,
    query: &[String],
    tags: &[String],
    favorites: bool,
) -> Result<Accounts> {
    let vault = s.resolve(vault)?;
    let listing = Listing::new(s.vault(&vault));
    let index = AccountIndex::new(&listing.items);
    let hits: BTreeSet<_> = filtered(&listing, query, tags, favorites)
        .map(|i| *index.parents.get(&i.id).unwrap_or(&i.id))
        .collect();
    let mut heads = Vec::new();
    let mut children = BTreeMap::new();
    for item in listing.items.iter().filter(|i| hits.contains(&i.id)) {
        heads.push(listing.info(item, false, false));
        if let Some(keys) = index.children.get(&item.id) {
            let summaries = keys
                .iter()
                .map(|k| LinkedPasskey {
                    item: listing.info(k, false, false),
                    rp_id: text(k, "rp-id").unwrap_or_default().into(),
                    created: k
                        .fields
                        .get("created")
                        .filter(|f| f.kind == FieldType::Date)
                        .map(|f| f.value.to_string()),
                    credential_short: credential_short(k, keys),
                })
                .collect();
            children.insert(item.id.to_string(), summaries);
        }
    }
    sort_items(&mut heads);
    Ok(Accounts {
        vault: vault.to_string(),
        heads,
        children,
    })
}

fn credential_short(key: &Item, siblings: &[&Item]) -> String {
    let id = text(key, "credential-id").unwrap_or_default();
    let shared = siblings
        .iter()
        .filter_map(|k| text(k, "credential-id"))
        .filter(|other| *other != id)
        .map(|other| {
            id.chars()
                .zip(other.chars())
                .take_while(|(a, b)| a == b)
                .count()
        })
        .max()
        .unwrap_or(0);
    id.chars().take(8.max(shared + 1)).collect()
}

pub(super) fn validate_link(
    vault: &Vault,
    kind: &str,
    item: Option<&Item>,
    set: &[(String, Field)],
) -> Result<()> {
    if kind == "passkey"
        && let Some((_, value)) = set.iter().find(|(n, _)| n == LINK)
    {
        if item
            .and_then(|i| i.fields.get(LINK))
            .is_some_and(|existing| existing != value)
        {
            bail!("unlink this passkey before changing its login");
        }
        let id = ItemId::from_bytes(deadbolt_core::unhex(&value.value)?);
        if !vault
            .item_without_files(&id)
            .is_some_and(|i| !i.deleted && i.kind == "login")
        {
            bail!("linked-login must name a live login in this vault");
        }
    }
    Ok(())
}

pub fn auto_link(
    s: &mut Engine,
    vault: Option<&str>,
    apply: bool,
) -> Result<(Vec<PasskeyDecision>, bool)> {
    let vault = s.resolve(vault)?;
    let listing = Listing::new(s.vault(&vault));
    let index = AccountIndex::new(&listing.items);
    let short = |id: ItemId| short_id(&listing.ids, &id.to_string());
    let mut ops = Vec::new();
    let mut decisions = Vec::new();
    for key in listing.items.iter().filter(|i| i.kind == "passkey") {
        let decision = if index.parents.contains_key(&key.id) {
            LinkDecision::AlreadyLinked
        } else if key.fields.contains_key(LINK) {
            LinkDecision::Unresolved
        } else {
            match match_login(
                &listing.items,
                text(key, "rp-id").unwrap_or_default(),
                text(key, "username").unwrap_or_default(),
            ) {
                LoginMatch::Unique(id) => {
                    ops.push(DataOp::set(
                        key.id,
                        LINK,
                        Field::new(FieldType::Text, id.to_string()),
                    ));
                    LinkDecision::Unique(short(id))
                }
                LoginMatch::Ambiguous(ids) => {
                    LinkDecision::Ambiguous(ids.into_iter().map(short).collect())
                }
                LoginMatch::None => LinkDecision::Unmatched,
            }
        };
        decisions.push(PasskeyDecision {
            passkey: short(key.id),
            decision,
        });
    }
    let changed = apply && !ops.is_empty();
    if changed {
        write(s, vault, ops)?;
    }
    Ok((decisions, changed))
}

/// Called before prompting and again under the write lock. An empty
/// selection always keeps and unlinks all *currently* linked keys.
pub fn checked_children(vault: &Vault, item: &Item, selected: &[String]) -> Result<Vec<ItemId>> {
    let keys: Vec<_> = if item.kind == "login" {
        vault
            .iter_items_of_kind("passkey")
            .filter(|key| linked_login(key) == Some(item.id))
            .map(|key| key.id)
            .collect()
    } else {
        vec![]
    };
    if !selected.is_empty() {
        let expected: BTreeSet<_> = selected.iter().map(String::as_str).collect();
        if keys.len() != selected.len()
            || !keys
                .iter()
                .all(|id| expected.contains(id.to_string().as_str()))
        {
            bail!("linked passkeys changed; review them and try again");
        }
    }
    Ok(keys)
}
