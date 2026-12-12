//! Account presentation in one vault. A link is an ordinary field on a
//! passkey, never an input to credential selection or authorization.

use std::collections::{BTreeMap, BTreeSet};

use crate::{FieldType, Item, ItemId, autofill, site, unhex};

pub const LINK: &str = "linked-login";

/// Keep references out of free-text editors, including a legacy extra
/// field whose stored type may be secret rather than the schema's text.
pub fn is_link(kind: &str, field: &str) -> bool {
    kind == "passkey" && field == LINK
}

pub fn text<'a>(item: &'a Item, name: &str) -> Option<&'a str> {
    item.fields
        .get(name)
        .filter(|f| f.kind == FieldType::Text)
        .map(|f| f.value.as_str())
}

/// Read the reference, without assuming its target has arrived.
pub fn linked_login(key: &Item) -> Option<ItemId> {
    if key.deleted || key.kind != "passkey" {
        return None;
    }
    let id = ItemId::from_bytes(unhex(text(key, LINK)?).ok()?);
    (id != key.id).then_some(id)
}

#[derive(Default)]
pub struct AccountIndex<'a> {
    pub parents: BTreeMap<ItemId, ItemId>,
    pub children: BTreeMap<ItemId, Vec<&'a Item>>,
}

impl<'a> AccountIndex<'a> {
    /// Build before filtering. An unresolved link stays standalone, and
    /// can resolve again after a sync or restore without writing a repair.
    pub fn new(items: &'a [Item]) -> Self {
        let logins: BTreeSet<_> = items.iter().filter(|i| login(i)).map(|i| i.id).collect();
        let mut index = Self::default();
        for key in items {
            if let Some(id) = linked_login(key).filter(|id| logins.contains(id)) {
                index.parents.insert(key.id, id);
                index.children.entry(id).or_default().push(key);
            }
        }
        for keys in index.children.values_mut() {
            keys.sort_by_key(|k| (text(k, "rp-id"), autofill::value(k, "created"), k.id));
        }
        index
    }
}

fn login(item: &Item) -> bool {
    !item.deleted && item.kind == "login"
}

#[derive(Debug, PartialEq, Eq)]
pub enum LoginMatch {
    None,
    Unique(ItemId),
    Ambiguous(Vec<ItemId>),
}

/// Only match in the destination vault. No ranking: even an exact host
/// doesn't break a tie with another login on a subdomain.
pub fn match_login(items: &[Item], rp: &str, username: &str) -> LoginMatch {
    let Ok(rp) = site::valid_rp_id(rp) else {
        return LoginMatch::None;
    };
    if username.trim().is_empty() {
        return LoginMatch::None;
    }
    let domain = site::registrable_domain(&rp);
    let matches = |url| {
        let Some(host) = site::url_host(url) else {
            return false;
        };
        let host = host.strip_suffix('.').unwrap_or(&host);
        site::valid_domain(host)
            && (host == rp || host.strip_suffix(&rp).is_some_and(|s| s.ends_with('.')))
            && site::registrable_domain(host) == domain
    };
    let mut ids: Vec<_> = items
        .iter()
        .filter(|i| login(i) && autofill::same_username(text(i, "username"), username))
        .filter(|i| autofill::urls(i).any(matches))
        .map(|i| i.id)
        .collect();
    ids.sort_unstable();
    ids.dedup();
    match ids.as_slice() {
        [] => LoginMatch::None,
        [id] => LoginMatch::Unique(*id),
        _ => LoginMatch::Ambiguous(ids),
    }
}
