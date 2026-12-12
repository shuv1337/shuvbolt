//! Fieldless account rows and the explicit backfill report.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::ItemInfo;

#[derive(Debug, Serialize, Deserialize)]
pub struct Accounts {
    pub vault: String,
    pub heads: Vec<ItemInfo>,
    pub children: BTreeMap<String, Vec<LinkedPasskey>>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LinkedPasskey {
    pub item: ItemInfo,
    pub rp_id: String,
    pub created: Option<String>,
    pub credential_short: String,
}

/// Short item IDs in the selected vault, for display only.
#[derive(Debug, Serialize, Deserialize)]
pub struct PasskeyDecision {
    pub passkey: String,
    pub decision: LinkDecision,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LinkDecision {
    Unique(String),
    Ambiguous(Vec<String>),
    Unmatched,
    AlreadyLinked,
    Unresolved,
}
