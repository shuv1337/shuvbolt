use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{Secret, Verify};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyPin {
    pub tab_id: i64,
    pub frame_id: i64,
    pub document_id: String,
    pub origin: String,
    pub rp_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyOptions {
    pub challenge: Secret,
    pub allow_credentials: Vec<String>,
    pub user_verification: Verify,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum PasskeyContext {
    SignIn,
    Reauth,
    Uncertain,
}

impl PasskeyContext {
    pub fn label(self) -> &'static str {
        match self {
            Self::SignIn => "sign_in",
            Self::Reauth => "reauth",
            Self::Uncertain => "uncertain",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PasskeyCandidate {
    None,
    Ambiguous,
    One {
        pin: PasskeyPin,
        nonce: Secret,
        options: PasskeyOptions,
        context: PasskeyContext,
        remaining_ms: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct PasskeyRedeem {
    pub request: String,
    pub grant: Secret,
    pub watcher: Secret,
    pub pin: PasskeyPin,
    pub nonce: Secret,
    #[serde(rename = "ref")]
    pub selected: String,
    pub options: PasskeyOptions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum PasskeyState {
    Asserted,
    Refused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasskeyReason {
    Locked,
    Denied,
    InvalidRequest,
    NoPending,
    AmbiguousTab,
    NoPasskey,
    VerificationRequired,
    Expired,
    Cancelled,
    DeliveryUnknown,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyStatus {
    pub request: String,
    pub state: PasskeyState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<PasskeyReason>,
}

impl PasskeyReason {
    pub fn label(self) -> &'static str {
        match self {
            Self::Locked => "locked",
            Self::Denied => "denied",
            Self::InvalidRequest => "invalid_request",
            Self::NoPending => "no_pending",
            Self::AmbiguousTab => "ambiguous_tab",
            Self::NoPasskey => "no_passkey",
            Self::VerificationRequired => "verification_required",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
            Self::DeliveryUnknown => "delivery_unknown",
            Self::Failed => "failed",
        }
    }
}
