//! Sealing approval decisions for mailbox and direct (`deadbolt/approve/1`)
//! delivery. Validation, snapshot stability, sealing and single-consumption
//! invalidation are shared by the networked and local-only paths.

use std::future::Future;
use std::time::{Duration, Instant};

use deadbolt_core::approve::{DecisionPayload, SignedResponse, mailbox_epoch_key};
use deadbolt_core::v2::EpochKey;
use deadbolt_core::{VaultId, approve};
use deadbolt_remote::{RemoteError, approve as mailbox};

use super::candidates::shared_vaults_for;
use super::{
    ApprovalCacheKey, ApprovalSource, CachedApproval, approval_cache_key, build_allow_payload,
    open_vault_mailboxes, verify_member_entry,
};
use crate::remote::{RemoteBackend, load_saved, remote_err};
use crate::session::{DECIDE_PASS_BUDGET, MobileSession, SessionState, resolve_now};
use crate::types::{MobileApprovalChoice, MobileError, Result};

/// After the mailbox PUT succeeds, wait at most this long for a parallel P2P
/// send to finish so a stalled P2P dial never delays or starves delivery.
const P2P_GRACE_AFTER_MAILBOX: Duration = Duration::from_millis(500);
/// After P2P delivery succeeds, wait at most this long for the parallel mailbox
/// PUT before returning success.
const MAILBOX_GRACE_AFTER_P2P: Duration = Duration::from_millis(1500);

const MAILBOX_ATTEMPT_BUDGET: Duration = Duration::from_secs(7);

/// The enclosing network pass still enforces the shared deadline and cancels
/// work on lock. Retry only a timeout or transport failure, with the same
/// signed response and conditional create on a retried PUT.
async fn mailbox_attempt<T, F>(
    budget: Duration,
    mut attempt: impl FnMut() -> F,
    map_error: impl FnOnce(mailbox::MailboxError) -> MobileError,
) -> Result<T>
where
    F: Future<Output = std::result::Result<T, mailbox::MailboxError>>,
{
    let result = match tokio::time::timeout(budget, attempt()).await {
        Err(_) | Ok(Err(mailbox::MailboxError::Remote(RemoteError::Transport { .. }))) => {
            tokio::time::timeout(budget, attempt()).await
        }
        result => result,
    };
    result
        .map_err(|_| MobileError::Network {
            message: "network request timed out".into(),
        })?
        .map_err(map_error)
}

async fn deliver_decision<FP, FM>(
    p2p: Option<FP>,
    mailbox: Option<FM>,
    p2p_grace: Duration,
    mailbox_grace: Duration,
) -> Result<()>
where
    FP: Future<Output = Result<()>>,
    FM: Future<Output = Result<()>>,
{
    match (p2p, mailbox) {
        (Some(p2p), Some(mailbox)) => {
            tokio::pin!(p2p);
            tokio::pin!(mailbox);
            tokio::select! {
                res = &mut mailbox => match res {
                    Ok(()) => {
                        drop(tokio::time::timeout(p2p_grace, &mut p2p).await);
                        Ok(())
                    }
                    Err(error @ MobileError::Locked) => Err(error),
                    Err(mailbox_err) => match p2p.await {
                        Ok(()) => Ok(()),
                        Err(error @ MobileError::Locked) => Err(error),
                        Err(_) => Err(mailbox_err),
                    },
                },
                res = &mut p2p => match res {
                    Ok(()) => {
                        drop(tokio::time::timeout(mailbox_grace, &mut mailbox).await);
                        Ok(())
                    }
                    Err(error @ MobileError::Locked) => Err(error),
                    Err(error) => {
                        tracing::debug!(%error, "p2p approval response not delivered; waiting on mailbox");
                        mailbox.await
                    }
                },
            }
        }
        (Some(p2p), None) => p2p.await,
        (None, Some(mailbox)) => mailbox.await,
        (None, None) => Ok(()),
    }
}

/// Where the decision must be delivered.
struct Target {
    mailbox: Option<(RemoteBackend, VaultId, EpochKey)>,
    origin_net: Option<[u8; 32]>,
}

struct Prepared {
    key: ApprovalCacheKey,
    entry: CachedApproval,
    target: Target,
}

enum Fetched {
    Cached {
        prepared: Box<Prepared>,
        /// `None` for a P2P-only request, which has no mailbox to prove.
        present: Option<bool>,
    },
    Unresolved(Vec<(VaultId, approve::SignedRequest, RemoteBackend)>),
}

fn parse_req_id(req_id: &str) -> Result<[u8; 16]> {
    deadbolt_engine::unhex(&req_id.trim().to_ascii_lowercase()).map_err(|_| {
        MobileError::InvalidInput {
            message: "approval req_id must be 32 hex digits".into(),
        }
    })
}

fn mailbox_epoch(
    engine: &deadbolt_engine::Engine,
    vault: VaultId,
) -> Result<(RemoteBackend, EpochKey)> {
    let saved = load_saved(engine.store(), &vault)?.ok_or_else(|| MobileError::NotFound {
        message: "vault has no configured remote mailbox".into(),
    })?;
    let remote = RemoteBackend::open(&saved.remote)?;
    let epoch = mailbox_epoch_key(engine.vault(&vault)).ok_or_else(|| MobileError::Forbidden {
        message: "vault has no unambiguous clean-tip epoch".into(),
    })?;
    Ok((remote, epoch))
}

fn cached_target(engine: &deadbolt_engine::Engine, entry: &CachedApproval) -> Result<Target> {
    match &entry.source {
        ApprovalSource::Mailbox => {
            let (remote, epoch) = mailbox_epoch(engine, entry.vault)?;
            Ok(Target {
                mailbox: Some((remote, entry.vault, epoch)),
                origin_net: None,
            })
        }
        ApprovalSource::P2p { origin_net } => Ok(Target {
            mailbox: None,
            origin_net: Some(*origin_net),
        }),
        ApprovalSource::Both { origin_net } => {
            let (remote, epoch) = mailbox_epoch(engine, entry.vault)?;
            Ok(Target {
                mailbox: Some((remote, entry.vault, epoch)),
                origin_net: Some(*origin_net),
            })
        }
    }
}

fn mailbox_error(error: mailbox::MailboxError) -> MobileError {
    match error {
        mailbox::MailboxError::Approval(approve::ApprovalError::Expired) => MobileError::Expired {
            message: "approval request has expired".into(),
        },
        mailbox::MailboxError::Remote(remote) => remote_err(remote),
        other => MobileError::Forbidden {
            message: other.to_string(),
        },
    }
}

/// The validation/sealing core: verifies current membership and the exact or
/// fuzzy snapshot, seals the decision, and returns it with its delivery target.
#[expect(
    clippy::too_many_arguments,
    reason = "locked approval-decision builder shared by local and networked paths"
)]
fn seal(
    engine: &deadbolt_engine::Engine,
    approvals: &mut super::ApprovalState,
    cache_key: Option<ApprovalCacheKey>,
    entry: &CachedApproval,
    allow: bool,
    allow_session: bool,
    chosen: &[MobileApprovalChoice],
    now: u64,
) -> Result<(SignedResponse, ApprovedRequest)> {
    let (request, shared) = verify_member_entry(engine, approvals, cache_key, entry, now)?;
    if request.passkey().is_some() && allow_session {
        return Err(MobileError::InvalidInput {
            message: "passkey approval is one-time only".into(),
        });
    }
    let payload = if !allow {
        DecisionPayload::Deny
    } else {
        build_allow_payload(
            engine,
            approvals,
            cache_key,
            entry,
            request,
            &shared,
            allow_session,
            chosen,
        )?
    };
    let response = SignedResponse::seal(request, &payload, engine.keys().sign_key(), now).map_err(
        |error| MobileError::InvalidInput {
            message: error.to_string(),
        },
    )?;
    Ok((
        response,
        ApprovedRequest {
            request: request.clone(),
            cache_key: cache_key.unwrap_or_else(|| approval_cache_key(request, entry.vault)),
            expires_unix: entry.signed.request.expires_unix,
        },
    ))
}

struct ApprovedRequest {
    request: approve::ApprovalRequest,
    cache_key: ApprovalCacheKey,
    expires_unix: u64,
}

#[cfg_attr(feature = "ffi", uniffi::export)]
impl MobileSession {
    pub fn decide_approval(
        &self,
        req_id: String,
        allow: bool,
        allow_session: bool,
        chosen: Vec<MobileApprovalChoice>,
        uv_verified: bool,
        now_unix: u64,
    ) -> Result<()> {
        if allow && !uv_verified {
            return Err(MobileError::VerificationRequired);
        }
        let parsed_id = parse_req_id(&req_id)?;
        let now = resolve_now(now_unix);
        let deadline = Instant::now() + DECIDE_PASS_BUDGET;

        let (generation, phase) = {
            let (mut s, generation) = self.lock_gen()?;
            let s = &mut *s;
            s.approvals.prune(now);
            if allow
                && s.approvals
                    .invalidated
                    .keys()
                    .any(|(_, id)| *id == parsed_id)
            {
                return Err(MobileError::Conflict {
                    message: "credential changed while awaiting approval; ask again".into(),
                });
            }
            let cached: Vec<(ApprovalCacheKey, CachedApproval)> = s
                .approvals
                .snapshots
                .iter()
                .filter(|((_, id), _)| *id == parsed_id)
                .map(|(key, entry)| (*key, entry.clone()))
                .collect();
            if cached.len() > 1 {
                for (key, entry) in &cached {
                    s.approvals
                        .mark_invalidated(*key, entry.signed.request.expires_unix);
                }
                return Err(MobileError::Conflict {
                    message: "ambiguous approval request across multiple vaults".into(),
                });
            }
            let phase = match cached.into_iter().next() {
                Some((key, entry)) => {
                    if allow && entry.poisoned {
                        s.approvals
                            .mark_invalidated(key, entry.signed.request.expires_unix);
                        return Err(MobileError::Conflict {
                            message: "credential changed while awaiting approval; ask again".into(),
                        });
                    }
                    verify_member_entry(&s.engine, &mut s.approvals, Some(key), &entry, now)?;
                    let target = cached_target(&s.engine, &entry)?;
                    Ok(Prepared { key, entry, target })
                }
                None if !allow => Err(open_vault_mailboxes(&s.engine)),
                None => {
                    return Err(MobileError::Conflict {
                        message: "approval request was not presented or its snapshot expired; refresh pending approvals".into(),
                    });
                }
            };
            (generation, phase)
        };

        let fetched = self.run_net_until(generation, deadline, async move {
            match phase {
                Ok(prepared) => {
                    let Some((remote, vault, epoch)) = &prepared.target.mailbox else {
                        return Ok(Fetched::Cached {
                            prepared: Box::new(prepared),
                            present: None,
                        });
                    };
                    let present = mailbox_attempt(
                        MAILBOX_ATTEMPT_BUDGET,
                        || mailbox::get_request(remote, *vault, epoch, parsed_id, now),
                        mailbox_error,
                    )
                    .await?
                    .is_some();
                    Ok(Fetched::Cached {
                        prepared: Box::new(prepared),
                        present: Some(present),
                    })
                }
                Err(candidates) => {
                    let mut found = Vec::new();
                    for (vault, epoch, remote) in candidates {
                        if let Ok(Some(signed)) = mailbox_attempt(
                            MAILBOX_ATTEMPT_BUDGET,
                            || mailbox::get_request(&remote, vault, &epoch, parsed_id, now),
                            mailbox_error,
                        )
                        .await
                        {
                            found.push((vault, signed, remote));
                        }
                    }
                    Ok(Fetched::Unresolved(found))
                }
            }
        })?;

        let approved = {
            let mut s = self.commit_gen(generation)?;
            let s = &mut *s;
            s.approvals.prune(now);
            let (cache_key, entry, target) = match fetched {
                Fetched::Cached { prepared, present } => {
                    let prepared = *prepared;
                    let expires = prepared.entry.signed.request.expires_unix;
                    if present == Some(false) {
                        s.approvals.mark_invalidated(prepared.key, expires);
                        return Err(MobileError::Expired {
                            message: "approval request was withdrawn or already settled".into(),
                        });
                    }
                    if allow
                        && (s
                            .approvals
                            .invalidated
                            .keys()
                            .any(|(_, id)| *id == parsed_id)
                            || s.approvals
                                .snapshots
                                .get(&prepared.key)
                                .is_none_or(|current| {
                                    current.poisoned || current.signed != prepared.entry.signed
                                }))
                    {
                        s.approvals.mark_invalidated(prepared.key, expires);
                        return Err(MobileError::Conflict {
                            message: "credential changed while awaiting approval; ask again".into(),
                        });
                    }
                    let mut target = prepared.target;
                    let mut entry = prepared.entry;
                    // A mailbox poll may have upgraded this snapshot to `Both`
                    // while the presence check ran; deliver on every live path.
                    if let Some(current) = s.approvals.snapshots.get(&prepared.key) {
                        entry.source = current.source.clone();
                        entry.vault = current.vault;
                    }
                    match &entry.source {
                        ApprovalSource::P2p { .. } => {
                            let allow_mailbox = match entry
                                .signed
                                .request
                                .passkey()
                                .filter(|_| entry.signed.request.vault_hint.is_none())
                            {
                                Some(approve::AskTargetSpec::Passkey { candidates, .. }) => {
                                    let vault = s.engine.vault(&entry.vault);
                                    let mut vaults: std::collections::HashSet<VaultId> =
                                        candidates.iter().map(|c| c.vault).collect();
                                    vaults.insert(entry.vault);
                                    vault.members().all(|m| {
                                        vaults.iter().all(|v| {
                                            s.engine
                                                .vaults
                                                .get(v)
                                                .is_some_and(|vv| vv.is_member(&m))
                                        })
                                    })
                                }
                                _ => true,
                            };
                            if allow_mailbox
                                && target.mailbox.is_none()
                                && let Ok((remote, epoch)) = mailbox_epoch(&s.engine, entry.vault)
                            {
                                target.mailbox = Some((remote, entry.vault, epoch));
                            }
                        }
                        ApprovalSource::Mailbox | ApprovalSource::Both { .. } => {
                            if target.mailbox.is_none() {
                                let (remote, epoch) = mailbox_epoch(&s.engine, entry.vault)?;
                                target.mailbox = Some((remote, entry.vault, epoch));
                            }
                        }
                    }
                    target.origin_net = entry.source.origin_net();
                    (Some(prepared.key), entry, target)
                }
                Fetched::Unresolved(found) => {
                    let mut valid = Vec::new();
                    for (vault, signed, remote) in found {
                        if let Ok(request) = signed.verify(now)
                            && !shared_vaults_for(&s.engine, request, vault).is_empty()
                        {
                            valid.push((
                                CachedApproval {
                                    vault,
                                    signed,
                                    expected_exact: None,
                                    exact_items: Vec::new(),
                                    offered_candidates: Vec::new(),
                                    poisoned: true,
                                    source: ApprovalSource::Mailbox,
                                },
                                remote,
                            ));
                        }
                    }
                    match valid.len() {
                        1 => {
                            let (entry, remote) =
                                valid.pop().ok_or_else(|| MobileError::NotFound {
                                    message: "approval request not found or expired".into(),
                                })?;
                            let vault = entry.vault;
                            let epoch =
                                mailbox_epoch_key(s.engine.vault(&vault)).ok_or_else(|| {
                                    MobileError::Forbidden {
                                        message: "vault has no unambiguous clean-tip epoch".into(),
                                    }
                                })?;
                            (
                                None,
                                entry,
                                Target {
                                    mailbox: Some((remote, vault, epoch)),
                                    origin_net: None,
                                },
                            )
                        }
                        0 => {
                            return Err(MobileError::NotFound {
                                message: "approval request not found or expired".into(),
                            });
                        }
                        _ => {
                            return Err(MobileError::Conflict {
                                message: "ambiguous approval request across multiple vaults".into(),
                            });
                        }
                    }
                }
            };
            let (response, approved) = seal(
                &s.engine,
                &mut s.approvals,
                cache_key,
                &entry,
                allow,
                allow_session,
                &chosen,
                now,
            )?;
            (response, approved, target)
        };

        let (response, approved, target) = approved;
        let state = self.state.clone();
        let peer = approved.request.origin_device;
        let p2p_response = response.clone();
        let p2p = target.origin_net.map(|origin_net| async move {
            crate::net::approve::send_response(&state, peer, origin_net, p2p_response).await
        });
        let request = approved.request;
        let mailbox = target.mailbox.map(|(remote, vault, _epoch)| async move {
            mailbox_attempt(
                MAILBOX_ATTEMPT_BUDGET,
                || mailbox::put_response(&remote, vault, &request, &response, now),
                |error| match error {
                    mailbox::MailboxError::Exists => MobileError::Conflict {
                        message: "approval decision was already submitted".into(),
                    },
                    mailbox::MailboxError::Remote(remote) => remote_err(remote),
                    other => MobileError::InvalidInput {
                        message: other.to_string(),
                    },
                },
            )
            .await
        });
        self.run_net_until(
            generation,
            deadline,
            deliver_decision(
                p2p,
                mailbox,
                P2P_GRACE_AFTER_MAILBOX,
                MAILBOX_GRACE_AFTER_P2P,
            ),
        )?;
        self.commit_gen(generation)?
            .approvals
            .mark_invalidated(approved.cache_key, approved.expires_unix);
        Ok(())
    }
}

pub(crate) fn decide_local(
    state: &SessionState,
    req_id: String,
    allow: bool,
    allow_session: bool,
    chosen: Vec<MobileApprovalChoice>,
    uv_verified: bool,
    now_unix: u64,
) -> Result<SignedResponse> {
    if allow && !uv_verified {
        return Err(MobileError::VerificationRequired);
    }
    let parsed_id = parse_req_id(&req_id)?;
    let now = resolve_now(now_unix);
    let mut guard = state.guard();
    let s = guard.as_mut().ok_or(MobileError::Locked)?;
    s.approvals.prune(now);
    if allow
        && s.approvals
            .invalidated
            .keys()
            .any(|(_, id)| *id == parsed_id)
    {
        return Err(MobileError::Conflict {
            message: "credential changed while awaiting approval; ask again".into(),
        });
    }
    let cached: Vec<(ApprovalCacheKey, CachedApproval)> = s
        .approvals
        .snapshots
        .iter()
        .filter(|((_, id), _)| *id == parsed_id)
        .map(|(key, entry)| (*key, entry.clone()))
        .collect();
    let [(key, entry)] = cached.as_slice() else {
        return Err(MobileError::Conflict {
            message: "approval request was not presented or its snapshot expired; refresh pending approvals".into(),
        });
    };
    if allow && entry.poisoned {
        s.approvals
            .mark_invalidated(*key, entry.signed.request.expires_unix);
        return Err(MobileError::Conflict {
            message: "credential changed while awaiting approval; ask again".into(),
        });
    }
    let (response, approved) = seal(
        &s.engine,
        &mut s.approvals,
        Some(*key),
        entry,
        allow,
        allow_session,
        &chosen,
        now,
    )?;
    s.approvals
        .mark_invalidated(approved.cache_key, approved.expires_unix);
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mailbox_retries_one_timeout_or_transport_failure() {
        for stall in [true, false] {
            let mut calls = 0;
            let result = tokio::time::timeout(
                Duration::from_secs(1),
                mailbox_attempt(
                    Duration::from_millis(10),
                    || {
                        calls += 1;
                        let first = calls == 1;
                        async move {
                            match (first, stall) {
                                (true, true) => std::future::pending().await,
                                (true, false) => Err(RemoteError::Transport {
                                    verb: "GET",
                                    name: "approval".into(),
                                    detail: "connection reset".into(),
                                }
                                .into()),
                                (false, _) => Ok(()),
                            }
                        }
                    },
                    mailbox_error,
                ),
            )
            .await;
            assert!(matches!(result, Ok(Ok(()))));
            assert_eq!(calls, 2);
        }
    }

    #[tokio::test]
    async fn mailbox_returns_permanent_failures_without_retry() {
        for error in [
            mailbox::MailboxError::Exists,
            mailbox::MailboxError::Approval(approve::ApprovalError::Expired),
            mailbox::MailboxError::Invalid,
        ] {
            let mut error = Some(error);
            let result = mailbox_attempt(
                Duration::from_secs(1),
                || std::future::ready(Err::<(), _>(error.take().expect("only one attempt"))),
                |error| match error {
                    mailbox::MailboxError::Exists => MobileError::Conflict {
                        message: "already submitted".into(),
                    },
                    other => mailbox_error(other),
                },
            )
            .await;
            assert!(matches!(
                result,
                Err(MobileError::Conflict { .. }
                    | MobileError::Expired { .. }
                    | MobileError::Forbidden { .. })
            ));
        }
    }

    #[tokio::test]
    async fn stalled_p2p_never_starves_mailbox_delivery() {
        let started = Instant::now();
        let res = deliver_decision(
            Some(std::future::pending::<Result<()>>()),
            Some(async { Ok(()) }),
            Duration::from_millis(50),
            Duration::from_millis(50),
        )
        .await;
        assert!(res.is_ok(), "expected mailbox success, got {res:?}");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "stalled P2P delayed mailbox delivery"
        );
    }

    #[tokio::test]
    async fn fast_p2p_succeeds_without_waiting_on_stalled_mailbox() {
        let started = Instant::now();
        let res = deliver_decision(
            Some(async { Ok(()) }),
            Some(std::future::pending::<Result<()>>()),
            Duration::from_millis(50),
            Duration::from_millis(50),
        )
        .await;
        assert!(res.is_ok(), "expected p2p success, got {res:?}");
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn failed_p2p_falls_back_to_mailbox_and_both_failing_surfaces_mailbox_error() {
        let ok = deliver_decision(
            Some(async {
                Err(MobileError::Network {
                    message: "p2p dial failed".into(),
                })
            }),
            Some(async { Ok(()) }),
            Duration::from_millis(50),
            Duration::from_millis(50),
        )
        .await;
        assert!(ok.is_ok());

        let err = deliver_decision(
            Some(async {
                Err(MobileError::Network {
                    message: "p2p dial failed".into(),
                })
            }),
            Some(async {
                Err(MobileError::Conflict {
                    message: "already submitted".into(),
                })
            }),
            Duration::from_millis(50),
            Duration::from_millis(50),
        )
        .await;
        assert!(matches!(err, Err(MobileError::Conflict { .. })));

        let locked = deliver_decision(
            Some(async { Err(MobileError::Locked) }),
            Some(std::future::pending::<Result<()>>()),
            Duration::from_millis(50),
            Duration::from_millis(50),
        )
        .await;
        assert!(matches!(locked, Err(MobileError::Locked)));
    }
}
