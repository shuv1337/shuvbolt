//! Passkey ceremonies for clients: verifying the user, then the engine's
//! authenticator ([`deadbolt_engine::passkeys`]).

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use deadbolt_client::telemetry;
use deadbolt_core::VaultId;
#[cfg(test)]
use zeroize::Zeroizing;

pub use deadbolt_engine::passkeys::*;

use super::commands::{ReqCtx, finish};
use super::session::{self, Session, unhex};
use super::{Conversation, Daemon, biometric, fail};
use crate::config::Config;
use crate::lock;
#[cfg(test)]
use crate::protocol::CallerInfo;
use crate::protocol::{CallerClass, Check, Command, ErrorCode, Reply, Secret, Verify};
use crate::webauthn;

/// Owns `passkey_prompt` for one ceremony: however the task ends, aborted
/// included, the slot is cleared and the prompt cancelled, so Touch ID never
/// stays wedged on a caller that went away.
struct PasskeyPromptGuard<'a> {
    slot: &'a Mutex<Option<Arc<biometric::CancelHandle>>>,
    cancel: Arc<biometric::CancelHandle>,
}

impl<'a> PasskeyPromptGuard<'a> {
    /// Takes the slot, or `None` when another ceremony already holds it.
    fn claim(
        slot: &'a Mutex<Option<Arc<biometric::CancelHandle>>>,
        cancel: Arc<biometric::CancelHandle>,
    ) -> Option<Self> {
        let mut prompt = lock(slot);
        if prompt.is_some() {
            return None;
        }
        *prompt = Some(cancel.clone());
        drop(prompt);
        Some(Self { slot, cancel })
    }
}

impl Drop for PasskeyPromptGuard<'_> {
    fn drop(&mut self) {
        self.cancel.cancel();
        let mut prompt = lock(self.slot);
        if prompt
            .as_ref()
            .is_some_and(|existing| Arc::ptr_eq(existing, &self.cancel))
        {
            *prompt = None;
        }
    }
}

pub(super) use deadbolt_engine::passkeys::confirm;

impl Session {
    fn recently_verified(&self, vault: VaultId, grace: Duration, now: Instant) -> bool {
        self.passkey_verified_at
            .get(&vault)
            .is_some_and(|&(at, stored_grace)| now.duration_since(at) < stored_grace.min(grace))
    }

    pub(super) fn record_passkey_verification(&mut self, vault: VaultId, grace: Duration) {
        if !grace.is_zero() {
            self.passkey_verified_at
                .insert(vault, (Instant::now(), grace));
        }
    }

    /// The KDF releases its guess turn before the ceremony records grace.
    /// Check for rotation under the same session lock as the cache write.
    pub(super) fn finish_passkey_verification(
        &mut self,
        vault: VaultId,
        generation: u64,
        grace: Duration,
    ) -> Result<()> {
        if generation != self.passphrase_generation {
            return Err(fail(
                ErrorCode::Cancelled,
                "the passphrase changed during verification",
            ));
        }
        self.record_passkey_verification(vault, grace);
        Ok(())
    }

    pub(super) fn check_passkey_epoch(&self, epoch: u64) -> Result<()> {
        if self.epoch != epoch {
            return Err(fail(
                ErrorCode::Cancelled,
                "the vault locked during verification",
            ));
        }
        Ok(())
    }
}

fn can_reuse_passkey_verification(ctx: &ReqCtx<'_>) -> bool {
    ctx.caller.class == CallerClass::BrowserHost
        || (cfg!(target_os = "linux")
            && matches!(ctx.caller.check, Check::Unverified | Check::None)
            && ctx.profile.is_some())
}

impl Daemon {
    pub(super) async fn passkey(
        self: Arc<Self>,
        command: Command,
        ctx: &ReqCtx<'_>,
    ) -> Result<Reply> {
        match command {
            Command::PasskeyList { origin, rp_id } => {
                let (rp_id, passkeys, verified) = self.with(|s| {
                    let (rp_id, mut passkeys) = list(s, &origin, rp_id.as_deref())?;
                    let grace = if can_reuse_passkey_verification(ctx) {
                        self.passkey_verify_grace()
                    } else {
                        Duration::ZERO
                    };
                    let now = Instant::now();
                    let verified = s
                        .resolve(None)
                        .is_ok_and(|vault| s.recently_verified(vault, grace, now));
                    for key in &mut passkeys {
                        key.verified = unhex(&key.passkey.vault).is_ok_and(|id| {
                            s.recently_verified(VaultId::from_bytes(id), grace, now)
                        });
                    }
                    Ok((rp_id, passkeys, verified))
                })?;
                let can_verify = self.can_verify();
                Ok(Reply::Passkeys {
                    rp_id,
                    passkeys,
                    can_verify,
                    // Without Touch ID to offer, the vault's passphrase is
                    // how a site that requires verification still gets it.
                    can_verify_passphrase: !can_verify,
                    verified,
                })
            }
            Command::PasskeyCreate {
                origin,
                rp_id,
                challenge,
                user_id,
                user_name,
                user_display_name,
                exclude,
                verify,
                passphrase,
            } => {
                let (mut new, target) = self.with(|s| {
                    let new = check_create(
                        s,
                        &origin,
                        rp_id.as_deref(),
                        &challenge,
                        &user_id,
                        &user_name,
                        &exclude,
                    )?;
                    Ok((new, (s.epoch, s.resolve(None)?, s.passphrase_generation)))
                })?;
                new.display_name = user_text(&user_display_name);
                let reason = format!("save a passkey for {}", new.rp_id);
                let verified = self
                    .verify_passkey(ctx, verify, &reason, passphrase, target, false)
                    .await?;
                let now = i64::try_from(session::now()).unwrap_or(i64::MAX);
                let mut sign = telemetry::child("daemon.passkey.sign");
                let made = self.with(|s| {
                    s.check_passkey_epoch(target.0)?;
                    if verified && s.resolve(None)? != target.1 {
                        return Err(fail(
                            ErrorCode::Cancelled,
                            "the default vault changed during verification",
                        ));
                    }
                    create_passkey(s, &new, verified, now)
                });
                finish(&mut sign, &made);
                sign.end();
                let made = made?;
                self.push_changes();
                Ok(Reply::PasskeyCreated {
                    passkey: made.passkey,
                    credential_id: made.credential_id,
                    client_data_json: made.client_data_json,
                    attestation_object: made.attestation_object,
                    authenticator_data: made.authenticator_data,
                    public_key: made.public_key,
                    verified,
                })
            }
            Command::PasskeyGet {
                origin,
                rp_id,
                passkey,
                challenge,
                verify,
                fresh_verification,
                passphrase,
            } => {
                let rp = self::rp_id(&origin, rp_id.as_deref())?;
                webauthn::challenge(&challenge)?;
                let target = self
                    .with(|s| Ok((s.epoch, find(s, &passkey, &rp)?.0, s.passphrase_generation)))?;
                let reason = format!("sign in to {rp} with a passkey");
                let verified = self
                    .verify_passkey(ctx, verify, &reason, passphrase, target, fresh_verification)
                    .await?;
                let mut span = telemetry::child("daemon.passkey.sign");
                let signed = self.with(|s| {
                    s.check_passkey_epoch(target.0)?;
                    let signed = sign(s, &origin, &rp, &passkey, &challenge, verified)?;
                    let confirmed = confirm(s, &passkey, &rp, signed.next_sign_count)?;
                    Ok((signed, confirmed))
                });
                finish(&mut span, &signed);
                span.end();
                let (signed, confirmed) = signed?;
                if confirmed {
                    self.push_changes();
                }
                Ok(Reply::PasskeyAssertion {
                    credential_id: signed.credential_id,
                    client_data_json: signed.client_data_json,
                    authenticator_data: signed.authenticator_data,
                    signature: signed.signature,
                    user_handle: signed.user_handle,
                    verified,
                })
            }
            _ => Err(anyhow!("not a passkey request")),
        }
    }

    pub(super) fn passkey_verify_grace(&self) -> Duration {
        Config::load(&self.paths.config)
            .and_then(|config| config.passkey_verify_grace())
            .unwrap_or_default()
    }

    /// Reuse UV for browser ceremonies; the extension requests fresh UV
    /// for automatic sign-in, and caller classification is advisory on Linux.
    async fn verify_passkey(
        &self,
        ctx: &ReqCtx<'_>,
        verify: Verify,
        reason: &str,
        passphrase: Option<Secret>,
        (epoch, vault, generation): (u64, VaultId, u64),
        fresh_verification: bool,
    ) -> Result<bool> {
        if verify == Verify::Discouraged {
            if fresh_verification {
                return Err(anyhow!("fresh verification cannot be discouraged"));
            }
            return Ok(false);
        }
        if !fresh_verification
            && passphrase.is_none()
            && can_reuse_passkey_verification(ctx)
            && self.with(|s| {
                s.check_passkey_epoch(epoch)?;
                Ok(s.recently_verified(vault, self.passkey_verify_grace(), Instant::now()))
            })?
        {
            return Ok(true);
        }
        let verify = if fresh_verification {
            Verify::Required
        } else {
            verify
        };
        let verified = self
            .verify_user(ctx.conv, verify, reason, passphrase)
            .await?;
        if verified {
            self.with(|s| {
                s.check_passkey_epoch(epoch)?;
                s.finish_passkey_verification(vault, generation, self.passkey_verify_grace())
            })?;
        }
        Ok(verified)
    }

    /// Whether a ceremony can verify the user with a current enrollment.
    pub(super) fn can_verify(&self) -> bool {
        self.verification_slot().is_some()
    }

    fn verification_slot(&self) -> Option<(Vec<u8>, biometric::SlotMode, Option<u64>)> {
        let config = Config::load(&self.paths.config).ok()?;
        if !config.touch_id() {
            return None;
        }
        let mode = biometric::SlotMode::touch_id(config.touch_id_watch());
        let bio = self.biometric_status();
        let max_age = config.passphrase_after().ok()?.map(|d| d.as_secs());
        let token = self
            .with(|s| {
                #[cfg(windows)]
                {
                    #[cfg(test)]
                    let has_hook = lock(&self.biometric_hook).is_some();
                    #[cfg(not(test))]
                    let has_hook = false;
                    if !has_hook && biometric::windows::load_anchor(&s.store)?.is_none() {
                        return Ok(None);
                    }
                }
                Ok(s.store.biometric_token()?)
            })
            .ok()??;
        let meta = biometric::token_meta(Some(&token))?;
        (bio.can_use(mode, meta) && meta.is_ready_for(mode, max_age, None, session::now()))
            .then_some((token, mode, max_age))
    }

    /// Verifies the user for a passkey ceremony with Touch ID or an opted-in
    /// Apple Watch, or with the vault's `passphrase` using unlock's rate-limited
    /// KDF and guess backoff. `true` only then, which is what sets the WebAuthn
    /// UV flag. `false`, without asking, when the site discourages it, or
    /// when it merely prefers it and no verification method is available.
    /// Returns an error if the site requires it then, if the passphrase is
    /// wrong, if the user cancels, or if the client hangs up.
    pub(super) async fn verify_user(
        &self,
        conv: &Conversation,
        verify: Verify,
        reason: &str,
        passphrase: Option<Secret>,
    ) -> Result<bool> {
        // The user's wait (Touch ID, or the passphrase's KDF) has its own
        // span under the command's, and never names the site.
        let mut span = telemetry::child("daemon.passkey.verify");
        let result = self
            .verify_user_inner(conv, verify, reason, passphrase)
            .await;
        finish(&mut span, &result);
        span.end();
        result
    }

    async fn verify_user_inner(
        &self,
        conv: &Conversation,
        verify: Verify,
        reason: &str,
        passphrase: Option<Secret>,
    ) -> Result<bool> {
        if verify == Verify::Discouraged {
            return Ok(false);
        }
        let label = if cfg!(windows) {
            "Windows Hello"
        } else {
            "Touch ID"
        };
        let Some((token, mode, max_age_secs)) = self.verification_slot() else {
            let Some(passphrase) = passphrase else {
                if verify == Verify::Required {
                    return Err(anyhow!(
                        "this site requires user verification: enter your passphrase or enable {label}"
                    ));
                }
                return Ok(false);
            };
            let turn = self.guesses.turn()?;
            // Snapshot the slot only after taking the turn shared with passphrase changes.
            let check = self.with(|s| Ok(s.store.passphrase_check()?))?;
            // The KDF runs to completion under this turn: dropping it midway
            // would refund a guess the backoff has already counted.
            let right =
                tokio::task::spawn_blocking(move || check.matches(passphrase.expose().as_bytes()))
                    .await?;
            turn.settle(right);
            if *conv.closed.borrow() {
                return Err(fail(ErrorCode::Cancelled, "the request was cancelled"));
            }
            if !right {
                return Err(crate::disk::Error::WrongPassphrase.into());
            }
            return Ok(true);
        };
        #[cfg(windows)]
        {
            #[cfg(test)]
            let has_hook = lock(&self.biometric_hook).is_some();
            #[cfg(not(test))]
            let has_hook = false;

            if !has_hook {
                let (anchor, session_epoch) = self.with(|s| {
                    let anchor = biometric::windows::load_anchor(&s.store)?;
                    Ok((anchor, s.epoch))
                })?;
                let Some(anchor) = anchor else {
                    return Err(anyhow!("{label} is not set up"));
                };
                let cancel = biometric::CancelHandle::new();
                let prompt = PasskeyPromptGuard::claim(&self.passkey_prompt, cancel.clone())
                    .ok_or_else(|| anyhow!("a passkey is already waiting for {label}"))?;
                let verify_task = {
                    let cancel = cancel.clone();
                    let reason = reason.to_string();
                    tokio::task::spawn_blocking(move || {
                        biometric::windows::verify_uv_transcript(
                            &anchor,
                            &reason,
                            None,
                            session_epoch,
                            &cancel,
                            biometric::PROMPT_TIMEOUT,
                        )
                    })
                };
                let outcome = tokio::select! {
                    outcome = verify_task => outcome,
                    () = conv.closed() => {
                        return Err(fail(ErrorCode::Cancelled, "the request was cancelled"));
                    }
                };
                drop(prompt);
                return match outcome? {
                    Ok(()) => Ok(true),
                    Err(biometric::UnlockError::Cancelled | biometric::UnlockError::TimedOut) => {
                        Err(fail(ErrorCode::Cancelled, format!("{label} was cancelled")))
                    }
                    Err(error) => Err(anyhow!("{label} failed: {error}")),
                };
            }
        }
        let cancel = biometric::CancelHandle::new();
        let prompt = PasskeyPromptGuard::claim(&self.passkey_prompt, cancel.clone())
            .ok_or_else(|| anyhow!("a passkey is already waiting for {label}"))?;
        let unseal = {
            let cancel = cancel.clone();
            let reason = reason.to_string();
            #[cfg(test)]
            let hook = lock(&self.biometric_hook).clone();
            tokio::task::spawn_blocking(move || {
                #[cfg(test)]
                if let Some(hook) = hook {
                    return hook(&cancel);
                }
                biometric::unseal_token_for(
                    &token,
                    mode,
                    max_age_secs,
                    None,
                    session::now(),
                    &reason,
                    &cancel,
                    biometric::PROMPT_TIMEOUT,
                )
            })
        };
        let unsealed = tokio::select! {
            unsealed = unseal => unsealed,
            () = conv.closed() => {
                return Err(fail(ErrorCode::Cancelled, "the request was cancelled"));
            }
        };
        drop(prompt);
        let key = match unsealed? {
            Ok(key) => key,
            // A cancel and a prompt nobody answered end the same way here,
            // and by their code: no caller reads the message to tell.
            Err(biometric::UnlockError::Cancelled | biometric::UnlockError::TimedOut) => {
                return Err(fail(ErrorCode::Cancelled, format!("{label} was cancelled")));
            }
            Err(error) => return Err(anyhow!("{label} failed: {error}")),
        };
        if !self.with(|s| Ok(s.store.check_biometric(&key)?))? {
            return Err(anyhow!("{label} returned a key this vault doesn't know"));
        }
        Ok(true)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use deadbolt_core::{ItemId, VaultId};
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{Signature, VerifyingKey};
    use p256::pkcs8::DecodePublicKey;
    use sha2::{Digest, Sha256};

    use deadbolt_core::passkeys as shared;

    use super::super::commands::ReqCtx;
    use super::super::session::{Loaded, hex, unhex};
    use super::*;
    use crate::protocol::ErrorCode;

    fn loaded(dir: &std::path::Path) -> Loaded {
        let params = crate::disk::KdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        };
        let mut loaded = Loaded::setup(dir, b"test", "test", params).unwrap();
        loaded.create_vault("personal").unwrap();
        loaded
    }

    fn challenge() -> String {
        webauthn::b64(&[5; 32])
    }

    fn register(s: &mut Loaded, origin: &str, rp: Option<&str>, user: &str) -> Created {
        let new = check_create(
            s,
            origin,
            rp,
            &challenge(),
            &webauthn::b64(user.as_bytes()),
            user,
            &[],
        )
        .unwrap();
        create_passkey(s, &new, false, 1_798_000_000).unwrap()
    }

    fn code(error: &anyhow::Error) -> Option<ErrorCode> {
        error
            .downcast_ref::<crate::client::DaemonError>()
            .map(|e| e.code)
    }

    #[test]
    fn passkey_confirmation_clears_only_advisory_metadata_for_the_same_rp() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = loaded(dir.path());
        let made = register(&mut s, "https://example.com", None, "alex");
        assert!(
            find(&s, &made.passkey, "example.com")
                .unwrap()
                .1
                .fields
                .contains_key("unconfirmed")
        );
        assert!(confirm(&mut s, &made.passkey, "other.com", None).is_err());
        deadbolt_engine::items::set(
            &mut s,
            Some(&made.passkey.vault),
            std::slice::from_ref(&made.passkey.item),
            vec![crate::protocol::FieldInput {
                name: "rp-unknown".into(),
                kind: Some("text".into()),
                value: "1".into(),
            }],
            None,
            &[],
        )
        .unwrap();
        assert!(confirm(&mut s, &made.passkey, "example.com", None).unwrap());
        let (_, item) = find(&s, &made.passkey, "example.com").unwrap();
        assert!(!item.fields.contains_key("unconfirmed"));
        assert!(!item.fields.contains_key("rp-unknown"));
        assert!(
            sign(
                &s,
                "https://example.com",
                "example.com",
                &made.passkey,
                &challenge(),
                false
            )
            .is_ok()
        );
        assert!(!confirm(&mut s, &made.passkey, "example.com", None).unwrap());
    }
    #[test]
    fn a_registered_passkey_signs_for_its_relying_party_only() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = loaded(dir.path());
        let made = register(
            &mut s,
            "https://login.example.com",
            Some("example.com"),
            "alex",
        );
        let (rp, found) = list(&s, "https://example.com", None).unwrap();
        assert_eq!(rp, "example.com");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].username.as_deref(), Some("alex"));
        assert_eq!(found[0].created.as_deref(), Some("2026-12-23"));
        assert_eq!(found[0].credential_id, made.credential_id);
        // A subdomain page asking for the parent finds it; the subdomain's
        // own relying party doesn't.
        assert_eq!(
            list(&s, "https://www.example.com", Some("example.com"))
                .unwrap()
                .1
                .len(),
            1
        );
        assert!(
            list(&s, "https://www.example.com", None)
                .unwrap()
                .1
                .is_empty()
        );

        let origin = "https://www.example.com";
        let signed = sign(&s, origin, "example.com", &made.passkey, &challenge(), true).unwrap();
        assert_eq!(signed.user_handle, webauthn::b64(b"alex"));
        let client = webauthn::unb64(&signed.client_data_json).unwrap();
        let client: serde_json::Value = serde_json::from_slice(&client).unwrap();
        assert_eq!(client["origin"], origin);
        assert_eq!(client["type"], "webauthn.get");
        let key =
            VerifyingKey::from_public_key_der(&webauthn::unb64(&made.public_key).unwrap()).unwrap();
        let mut signed_data = webauthn::unb64(&signed.authenticator_data).unwrap();
        signed_data.extend_from_slice(&Sha256::digest(
            webauthn::unb64(&signed.client_data_json).unwrap(),
        ));
        let signature = Signature::from_der(&webauthn::unb64(&signed.signature).unwrap()).unwrap();
        assert!(key.verify(&signed_data, &signature).is_ok());

        // Another relying party can't use it.
        let error = sign(
            &s,
            "https://evil.com",
            "evil.com",
            &made.passkey,
            &challenge(),
            false,
        )
        .map(drop)
        .unwrap_err();
        assert_eq!(code(&error), Some(ErrorCode::DomainMismatch));
    }

    #[test]
    fn the_private_key_is_never_listed() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = loaded(dir.path());
        let made = register(&mut s, "https://example.com", None, "alex");
        let vault = s.resolve(None).unwrap();
        let listing = super::super::items::Listing::new(s.vault(&vault));
        let item = listing
            .items
            .iter()
            .find(|i| hex(i.id.as_bytes()) == made.passkey.item)
            .unwrap();
        for (reveal, otp) in [(true, false), (true, true)] {
            let info = listing.info(item, reveal, otp);
            assert!(info.fields.iter().all(|f| f.name != "private-key"));
            assert!(info.fields.iter().any(|f| f.name == "rp-id"));
        }
    }

    #[test]
    fn opaque_frames_and_other_sites_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = loaded(dir.path());
        assert!(list(&s, "null", None).is_err());
        assert!(list(&s, "null", Some("example.com")).is_err());
        for (origin, rp) in [
            ("null", None),
            ("https://example.com", Some("evil.com")),
            ("https://alice.github.io", Some("github.io")),
            ("http://example.com", None),
        ] {
            assert!(
                check_create(&s, origin, rp, &challenge(), "YWxleA", "alex", &[]).is_err(),
                "{origin} {rp:?}"
            );
        }
        assert!(s.vault(&s.resolve(None).unwrap()).items().is_empty());

        // Bad challenges and user handles fail before anything is stored.
        for (challenge, user) in [("AAAA", "YWxleA"), (challenge().as_str(), "")] {
            assert!(
                check_create(
                    &s,
                    "https://example.com",
                    None,
                    challenge,
                    user,
                    "alex",
                    &[]
                )
                .is_err()
            );
        }
        let made = register(&mut s, "https://example.com", None, "alex");
        let excluded = check_create(
            &s,
            "https://example.com",
            None,
            &challenge(),
            "Ym9i",
            "bob",
            &[made.credential_id],
        );
        assert_eq!(code(&excluded.err().unwrap()), Some(ErrorCode::Exists));
    }

    /// A passkey the site excluded that appears while the user is asked
    /// (synced from another device, say) is still never replaced.
    #[test]
    fn an_excluded_passkey_is_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = loaded(dir.path());
        let user = webauthn::b64(b"alex");
        let new = check_create(
            &s,
            "https://example.com",
            None,
            &challenge(),
            &user,
            "alex",
            &[],
        )
        .unwrap();
        let first = register(&mut s, "https://example.com", None, "alex");
        let again = NewPasskey {
            exclude: vec![first.credential_id.clone()],
            ..new
        };
        let error = create_passkey(&mut s, &again, false, 1_798_000_000)
            .err()
            .unwrap();
        assert_eq!(code(&error), Some(ErrorCode::Exists));
        let (_, found) = list(&s, "https://example.com", None).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].credential_id, first.credential_id);
    }

    #[test]
    fn account_labels_strip_controls_and_bidi_and_bound_unicode_characters() {
        assert_eq!(
            user_text(" \u{061c}al\n\u{202e}ex\u{2069}\u{200f} "),
            "alex"
        );
        assert_eq!(
            user_text(&"🔑".repeat(300)),
            "🔑".repeat(shared::MAX_USER_NAME)
        );
        let reason = deadbolt_core::site::rp_id("http://example.com", None).unwrap_err();
        assert_eq!(
            shared::rp_id("http://example.com", None)
                .unwrap_err()
                .to_string(),
            reason
        );
    }

    #[test]
    fn registering_the_same_user_again_preserves_both_passkeys() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = loaded(dir.path());
        let first = register(&mut s, "https://example.com", None, "alex");
        let second = register(&mut s, "https://example.com", None, "alex");
        assert_ne!(first.passkey, second.passkey);
        assert_ne!(first.credential_id, second.credential_id);
        let (_, found) = list(&s, "https://example.com", None).unwrap();
        assert_eq!(found.len(), 2);
        for made in [&first, &second] {
            assert!(
                found
                    .iter()
                    .any(|item| item.credential_id == made.credential_id)
            );
            // Even if the RP discards the second registration, the first key
            // still signs with the public key the RP originally accepted.
            let signed = sign(
                &s,
                "https://example.com",
                "example.com",
                &made.passkey,
                &challenge(),
                false,
            )
            .unwrap();
            let key =
                VerifyingKey::from_public_key_der(&webauthn::unb64(&made.public_key).unwrap())
                    .unwrap();
            let mut data = webauthn::unb64(&signed.authenticator_data).unwrap();
            data.extend_from_slice(&Sha256::digest(
                webauthn::unb64(&signed.client_data_json).unwrap(),
            ));
            let signature =
                Signature::from_der(&webauthn::unb64(&signed.signature).unwrap()).unwrap();
            assert!(key.verify(&data, &signature).is_ok());
        }
        register(&mut s, "https://example.com", None, "bob");
        assert_eq!(list(&s, "https://example.com", None).unwrap().1.len(), 3);
    }

    pub(in crate::daemon) mod daemon {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        use deadbolt_net::{Node, NodeConfig, PeerId};
        #[cfg(unix)]
        use tokio::net::UnixStream;
        use tokio::sync::{mpsc, watch};

        use super::super::super::session::Session;
        use super::super::super::{sync, tests::test_paths};
        use super::*;

        pub(in crate::daemon) struct Fixture {
            pub(in crate::daemon) daemon: Arc<Daemon>,
            pub(in crate::daemon) key: [u8; 32],
            _dir: tempfile::TempDir,
        }

        pub(in crate::daemon) async fn unlocked() -> Fixture {
            unlocked_with(crate::disk::KdfParams {
                m_cost_kib: 64,
                t_cost: 1,
                p_cost: 1,
            })
            .await
        }

        /// An unlocked daemon whose passphrase ("test") derives with `fast`.
        pub(in crate::daemon) async fn unlocked_with(fast: crate::disk::KdfParams) -> Fixture {
            let dir = tempfile::tempdir().unwrap();
            let secret = [61; 32];
            drop(crate::disk::init_with_params(dir.path(), b"test", &secret, fast).unwrap());
            let mut loaded = Loaded::open(dir.path(), b"test").unwrap();
            loaded.create_vault("personal").unwrap();
            let key = crate::disk::generate_biometric_key().unwrap();
            let mut token = Vec::from(biometric::MAGIC.as_slice());
            token.extend_from_slice(&[1, 1]);
            token.extend_from_slice(&session::now().to_le_bytes());
            token.extend_from_slice(b"payload");
            loaded.store.set_biometric(&key, &token).unwrap();
            let daemon = Daemon::new(test_paths(dir.path()), true, fast);
            *daemon.biometric_slot.lock().unwrap() = biometric::token_meta(Some(&token));
            daemon
                .biometric_was_enrolled
                .store(true, std::sync::atomic::Ordering::SeqCst);
            daemon.mock_touch_id_available();
            crate::config::set_touch_id(&daemon.paths.config, true, false).unwrap();
            let node = Node::spawn(
                NodeConfig::local_only(secret),
                Arc::new(|_: &PeerId| false),
                sync::Handler(daemon.clone()),
            )
            .await
            .unwrap();
            *daemon.session.lock().unwrap() = Some(Session::new(loaded, node, daemon.next_epoch()));
            Fixture {
                daemon,
                key: *key,
                _dir: dir,
            }
        }

        pub(in crate::daemon) fn conversation() -> (Conversation, watch::Sender<bool>) {
            #[cfg(unix)]
            let write = {
                let (socket, _client) = UnixStream::pair().unwrap();
                socket.into_split().1
            };
            #[cfg(windows)]
            let write = {
                static NEXT: AtomicUsize = AtomicUsize::new(0);
                let id = NEXT.fetch_add(1, Ordering::Relaxed);
                let name = format!(r"\\.\pipe\deadbolt-test-conv-{}-{id}", std::process::id());
                let server =
                    deadbolt_os::net::create_named_pipe_server(std::path::Path::new(&name), true)
                        .unwrap();
                tokio::io::split(server).1
            };
            let (closed, rx) = watch::channel(false);
            let conv = Conversation {
                write: tokio::sync::Mutex::new(write),
                answers: tokio::sync::Mutex::new(mpsc::channel(1).1),
                closed: rx,
            };
            (conv, closed)
        }

        fn create(verify: Verify, user: &str) -> Command {
            passphrase_create(verify, user, None)
        }

        fn passphrase_create(verify: Verify, user: &str, passphrase: Option<&str>) -> Command {
            Command::PasskeyCreate {
                origin: "https://example.com".into(),
                rp_id: None,
                challenge: webauthn::b64(&[3; 32]),
                user_id: webauthn::b64(user.as_bytes()),
                user_name: user.into(),
                user_display_name: String::new(),
                exclude: Vec::new(),
                verify,
                passphrase: passphrase.map(Secret::new),
            }
        }

        fn passphrase_get(
            passkey: &crate::protocol::LoginRef,
            verify: Verify,
            passphrase: Option<&str>,
        ) -> Command {
            Command::PasskeyGet {
                origin: "https://example.com".into(),
                rp_id: Some("example.com".into()),
                passkey: passkey.clone(),
                challenge: webauthn::b64(&[4; 32]),
                verify,
                fresh_verification: false,
                passphrase: passphrase.map(Secret::new),
            }
        }

        /// The flags byte of a registration's or assertion's authenticator data.
        fn flags(reply: &Reply) -> (u8, bool) {
            let (data, verified) = match reply {
                Reply::PasskeyCreated {
                    authenticator_data,
                    verified,
                    ..
                }
                | Reply::PasskeyAssertion {
                    authenticator_data,
                    verified,
                    ..
                } => (authenticator_data, *verified),
                other => panic!("{other:?}"),
            };
            (webauthn::unb64(data).unwrap()[32], verified)
        }

        fn count(daemon: &Daemon) -> usize {
            daemon
                .with(|s| Ok(list(s, "https://example.com", None)?.1.len()))
                .unwrap()
        }

        fn browser_caller() -> CallerInfo {
            let mut caller = CallerInfo::unverified("browser host");
            caller.class = CallerClass::BrowserHost;
            caller.check = Check::Signature;
            caller
        }

        #[tokio::test]
        async fn passkey_verification_grace_is_per_vault_and_never_slides() {
            let f = unlocked().await;
            let daemon = &f.daemon;
            let (conv, _closed) = conversation();
            let caller = browser_caller();
            let ctx = ReqCtx {
                caller: &caller,
                ..ReqCtx::for_tests(&conv)
            };
            crate::config::set_touch_id(&daemon.paths.config, false, false).unwrap();
            let list = || {
                daemon.clone().run(
                    Command::PasskeyList {
                        origin: "https://example.com".into(),
                        rp_id: None,
                    },
                    &ctx,
                )
            };
            let patch = |seconds| crate::config::SettingsPatch {
                passkey_verify_grace_secs: Some(seconds),
                ..Default::default()
            };
            daemon.set_settings(patch(300)).await.unwrap();
            assert_eq!(daemon.status().passkey_verify_grace_secs, 300);
            assert!(matches!(
                list().await.unwrap(),
                Reply::Passkeys {
                    verified: false,
                    ..
                }
            ));
            let made = daemon
                .clone()
                .run(
                    passphrase_create(Verify::Required, "alex", Some("test")),
                    &ctx,
                )
                .await
                .unwrap();
            let Reply::PasskeyCreated { passkey, .. } = made else {
                unreachable!()
            };
            let other = daemon.with(|s| s.create_vault("work")).unwrap();
            let vault = VaultId::from_bytes(unhex(&passkey.vault).unwrap());
            let window = Duration::from_secs(300);
            let (verified_at, stored) = daemon.with(|s| Ok(s.passkey_verified_at[&vault])).unwrap();
            assert_eq!(stored, window);
            daemon
                .with(|s| {
                    assert!(s.recently_verified(
                        vault,
                        window,
                        verified_at + window - Duration::from_secs(1)
                    ));
                    assert!(!s.recently_verified(vault, window, verified_at + window));
                    assert!(!s.recently_verified(vault, window * 2, verified_at + window));
                    assert!(!s.recently_verified(vault, window / 2, verified_at + window / 2));
                    assert!(!s.recently_verified(other, window, verified_at));
                    Ok(())
                })
                .unwrap();
            assert!(matches!(
                list().await.unwrap(),
                Reply::Passkeys { verified: true, passkeys, .. } if passkeys[0].verified
            ));
            let get = |verify| passphrase_get(&passkey, verify, None);
            for verify in [Verify::Required, Verify::Preferred] {
                let signing = daemon.clone().run(get(verify), &ctx).await.unwrap();
                assert_eq!(flags(&signing), (0x1d, true));
            }
            let registered = daemon
                .clone()
                .run(create(Verify::Required, "bob"), &ctx)
                .await
                .unwrap();
            assert_eq!(flags(&registered), (0x5d, true));
            let discouraged = daemon
                .clone()
                .run(get(Verify::Discouraged), &ctx)
                .await
                .unwrap();
            assert_eq!(flags(&discouraged), (0x19, false));
            let mut automatic = get(Verify::Preferred);
            if let Command::PasskeyGet {
                fresh_verification, ..
            } = &mut automatic
            {
                *fresh_verification = true;
            }
            assert!(daemon.clone().run(automatic, &ctx).await.is_err());
            daemon
                .with(|s| {
                    assert_eq!(s.passkey_verified_at[&vault], (verified_at, window));
                    s.passkey_verified_at
                        .insert(vault, (verified_at - window, window));
                    Ok(())
                })
                .unwrap();
            assert!(matches!(
                list().await.unwrap(),
                Reply::Passkeys { verified: false, passkeys, .. } if passkeys.iter().all(|p| !p.verified)
            ));
            assert!(
                daemon
                    .clone()
                    .run(get(Verify::Required), &ctx)
                    .await
                    .is_err()
            );

            daemon.lock().await;
            assert_eq!(code(&list().await.unwrap_err()), Some(ErrorCode::Locked));
            daemon
                .unlock(Zeroizing::new("test".into()), None)
                .await
                .unwrap();
            assert!(matches!(
                list().await.unwrap(),
                Reply::Passkeys { verified: true, passkeys, .. } if passkeys.iter().all(|p| p.verified)
            ));
            daemon.set_settings(patch(0)).await.unwrap();
            assert!(matches!(
                list().await.unwrap(),
                Reply::Passkeys {
                    verified: false,
                    ..
                }
            ));
            assert!(
                daemon
                    .clone()
                    .run(get(Verify::Required), &ctx)
                    .await
                    .is_err()
            );
            daemon.lock().await;
        }

        #[tokio::test]
        async fn changing_passkey_grace_requires_fresh_verification() {
            let f = unlocked().await;
            let daemon = &f.daemon;
            let (conv, _closed) = conversation();
            let caller = browser_caller();
            let ctx = ReqCtx {
                caller: &caller,
                ..ReqCtx::for_tests(&conv)
            };
            let made = daemon
                .with(|s| Ok(register(s, "https://example.com", None, "alex")))
                .unwrap();
            let get = || passphrase_get(&made.passkey, Verify::Required, None);
            let patch = |seconds| crate::config::SettingsPatch {
                passkey_verify_grace_secs: Some(seconds),
                ..Default::default()
            };
            let prompts = Arc::new(AtomicUsize::new(0));
            let (key, seen) = (f.key, prompts.clone());
            *daemon.biometric_hook.lock().unwrap() = Some(Arc::new(move |_| {
                seen.fetch_add(1, Ordering::SeqCst);
                Ok(Zeroizing::new(key))
            }));

            // Keep the mocked slot when the passphrase unlocks the store.
            crate::config::set_touch_id(&daemon.paths.config, false, false).unwrap();
            daemon.lock().await;
            daemon
                .unlock(Zeroizing::new("test".into()), None)
                .await
                .unwrap();
            crate::config::set_touch_id(&daemon.paths.config, true, false).unwrap();
            assert!(
                daemon
                    .with(|s| Ok(s.passkey_verified_at.is_empty()))
                    .unwrap()
            );
            daemon.set_settings(patch(3600)).await.unwrap();
            assert_eq!(
                flags(&daemon.clone().run(get(), &ctx).await.unwrap()),
                (0x1d, true)
            );
            assert_eq!(
                prompts.load(Ordering::SeqCst),
                1,
                "enabling grace doesn't reuse the unlock"
            );

            daemon.set_settings(patch(3600)).await.unwrap();
            daemon.clone().run(get(), &ctx).await.unwrap();
            assert_eq!(
                prompts.load(Ordering::SeqCst),
                1,
                "an unchanged duration preserves grace"
            );

            daemon.set_settings(patch(300)).await.unwrap();
            daemon.clone().run(get(), &ctx).await.unwrap();
            assert_eq!(
                prompts.load(Ordering::SeqCst),
                2,
                "changing the duration clears grace"
            );
            daemon.lock().await;
        }

        #[tokio::test]
        async fn passkey_grace_is_restricted_by_daemon_caller_identity() {
            let f = unlocked().await;
            let daemon = &f.daemon;
            let (conv, _closed) = conversation();
            crate::config::set_touch_id(&daemon.paths.config, false, false).unwrap();
            daemon
                .set_settings(crate::config::SettingsPatch {
                    passkey_verify_grace_secs: Some(300),
                    ..Default::default()
                })
                .await
                .unwrap();
            let made = daemon
                .with(|s| Ok(register(s, "https://example.com", None, "alex")))
                .unwrap();
            daemon.lock().await;
            daemon
                .unlock(Zeroizing::new("test".into()), None)
                .await
                .unwrap();

            let profile = crate::protocol::Secret::new("11".repeat(32));
            for (class, check, with_profile, allowed) in [
                (CallerClass::BrowserHost, Check::Signature, false, true),
                (CallerClass::Caller, Check::Signature, false, false),
                (CallerClass::App, Check::Signature, false, false),
                (CallerClass::AutoFill, Check::Signature, false, false),
                (
                    CallerClass::Caller,
                    Check::Unverified,
                    true,
                    cfg!(target_os = "linux"),
                ),
                (
                    CallerClass::Caller,
                    Check::None,
                    true,
                    cfg!(target_os = "linux"),
                ),
                (CallerClass::Caller, Check::Unverified, false, false),
                (CallerClass::Caller, Check::None, false, false),
            ] {
                let mut caller = CallerInfo::unverified("test");
                caller.class = class;
                caller.check = check;
                let ctx = ReqCtx {
                    caller: &caller,
                    profile: with_profile.then_some(&profile),
                    ..ReqCtx::for_tests(&conv)
                };
                let listed = daemon
                    .clone()
                    .run(
                        Command::PasskeyList {
                            origin: "https://example.com".into(),
                            rp_id: None,
                        },
                        &ctx,
                    )
                    .await
                    .unwrap();
                assert!(
                    matches!(
                        listed,
                        Reply::Passkeys { verified, passkeys, .. }
                            if verified == allowed && passkeys[0].verified == allowed
                    ),
                    "{class:?}/{check:?}"
                );
                let signed = daemon
                    .clone()
                    .run(passphrase_get(&made.passkey, Verify::Preferred, None), &ctx)
                    .await
                    .unwrap();
                assert_eq!(flags(&signed).1, allowed, "{class:?}/{check:?}");
            }
            daemon.lock().await;
        }

        #[tokio::test]
        async fn touch_id_but_not_device_session_unlock_starts_passkey_grace() {
            use crate::protocol::UnlockMethod;

            let f = unlocked().await;
            let daemon = &f.daemon;
            let key = f.key;
            *daemon.biometric_hook.lock().unwrap() =
                Some(Arc::new(move |_| Ok(Zeroizing::new(key))));
            let vault = daemon.with(|s| s.resolve(None)).unwrap();
            daemon
                .set_settings(crate::config::SettingsPatch {
                    passkey_verify_grace_secs: Some(300),
                    ..Default::default()
                })
                .await
                .unwrap();

            daemon.lock().await;
            assert!(
                daemon
                    .unlock_biometric_with_reason(None, "test")
                    .await
                    .unwrap()
            );
            let grace = daemon.passkey_verify_grace();
            assert!(
                daemon
                    .with(|s| Ok(s.recently_verified(vault, grace, Instant::now())))
                    .unwrap()
            );

            // Install a device-session fixture for the mocked unseal.
            let mut token =
                biometric::encode_header_with_flags(biometric::FLAG_DEVICE_SESSION, session::now())
                    .to_vec();
            token.push(16);
            token.extend_from_slice(&daemon.biometric_status().boot_uuid.unwrap());
            token.extend_from_slice(b"payload");
            daemon
                .with(|s| Ok(s.store.set_biometric(&key, &token)?))
                .unwrap();
            crate::config::set_settings(
                &daemon.paths.config,
                crate::config::SettingsPatch {
                    unlock_method: Some(UnlockMethod::DeviceSession),
                    ..Default::default()
                },
            )
            .unwrap();

            daemon.lock().await;
            assert!(
                !daemon
                    .unlock_biometric_with_reason(None, "test")
                    .await
                    .unwrap()
            );
            assert!(daemon.status().unlocked);
            assert!(
                daemon
                    .with(|s| Ok(s.passkey_verified_at.is_empty()))
                    .unwrap()
            );
            daemon.lock().await;
        }

        #[cfg(target_os = "macos")]
        #[tokio::test]
        async fn watch_approval_starts_passkey_grace_after_opt_in() {
            let f = unlocked().await;
            let daemon = &f.daemon;
            let (conv, _closed) = conversation();
            let caller = browser_caller();
            let ctx = ReqCtx {
                caller: &caller,
                ..ReqCtx::for_tests(&conv)
            };
            let mut token = b"DBSE\x01\x04".to_vec();
            token.extend_from_slice(&session::now().to_le_bytes());
            token.push(0); // No enrolled fingerprint state.
            token.extend_from_slice(b"payload");
            *lock(&daemon.biometric_status_override) = Some(biometric::BiometricStatus {
                enclave: true,
                watch: true,
                companion: true,
                biometrics_or_watch: true,
                console_unlocked: true,
                ..Default::default()
            });
            daemon
                .with(|s| Ok(s.store.set_biometric(&f.key, &token)?))
                .unwrap();
            assert!(!daemon.can_verify());

            crate::config::set_touch_id(&daemon.paths.config, true, true).unwrap();
            assert!(daemon.can_verify());
            let key = f.key;
            *daemon.biometric_hook.lock().unwrap() =
                Some(Arc::new(move |_| Ok(Zeroizing::new(key))));
            let grace_on = crate::config::SettingsPatch {
                passkey_verify_grace_secs: Some(300),
                ..Default::default()
            };
            daemon.set_settings(grace_on).await.unwrap();
            let vault = daemon.with(|s| s.resolve(None)).unwrap();
            let grace = daemon.passkey_verify_grace();
            let recent = || {
                daemon
                    .with(|s| Ok(s.recently_verified(vault, grace, Instant::now())))
                    .unwrap()
            };
            assert!(!recent());
            let made = daemon
                .clone()
                .run(create(Verify::Required, "alex"), &ctx)
                .await
                .unwrap();
            assert_eq!(flags(&made), (0x5d, true));
            assert!(recent(), "the watch-approved ceremony starts grace");

            daemon.lock().await;
            assert!(
                daemon
                    .unlock_biometric_with_reason(Some(60), "test")
                    .await
                    .unwrap()
            );
            assert!(recent(), "a watch-approved unlock starts grace");

            daemon
                .with(|s| {
                    s.passkey_verified_at.clear();
                    Ok(())
                })
                .unwrap();
            assert!(
                daemon
                    .unlock_biometric_with_reason(Some(120), "test")
                    .await
                    .unwrap()
            );
            assert!(
                recent(),
                "a fresh watch approval while unlocked starts grace"
            );
            daemon.lock().await;
        }

        #[tokio::test]
        async fn user_verified_is_set_only_after_touch_id() {
            let f = unlocked().await;
            let (conv, _closed) = conversation();
            let ctx = ReqCtx::for_tests(&conv);
            let calls = Arc::new(AtomicUsize::new(0));
            let (key, seen) = (f.key, calls.clone());
            *f.daemon.biometric_hook.lock().unwrap() = Some(Arc::new(move |_| {
                seen.fetch_add(1, Ordering::SeqCst);
                Ok(Zeroizing::new(key))
            }));

            let made = f
                .daemon
                .clone()
                .run(create(Verify::Preferred, "alex"), &ctx)
                .await
                .unwrap();
            assert_eq!(flags(&made), (0x5d, true), "UV after Touch ID");
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            let Reply::PasskeyCreated { passkey, .. } = made else {
                unreachable!()
            };
            let get = |verify| Command::PasskeyGet {
                origin: "https://example.com".into(),
                rp_id: Some("example.com".into()),
                passkey: passkey.clone(),
                challenge: webauthn::b64(&[4; 32]),
                verify,
                fresh_verification: false,
                passphrase: None,
            };
            let signed = f
                .daemon
                .clone()
                .run(get(Verify::Required), &ctx)
                .await
                .unwrap();
            assert_eq!(flags(&signed), (0x1d, true));

            // Discouraged: no prompt and no UV.
            let signed = f
                .daemon
                .clone()
                .run(get(Verify::Discouraged), &ctx)
                .await
                .unwrap();
            assert_eq!(flags(&signed), (0x19, false));
            assert_eq!(calls.load(Ordering::SeqCst), 2);

            // A key that doesn't open this store's Touch ID slot isn't proof.
            *f.daemon.biometric_hook.lock().unwrap() =
                Some(Arc::new(|_| Ok(Zeroizing::new([9; 32]))));
            assert!(
                f.daemon
                    .clone()
                    .run(get(Verify::Preferred), &ctx)
                    .await
                    .is_err()
            );

            // Cancelling Touch ID fails the ceremony and stores nothing.
            *f.daemon.biometric_hook.lock().unwrap() =
                Some(Arc::new(|_| Err(biometric::UnlockError::Cancelled)));
            let bob = create(Verify::Preferred, "bob");
            assert!(f.daemon.clone().run(bob, &ctx).await.is_err());
            assert_eq!(count(&f.daemon), 1);

            // Without Touch ID, `preferred` gets no UV and `required` fails
            // before anything is stored.
            crate::config::set_touch_id(&f.daemon.paths.config, false, false).unwrap();
            *f.daemon.biometric_hook.lock().unwrap() = Some(Arc::new(|_| unreachable!()));
            let signed = f
                .daemon
                .clone()
                .run(get(Verify::Preferred), &ctx)
                .await
                .unwrap();
            assert_eq!(flags(&signed), (0x19, false));
            assert!(
                f.daemon
                    .clone()
                    .run(get(Verify::Required), &ctx)
                    .await
                    .is_err()
            );
            let bob = |verify| create(verify, "bob");
            assert!(
                f.daemon
                    .clone()
                    .run(bob(Verify::Required), &ctx)
                    .await
                    .is_err()
            );
            assert_eq!(count(&f.daemon), 1, "nothing stored");
            let made = f
                .daemon
                .clone()
                .run(bob(Verify::Preferred), &ctx)
                .await
                .unwrap();
            assert_eq!(flags(&made), (0x59, false));
            assert_eq!(count(&f.daemon), 2);
        }

        /// A Mac without Touch ID (a Studio, Linux, a clamshell): the
        /// vault's passphrase is how a site that requires verification gets
        /// a real one.
        #[tokio::test]
        async fn required_verification_without_touch_id_takes_the_passphrase() {
            let f = unlocked().await;
            let (conv, _closed) = conversation();
            let ctx = ReqCtx::for_tests(&conv);
            crate::config::set_touch_id(&f.daemon.paths.config, false, false).unwrap();
            // The listing says so, so the extension knows to ask.
            let listed = f
                .daemon
                .clone()
                .run(
                    Command::PasskeyList {
                        origin: "https://example.com".into(),
                        rp_id: None,
                    },
                    &ctx,
                )
                .await
                .unwrap();
            assert!(matches!(
                listed,
                Reply::Passkeys {
                    can_verify: false,
                    can_verify_passphrase: true,
                    ..
                }
            ));

            // The right passphrase verifies, so UV=1, to register and to sign.
            let made = f
                .daemon
                .clone()
                .run(
                    passphrase_create(Verify::Required, "alex", Some("test")),
                    &ctx,
                )
                .await
                .unwrap();
            assert_eq!(flags(&made), (0x5d, true), "UV after the passphrase");
            let Reply::PasskeyCreated { passkey, .. } = made else {
                unreachable!()
            };
            let signed = f
                .daemon
                .clone()
                .run(
                    passphrase_get(&passkey, Verify::Required, Some("test")),
                    &ctx,
                )
                .await
                .unwrap();
            assert_eq!(flags(&signed), (0x1d, true));

            // Required with no passphrase fails before anything is stored or
            // signed, and says what to do.
            assert!(
                f.daemon
                    .with(|s| Ok(s.passkey_verified_at.is_empty()))
                    .unwrap()
            );
            let error = f
                .daemon
                .clone()
                .run(passphrase_create(Verify::Required, "bob", None), &ctx)
                .await
                .unwrap_err();
            let expected = if cfg!(windows) {
                "enter your passphrase or enable Windows Hello"
            } else {
                "enter your passphrase or enable Touch ID"
            };
            assert!(error.to_string().contains(expected), "{error}");
            assert_eq!(count(&f.daemon), 1, "nothing stored");
            assert!(
                f.daemon
                    .clone()
                    .run(passphrase_get(&passkey, Verify::Required, None), &ctx)
                    .await
                    .is_err()
            );

            // Preferred still asks nothing: UV=0, as it was.
            let made = f
                .daemon
                .clone()
                .run(passphrase_create(Verify::Preferred, "bob", None), &ctx)
                .await
                .unwrap();
            assert_eq!(flags(&made), (0x59, false));
            assert_eq!(count(&f.daemon), 2);
            let signed = f
                .daemon
                .clone()
                .run(passphrase_get(&passkey, Verify::Preferred, None), &ctx)
                .await
                .unwrap();
            assert_eq!(flags(&signed), (0x19, false));
        }

        /// A wrong passphrase is wrong here too: it stores and signs nothing,
        /// and counts against the same guess backoff as unlock.
        #[tokio::test]
        async fn a_wrong_passphrase_counts_and_stores_nothing() {
            use crate::daemon::guesses::FREE_FAILURES;

            let f = unlocked().await;
            let (conv, _closed) = conversation();
            let ctx = ReqCtx::for_tests(&conv);
            crate::config::set_touch_id(&f.daemon.paths.config, false, false).unwrap();
            let made = f
                .daemon
                .clone()
                .run(
                    passphrase_create(Verify::Required, "alex", Some("test")),
                    &ctx,
                )
                .await
                .unwrap();
            let Reply::PasskeyCreated { passkey, .. } = made else {
                unreachable!()
            };

            let error = f
                .daemon
                .clone()
                .run(
                    passphrase_create(Verify::Required, "bob", Some("nope")),
                    &ctx,
                )
                .await
                .unwrap_err();
            assert_eq!(error.to_string(), "wrong passphrase");
            assert_eq!(count(&f.daemon), 1, "nothing stored");
            assert!(
                f.daemon
                    .clone()
                    .run(
                        passphrase_get(&passkey, Verify::Required, Some("nope")),
                        &ctx
                    )
                    .await
                    .is_err()
            );

            // Two have gone: the free ones run out, then checks wait.
            let mut limited = false;
            for _ in 1..FREE_FAILURES {
                let error = f
                    .daemon
                    .clone()
                    .run(
                        passphrase_get(&passkey, Verify::Required, Some("nope")),
                        &ctx,
                    )
                    .await
                    .unwrap_err();
                if code(&error) == Some(ErrorCode::RateLimited) {
                    limited = true;
                    break;
                }
                assert_eq!(error.to_string(), "wrong passphrase");
            }
            assert!(limited, "the guesses back off as unlock's do");
        }

        #[tokio::test]
        async fn linked_delete_verifies_each_key_and_rechecks_after_consent() {
            use deadbolt_core::{Field, FieldType};
            for mode in ["cancel", "changed", "yes"] {
                let f = unlocked().await;
                let (conv, _closed) = conversation();
                let (login, keys) = f
                    .daemon
                    .with(|s| {
                        let vault = s.resolve(None)?;
                        let login = s.update(vault, |v, author| {
                            Ok(v.create_item(
                                author,
                                "login",
                                None,
                                [
                                    ("username".into(), Field::new(FieldType::Text, "alex")),
                                    (
                                        "url".into(),
                                        Field::new(FieldType::Url, "https://example.com"),
                                    ),
                                ],
                            )?
                            .0)
                        })?;
                        let keys = (0..2)
                            .map(|_| {
                                register(s, "https://example.com", None, "alex")
                                    .passkey
                                    .item
                            })
                            .collect::<Vec<_>>();
                        Ok((login.to_string(), keys))
                    })
                    .unwrap();
                let remove = |ids| Command::ItemRemove {
                    vault: None,
                    query: vec![login.clone()],
                    delete_linked_passkeys: ids,
                };
                let calls = Arc::new(AtomicUsize::new(0));
                let seen = calls.clone();
                let weak = Arc::downgrade(&f.daemon);
                let key = f.key;
                *f.daemon.biometric_hook.lock().unwrap() = Some(Arc::new(move |_| {
                    if seen.fetch_add(1, Ordering::SeqCst) == 1 {
                        if mode == "cancel" {
                            return Err(biometric::UnlockError::Cancelled);
                        }
                        if mode == "changed" {
                            weak.upgrade()
                                .unwrap()
                                .with(|s| Ok(register(s, "https://example.com", None, "alex")))
                                .unwrap();
                        }
                    }
                    Ok(Zeroizing::new(key))
                }));
                let ctx = ReqCtx::for_tests(&conv);
                assert!(
                    f.daemon
                        .clone()
                        .run(remove(vec![login.clone()]), &ctx)
                        .await
                        .is_err()
                );
                assert_eq!(calls.load(Ordering::SeqCst), 0);
                let command = remove(keys.clone());
                let activity =
                    deadbolt_engine::activity::draft(&command, CallerClass::Caller).unwrap();
                let result = f.daemon.clone().run(command, &ctx).await;
                assert_eq!(result.is_ok(), mode == "yes", "{mode}");
                if mode == "yes" {
                    let entry = activity.finish(ctx.caller.clone(), 1, &result);
                    let ids: Vec<_> = entry
                        .items
                        .iter()
                        .map(|i| i.id.as_deref().unwrap())
                        .collect();
                    assert_eq!(ids[0], login);
                    assert_eq!(&ids[1..], keys);
                    assert!(
                        entry.items[1..]
                            .iter()
                            .all(|i| i.title.starts_with("Passkey "))
                    );
                }
                assert_eq!(calls.load(Ordering::SeqCst), 2);
                let remaining = f
                    .daemon
                    .with(|s| Ok(s.vault(&s.resolve(None)?).items().len()))
                    .unwrap();
                assert_eq!(
                    remaining,
                    match mode {
                        "yes" => 0,
                        "changed" => 4,
                        _ => 3,
                    }
                );
            }
        }

        #[tokio::test]
        async fn deleting_a_passkey_requires_native_consent_when_available() {
            let f = unlocked().await;
            let (conv, _closed) = conversation();
            let made = f
                .daemon
                .with(|s| Ok(register(s, "https://example.com", None, "alex")))
                .unwrap();
            let remove = || Command::ItemRemove {
                delete_linked_passkeys: vec![],
                vault: Some(made.passkey.vault.clone()),
                query: vec![made.passkey.item.clone()],
            };
            *f.daemon.biometric_hook.lock().unwrap() =
                Some(Arc::new(|_| Err(biometric::UnlockError::Cancelled)));
            assert!(
                f.daemon
                    .clone()
                    .run(remove(), &ReqCtx::for_tests(&conv))
                    .await
                    .is_err()
            );
            assert_eq!(count(&f.daemon), 1);
            let key = f.key;
            let calls = Arc::new(AtomicUsize::new(0));
            let seen = calls.clone();
            *f.daemon.biometric_hook.lock().unwrap() = Some(Arc::new(move |_| {
                seen.fetch_add(1, Ordering::SeqCst);
                Ok(Zeroizing::new(key))
            }));
            f.daemon
                .clone()
                .run(remove(), &ReqCtx::for_tests(&conv))
                .await
                .unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(count(&f.daemon), 0);
        }

        #[tokio::test]
        async fn deletion_never_retargets_after_touch_id() {
            for vanished in [false, true] {
                let f = unlocked().await;
                let (conv, _closed) = conversation();
                let made = f
                    .daemon
                    .with(|s| Ok(register(s, "https://example.com", None, "alex")))
                    .unwrap();
                let vault = VaultId::from_bytes(unhex(&made.passkey.vault).unwrap());
                let id = ItemId::from_bytes(unhex(&made.passkey.item).unwrap());
                let weak = Arc::downgrade(&f.daemon);
                let key = f.key;
                *f.daemon.biometric_hook.lock().unwrap() = Some(Arc::new(move |_| {
                    let daemon = weak.upgrade().unwrap();
                    daemon
                        .with(|s| {
                            if vanished {
                                super::super::super::items::remove_id(s, vault, id, &[])?;
                            }
                            // Both names collide with the strings the old delete
                            // path would search again after consent.
                            if deadbolt_core::valid_name(&vault.to_string()) {
                                s.create_vault(&vault.to_string())?;
                            }
                            s.update(vault, |v, secret| {
                                Ok(v.create_item(secret, "login", Some(id.to_string()), [])?)
                            })?;
                            Ok(())
                        })
                        .unwrap();
                    Ok(Zeroizing::new(key))
                }));
                let removed = f
                    .daemon
                    .clone()
                    .run(
                        Command::ItemRemove {
                            delete_linked_passkeys: vec![],
                            vault: Some(made.passkey.vault),
                            query: vec![made.passkey.item],
                        },
                        &ReqCtx::for_tests(&conv),
                    )
                    .await;
                assert_eq!(removed.is_err(), vanished);
                f.daemon
                    .with(|s| {
                        let items = s.vault(&vault).items();
                        assert!(items.iter().any(|item| !item.deleted
                            && item.kind == "login"
                            && item.name.as_deref() == Some(id.to_string().as_str())));
                        assert!(s.vault(&vault).item(&id).unwrap().deleted);
                        Ok(())
                    })
                    .unwrap();
            }
        }

        #[tokio::test]
        async fn hanging_up_cancels_the_touch_id_prompt() {
            let f = unlocked().await;
            let (conv, closed) = conversation();
            let cancelled = Arc::new(AtomicUsize::new(0));
            let seen = cancelled.clone();
            *f.daemon.biometric_hook.lock().unwrap() = Some(Arc::new(move |cancel| {
                // A prompt nobody cancels gives up, so the test fails rather than hangs.
                for _ in 0..400 {
                    if cancel.is_cancelled() {
                        seen.fetch_add(1, Ordering::SeqCst);
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(biometric::UnlockError::Cancelled)
            }));
            let daemon = f.daemon.clone();
            let request = tokio::spawn(async move {
                let result = daemon
                    .run(create(Verify::Required, "alex"), &ReqCtx::for_tests(&conv))
                    .await;
                result.map(drop)
            });
            tokio::time::sleep(Duration::from_millis(30)).await;
            closed.send_replace(true);
            assert!(request.await.unwrap().is_err());
            for _ in 0..100 {
                if cancelled.load(Ordering::SeqCst) == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(cancelled.load(Ordering::SeqCst), 1);
            assert_eq!(count(&f.daemon), 0);
            assert!(f.daemon.passkey_prompt.lock().unwrap().is_none());
        }

        #[tokio::test]
        async fn passkey_sign_count_stays_zero_when_unset_and_advances_when_nonzero() {
            let f = unlocked().await;
            let daemon = &f.daemon;
            let (conv, _closed) = conversation();
            let ctx = ReqCtx::for_tests(&conv);
            let made = daemon
                .with(|s| Ok(register(s, "https://example.com", None, "alex")))
                .unwrap();

            let sign_count_of = |reply: Reply| -> u32 {
                let Reply::PasskeyAssertion {
                    authenticator_data, ..
                } = reply
                else {
                    panic!("expected PasskeyAssertion");
                };
                let auth = webauthn::unb64(&authenticator_data).unwrap();
                u32::from_be_bytes(auth[33..37].try_into().unwrap())
            };

            // Passkeys without sign-count keep emitting 0 and do not gain the field.
            let first = daemon
                .clone()
                .run(
                    passphrase_get(&made.passkey, Verify::Discouraged, None),
                    &ctx,
                )
                .await
                .unwrap();
            assert_eq!(sign_count_of(first), 0);
            daemon
                .with(|s| {
                    let (_, item) = find(s, &made.passkey, "example.com")?;
                    assert!(!item.fields.contains_key("sign-count"));
                    Ok(())
                })
                .unwrap();

            // Imported passkeys with a non-zero sign-count advance by 1 and persist.
            let set_count = |kind: &str, value: &str| {
                daemon
                    .with(|s| {
                        deadbolt_engine::items::set(
                            s,
                            Some(&made.passkey.vault),
                            std::slice::from_ref(&made.passkey.item),
                            vec![crate::protocol::FieldInput {
                                name: "sign-count".into(),
                                kind: Some(kind.into()),
                                value: value.into(),
                            }],
                            None,
                            &[],
                        )
                    })
                    .unwrap();
            };
            set_count("text", "41");
            let second = daemon
                .clone()
                .run(
                    passphrase_get(&made.passkey, Verify::Discouraged, None),
                    &ctx,
                )
                .await
                .unwrap();
            assert_eq!(sign_count_of(second), 42);
            daemon
                .with(|s| {
                    let (_, item) = find(s, &made.passkey, "example.com")?;
                    assert_eq!(item.fields["sign-count"].value.as_str(), "42");
                    assert_eq!(
                        item.fields["sign-count"].kind,
                        deadbolt_core::FieldType::Text
                    );
                    Ok(())
                })
                .unwrap();

            // A back-to-back assertion advances monotonically again.
            let third = daemon
                .clone()
                .run(
                    passphrase_get(&made.passkey, Verify::Discouraged, None),
                    &ctx,
                )
                .await
                .unwrap();
            assert_eq!(sign_count_of(third), 43);
            daemon
                .with(|s| {
                    let (_, item) = find(s, &made.passkey, "example.com")?;
                    assert_eq!(item.fields["sign-count"].value.as_str(), "43");
                    Ok(())
                })
                .unwrap();

            // A secret-typed sign-count stays secret after advancing on assertion,
            // even if stored with a secret subtype like otp whose validator would
            // reject the next decimal counter.
            for (kind, start, expected) in
                [("secret", "50", 51u32), ("otp", "22222227", 22_222_228u32)]
            {
                set_count(kind, start);
                let reply = daemon
                    .clone()
                    .run(
                        passphrase_get(&made.passkey, Verify::Discouraged, None),
                        &ctx,
                    )
                    .await
                    .unwrap();
                assert_eq!(sign_count_of(reply), expected);
                daemon
                    .with(|s| {
                        let (_, item) = find(s, &made.passkey, "example.com")?;
                        assert_eq!(
                            item.fields["sign-count"].value.as_str(),
                            expected.to_string()
                        );
                        assert_eq!(
                            item.fields["sign-count"].kind,
                            deadbolt_core::FieldType::Secret
                        );
                        Ok(())
                    })
                    .unwrap();
            }

            // Exhausted u32::MAX fails explicitly instead of repeating u32::MAX.
            set_count("text", &u32::MAX.to_string());
            let exhausted = daemon
                .clone()
                .run(
                    passphrase_get(&made.passkey, Verify::Discouraged, None),
                    &ctx,
                )
                .await;
            assert!(exhausted.is_err());
        }
    }
}
