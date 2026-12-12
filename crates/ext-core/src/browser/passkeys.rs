//! Passkeys for pages: listing a relying party's, a registration, a
//! sign-in, and the advisory WebAuthn signals. The passphrase is how this
//! device verifies the user.

use std::collections::BTreeMap;

use anyhow::Result;
use deadbolt_core::{VaultId, accounts::linked_login, passkeys::user_text};
use deadbolt_engine::{autofill, fail, items, passkeys};
use deadbolt_proto::browser::{
    Body, CredentialSignal, Passkey, PasskeyAssertion, PasskeyCreate, PasskeyCreated, PasskeyGet,
    PasskeyList, Passkeys,
};
use deadbolt_proto::daemon::{ErrorCode, FieldInput, Secret, Verify};

use super::{
    Answer, MAX_CHALLENGE, MAX_CREDENTIAL_ID, MAX_EXCLUDE, MAX_USER_ID, MAX_USER_NAME_BYTES,
    Refusal, at_most, check_page, check_passphrase, parse_ref, take,
};
use crate::session::{Session, WallClock, lock};

impl Session {
    /// Project only the two refs, from one live snapshot. A missing,
    /// unlinked or no longer eligible item contributes no relationship.
    pub(crate) fn menu_links(
        &self,
        origin: &str,
        rp: &str,
        refs: Vec<String>,
    ) -> Result<BTreeMap<String, String>> {
        let rp = passkeys::rp_id(origin, Some(rp))?;
        let site = autofill::site(origin)?;
        self.read(|s| {
            self.check_open()?;
            Ok(refs
                .into_iter()
                .filter_map(|key| {
                    let (vault, item) = passkeys::find(s, &key.parse().ok()?, &rp).ok()?;
                    let login = autofill::login_ref(&vault, &linked_login(&item)?);
                    autofill::find(s, &login, &site).ok()?;
                    Some((key, login.to_string()))
                })
                .collect())
        })
    }

    pub(super) fn passkey_list(&self, list: PasskeyList) -> Answer {
        check_page(&list.origin, list.rp_id.as_deref())?;
        take(&mut lock(&self.limits).passkeys)?;
        self.read(|s| {
            self.check_open()?;
            let (rp_id, found) = passkeys::list(s, &list.origin, list.rp_id.as_deref())?;
            let mut grace = lock(&self.passkey_grace);
            grace.expire(self.passkey_grace_seconds(), WallClock.sample());
            Ok(Body::Passkeys(Passkeys {
                rp_id,
                can_verify: false,
                verified: s.resolve(None).is_ok_and(|id| grace.contains(&id)),
                can_verify_passphrase: true,
                passkeys: found
                    .into_iter()
                    .map(|mut key| {
                        key.verified = VaultId::from_hex(&key.passkey.vault)
                            .is_some_and(|id| grace.contains(&id));
                        Passkey::from(key)
                    })
                    .collect(),
            }))
        })
    }

    /// Advisory WebAuthn signals: never a delete, only marks for inspection.
    pub(super) fn passkey_signal(&self, origin: &str, signal: CredentialSignal) -> Answer {
        use deadbolt_core::webauthn;
        let rp = match &signal {
            CredentialSignal::Unknown {
                rp_id,
                credential_id,
            } => {
                at_most("credentialId", credential_id, MAX_CREDENTIAL_ID)?;
                webauthn::unb64(credential_id).map_err(|_| Refusal::bad("invalid credentialId"))?;
                rp_id
            }
            CredentialSignal::Accepted {
                rp_id,
                user_id,
                all_accepted_credential_ids,
            } => {
                webauthn::user_handle(user_id).map_err(|_| Refusal::bad("invalid userId"))?;
                if all_accepted_credential_ids.len() > MAX_EXCLUDE {
                    return Err(Refusal::bad("too many accepted credentials"));
                }
                for id in all_accepted_credential_ids {
                    at_most("credentialId", id, MAX_CREDENTIAL_ID)?;
                    if webauthn::unb64(id).map_or(true, |bytes| bytes.is_empty()) {
                        return Err(Refusal::bad("invalid credentialId"));
                    }
                }
                rp_id
            }
            CredentialSignal::Details {
                rp_id,
                user_id,
                name,
                display_name,
            } => {
                webauthn::user_handle(user_id).map_err(|_| Refusal::bad("invalid userId"))?;
                if name.len() > MAX_USER_NAME_BYTES || display_name.len() > MAX_USER_NAME_BYTES {
                    return Err(Refusal::bad("user details are too long"));
                }
                rp_id
            }
        };
        check_page(origin, Some(rp))?;
        take(&mut lock(&self.limits).passkeys)?;
        let rp = deadbolt_core::passkeys::rp_id(origin, Some(rp))
            .map_err(|_| Refusal::bad("this relying party ID isn't this site's"))?;
        self.with(|s| {
            let (_, keys) = passkeys::list(s, origin, Some(&rp))?;
            for key in keys {
                if let CredentialSignal::Unknown { credential_id, .. } = &signal
                    && &key.credential_id != credential_id
                {
                    continue;
                }
                let Ok((_, item)) = passkeys::find(s, &key.passkey, &rp) else {
                    continue;
                };
                let value = |name: &str| item.fields.get(name).map(|f| f.value.to_string());
                let Some((mut set, mut unset)) =
                    signal_fields(&signal, &key.credential_id, value("user-handle").as_deref())
                else {
                    continue;
                };
                set.retain(|field| value(&field.name).as_deref() != Some(field.value.as_str()));
                unset.retain(|name| value(name).is_some());
                if set.is_empty() && unset.is_empty() {
                    continue;
                }
                items::set(
                    s,
                    Some(&key.passkey.vault),
                    std::slice::from_ref(&key.passkey.item),
                    set,
                    None,
                    &unset,
                )?;
            }
            Ok(())
        })?;
        Ok(Body::PasskeySignal)
    }

    /// Fresh verification or an explicit passphrase bypasses cached verification.
    fn verify(
        &self,
        vault: VaultId,
        verify: Verify,
        passphrase: Option<&Secret>,
        fresh: bool,
    ) -> Result<bool> {
        self.check_open()?;
        if verify == Verify::Discouraged {
            return Ok(false);
        }
        let seconds = self.passkey_grace_seconds();
        if let Some(passphrase) = passphrase {
            if !self
                .store
                .verify_passphrase(passphrase.expose().as_bytes())?
            {
                return Err(fail(ErrorCode::WrongPassphrase, "wrong passphrase"));
            }
            lock(&self.passkey_grace).record([vault], seconds, WallClock.sample());
            return Ok(true);
        }
        if !fresh {
            let mut grace = lock(&self.passkey_grace);
            grace.expire(seconds, WallClock.sample());
            if grace.contains(&vault) {
                return Ok(true);
            }
        }
        if fresh || verify == Verify::Required {
            return Err(fail(
                ErrorCode::Forbidden,
                "this site requires user verification: enter your passphrase",
            ));
        }
        Ok(false)
    }

    /// A passkey registration (`passkey-create`).
    pub fn passkey_create(&self, create: PasskeyCreate) -> Answer {
        check_page(&create.origin, create.rp_id.as_deref())?;
        at_most("challenge", &create.challenge, MAX_CHALLENGE)?;
        at_most("user.id", &create.user.id, MAX_USER_ID)?;
        if create.user.name.len() > MAX_USER_NAME_BYTES
            || create.user.display_name.len() > MAX_USER_NAME_BYTES
        {
            return Err(Refusal::bad("the user's name is too long"));
        }
        if create.exclude.len() > MAX_EXCLUDE {
            return Err(Refusal::bad(format!(
                "exclude names at most {MAX_EXCLUDE} credentials"
            )));
        }
        for id in &create.exclude {
            at_most("a credential id", id, MAX_CREDENTIAL_ID)?;
        }
        check_passphrase(&create.passphrase)?;
        let (made, verified) = self.with(|s| {
            let mut new = passkeys::check_create(
                s,
                &create.origin,
                create.rp_id.as_deref(),
                &create.challenge,
                &create.user.id,
                &create.user.name,
                &create.exclude,
            )?;
            new.display_name = user_text(&create.user.display_name);
            let vault = s.resolve(None)?;
            let verified = self.verify(
                vault,
                create.user_verification,
                create.passphrase.as_ref(),
                false,
            )?;
            self.check_open()?;
            let now = i64::try_from(WallClock.now_secs()).unwrap_or(i64::MAX);
            let made = passkeys::create_passkey(s, &new, verified, now)?;
            Ok((made, verified))
        })?;
        Ok(Body::PasskeyCreated(PasskeyCreated {
            passkey: made.passkey.to_string(),
            credential_id: made.credential_id,
            client_data_json: made.client_data_json,
            attestation_object: made.attestation_object,
            authenticator_data: made.authenticator_data,
            public_key: made.public_key,
            verified,
        }))
    }

    /// A passkey sign-in (`passkey-get`).
    pub fn passkey_get(&self, get: PasskeyGet) -> Answer {
        check_page(&get.origin, get.rp_id.as_deref())?;
        at_most("challenge", &get.challenge, MAX_CHALLENGE)?;
        check_passphrase(&get.passphrase)?;
        let passkey = parse_ref(&get.passkey)?;
        let rp = passkeys::rp_id(&get.origin, get.rp_id.as_deref())?;
        deadbolt_core::webauthn::challenge(&get.challenge)
            .map_err(|e| Refusal::bad(e.to_string()))?;
        if get.fresh_verification && get.user_verification == Verify::Discouraged {
            return Err(Refusal::bad("fresh verification cannot be discouraged"));
        }
        let (signed, verified) = self.with(|s| {
            let (vault, _) = passkeys::find(s, &passkey, &rp)?;
            let verified = self.verify(
                vault,
                get.user_verification,
                get.passphrase.as_ref(),
                get.fresh_verification,
            )?;
            let signed = passkeys::sign(s, &get.origin, &rp, &passkey, &get.challenge, verified)?;
            self.check_open()?;
            passkeys::confirm(s, &passkey, &rp, signed.next_sign_count)?;
            Ok((signed, verified))
        })?;
        Ok(Body::PasskeyAssertion(PasskeyAssertion {
            credential_id: signed.credential_id,
            client_data_json: signed.client_data_json,
            authenticator_data: signed.authenticator_data,
            signature: signed.signature,
            user_handle: signed.user_handle,
            verified,
        }))
    }
}

/// Advisory reconciliation never deletes or changes key material.
fn signal_fields(
    signal: &CredentialSignal,
    credential_id: &str,
    user_handle: Option<&str>,
) -> Option<(Vec<FieldInput>, Vec<String>)> {
    let mut fields = Vec::new();
    let mut unset = Vec::new();
    let mut set = |name: &str, value: String| {
        fields.push(FieldInput {
            name: name.into(),
            kind: Some("text".into()),
            value,
        })
    };
    match signal {
        CredentialSignal::Unknown { .. } => set("rp-unknown", "1".into()),
        CredentialSignal::Accepted {
            user_id,
            all_accepted_credential_ids,
            ..
        } => {
            if user_handle != Some(user_id.as_str()) {
                return None;
            }
            if all_accepted_credential_ids
                .iter()
                .any(|id| id == credential_id)
            {
                unset.extend(["unconfirmed".into(), "rp-unknown".into()]);
            } else {
                set("rp-unknown", "1".into());
            }
        }
        CredentialSignal::Details {
            user_id,
            name,
            display_name,
            ..
        } => {
            if user_handle != Some(user_id.as_str()) {
                return None;
            }
            for (field, raw) in [("username", name), ("display-name", display_name)] {
                let text = user_text(raw);
                if text.is_empty() {
                    unset.push(field.into());
                } else {
                    set(field, text);
                }
            }
        }
    }
    Some((fields, unset))
}
