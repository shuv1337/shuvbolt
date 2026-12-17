//! One approved assertion for an already pending top-level browser ceremony.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use anyhow::Result;
use tokio::sync::{Notify, watch};

use super::super::{ProfileId, is_enrolled, load};
use super::{Browser, Confirm, Duration, Instant, PREFLIGHT, WAKE, new_id, page_origin};
use crate::daemon::{Conversation, Daemon, ErrorCode, ask, fail, session};
use crate::lock;
use crate::protocol::{
    AskCandidate, BrowserLogin, CallerInfo, ChosenTarget, LoginRef, LoginReport, PasskeyCandidate,
    PasskeyContext, PasskeyReason as Refusal, PasskeyRedeem, PasskeyState, PasskeyStatus, Reply,
    Secret, Verify,
};
use deadbolt_engine::{activity::PasskeyAudit, passkeys};

const REQUEST_TTL: Duration = Duration::from_secs(150);
const GRANT_TTL: Duration = Duration::from_secs(10);

#[derive(Default)]
pub(in crate::daemon) struct PasskeyFlights(Mutex<HashMap<String, Arc<Flight>>>);

struct Flight {
    epoch: u64,
    caller_closed: watch::Receiver<bool>,
    state: Mutex<State>,
    changed: Notify,
    cancelled: watch::Sender<Option<Refusal>>,
}

#[derive(Default)]
struct State {
    probes: Vec<Probe>,
    winner: Option<Browser>,
    focus: Option<BrowserLogin>,
    grant: Option<Grant>,
    signed: bool,
    result: Option<PasskeyState>,
}

struct Probe {
    browser: Browser,
    token: Secret,
    answer: Option<(PasskeyCandidate, Instant)>,
}

#[derive(Clone, Copy)]
struct Request<'a> {
    conv: &'a Conversation,
    caller: &'a CallerInfo,
    id: &'a str,
    origin: &'a str,
    rp_id: Option<&'a str>,
    vault: Option<&'a str>,
    purpose: &'a str,
    scope: &'a str,
}

struct Grant {
    expected: PasskeyRedeem,
    until: Instant,
    credential_id: String,
    verified: bool,
    remote: Option<ask::RemotePasskey>,
}

impl Grant {
    fn matches(&self, got: &PasskeyRedeem, now: Instant) -> bool {
        now < self.until && &self.expected == got
    }
}

impl PasskeyFlights {
    pub(in crate::daemon) fn on_lock(&self) {
        for flight in lock(&self.0).values() {
            flight.cancel(Refusal::Locked);
        }
    }

    pub(in crate::daemon) fn browser_gone(&self, conn: u64) {
        self.browser_lost(|b| b.conn == conn);
    }

    pub(in crate::daemon) fn profile_gone(&self, id: &str) {
        self.browser_lost(|b| ProfileId(b.profile).hex() == id);
    }

    fn browser_lost(&self, lost: impl Fn(Browser) -> bool) {
        for flight in lock(&self.0).values() {
            let mut state = lock(&flight.state);
            if state
                .winner
                .map_or_else(|| state.probes.iter().any(|p| lost(p.browser)), &lost)
            {
                flight.cancel_with(&mut state, Refusal::Cancelled);
            }
        }
    }

    fn for_redemption(&self, redemption: &PasskeyRedeem) -> Option<Arc<Flight>> {
        let flights = lock(&self.0);
        // A valid token with a changed request ID still burns the original
        // grant. A request with a changed token burns that request's grant.
        flights
            .values()
            .find(|flight| {
                lock(&flight.state)
                    .grant
                    .as_ref()
                    .is_some_and(|grant| grant.expected.grant == redemption.grant)
            })
            .or_else(|| flights.get(&redemption.request))
            .cloned()
    }

    fn get(&self, request: &str) -> Option<Arc<Flight>> {
        lock(&self.0).get(request).cloned()
    }
}

impl Flight {
    fn cancel(&self, reason: Refusal) {
        self.cancel_with(&mut lock(&self.state), reason);
    }

    fn cancel_with(&self, state: &mut State, reason: Refusal) {
        state.grant.take();
        self.cancelled.send_if_modified(|previous| {
            if previous.is_some() {
                return false;
            }
            *previous = Some(reason);
            true
        });
    }
}

/// Withdraw the request and any reservations on every exit path.
struct Cleanup<'a> {
    daemon: &'a Daemon,
    request: &'a str,
    flight: Arc<Flight>,
}

impl Drop for Cleanup<'_> {
    fn drop(&mut self) {
        lock(&self.daemon.passkey_flights.0).remove(self.request);
        let state = lock(&self.flight.state);
        for probe in &state.probes {
            self.daemon
                .watchers
                .send_login(Some(probe.browser.conn), |_| BrowserLogin::Cancel {
                    request: self.request.to_owned(),
                });
        }
    }
}

fn refusal(error: &anyhow::Error) -> Refusal {
    match crate::client::code(error) {
        Some(ErrorCode::Locked) => Refusal::Locked,
        Some(ErrorCode::Denied | ErrorCode::Forbidden) => Refusal::Denied,
        Some(ErrorCode::Cancelled) => Refusal::Cancelled,
        _ => Refusal::Failed,
    }
}

impl Daemon {
    pub(in crate::daemon) async fn browser_passkey(
        self: &Arc<Self>,
        caller: &CallerInfo,
        conv: &Conversation,
        origin: String,
        rp_id: Option<String>,
        vault: Option<String>,
        purpose: String,
    ) -> Result<Reply> {
        let request = new_id()?;
        let origin = bare_origin(&origin);
        let mut audit = PasskeyAudit {
            origin: origin.clone(),
            ..PasskeyAudit::default()
        };
        let result = match origin {
            Some(origin) if !purpose.trim().is_empty() => {
                match rp_id
                    .as_deref()
                    .map(|rp| passkeys::rp_id(&origin, Some(rp)))
                    .transpose()
                {
                    Ok(rp_id) => {
                        audit.rp_id.clone_from(&rp_id);
                        let scope = format!("browser-passkey\0{origin}");
                        self.run_browser_passkey(
                            Request {
                                conv,
                                caller,
                                id: &request,
                                origin: &origin,
                                rp_id: rp_id.as_deref(),
                                vault: vault.as_deref(),
                                purpose: &purpose,
                                scope: &scope,
                            },
                            &mut audit,
                        )
                        .await
                    }
                    Err(_) => Err(Refusal::InvalidRequest),
                }
            }
            _ => Err(Refusal::InvalidRequest),
        };
        Ok(self.finish_browser_passkey(caller, request, result, audit))
    }

    pub(in crate::daemon) fn screened_browser_passkey(
        &self,
        caller: &CallerInfo,
        origin: &str,
        rp_id: Option<&str>,
        error: &anyhow::Error,
    ) -> Result<Reply> {
        let origin = bare_origin(origin);
        let rp_id = origin
            .as_deref()
            .zip(rp_id)
            .and_then(|(origin, rp)| passkeys::rp_id(origin, Some(rp)).ok());
        Ok(self.finish_browser_passkey(
            caller,
            new_id()?,
            Err(refusal(error)),
            PasskeyAudit {
                origin,
                rp_id,
                ..PasskeyAudit::default()
            },
        ))
    }

    fn finish_browser_passkey(
        &self,
        caller: &CallerInfo,
        request: String,
        result: Result<(), Refusal>,
        audit: PasskeyAudit,
    ) -> Reply {
        let status = PasskeyStatus {
            request,
            state: if result.is_ok() {
                PasskeyState::Asserted
            } else {
                PasskeyState::Refused
            },
            reason: result.err(),
        };
        self.record(audit.entry(caller.clone(), session::now(), &status));
        Reply::BrowserPasskey { status }
    }

    async fn run_browser_passkey(
        self: &Arc<Self>,
        request: Request<'_>,
        audit: &mut PasskeyAudit,
    ) -> Result<(), Refusal> {
        let Request {
            conv, id, scope, ..
        } = request;
        if self.is_screen_locked() {
            return Err(Refusal::Locked);
        }
        let epoch = self.with(|s| Ok(s.epoch)).map_err(|_| Refusal::Locked)?;
        self.ensure_confirm_not_cooling(scope)
            .map_err(|_| Refusal::Denied)?;
        let flight = Arc::new(Flight {
            epoch,
            caller_closed: conv.closed.clone(),
            state: Mutex::default(),
            changed: Notify::new(),
            cancelled: watch::channel(None).0,
        });
        {
            let mut flights = lock(&self.passkey_flights.0);
            if flights.len() >= 16 {
                return Err(Refusal::Failed);
            }
            flights.insert(id.to_owned(), flight.clone());
        }
        let cleanup = Cleanup {
            daemon: self,
            request: id,
            flight,
        };
        let flight = &cleanup.flight;
        if self.is_screen_locked() || !self.with(|s| Ok(s.epoch == epoch)).unwrap_or(false) {
            return Err(Refusal::Locked);
        }
        let deadline = Instant::now() + REQUEST_TTL;
        let mut cancelled = flight.cancelled.subscribe();
        let mut stopping = self.stopping.subscribe();
        let result = tokio::select! {
            biased;
            reason = cancelled.wait_for(Option::is_some) => Err(reason.ok().and_then(|r| *r).unwrap_or(Refusal::Cancelled)),
            () = conv.closed() => Err(Refusal::Cancelled),
            _ = stopping.wait_for(|stop| *stop) => Err(Refusal::Cancelled),
            _ = tokio::time::sleep_until(deadline) => Err(Refusal::Expired),
            result = self.approve_passkey(request, deadline, flight, audit) => result,
        };
        // Serialize termination with redemption. Once signed, anything except
        // a positive browser acknowledgement is an unknown delivery.
        let mut state = lock(&flight.state);
        flight.cancel_with(&mut state, Refusal::Cancelled);
        if state.signed {
            return if state.result == Some(PasskeyState::Asserted) {
                Ok(())
            } else {
                Err(Refusal::DeliveryUnknown)
            };
        }
        result
    }

    async fn approve_passkey(
        self: &Arc<Self>,
        request: Request<'_>,
        deadline: Instant,
        flight: &Flight,
        audit: &mut PasskeyAudit,
    ) -> Result<(), Refusal> {
        let Request {
            conv,
            caller,
            id: request,
            origin,
            rp_id,
            vault,
            purpose,
            scope,
        } = request;
        if !self.watchers.wait_for_browser(WAKE).await {
            return Err(Refusal::NoPending);
        }
        let browsers = self.watchers.browsers();
        if browsers.is_empty() {
            return Err(Refusal::NoPending);
        }
        {
            let mut state = lock(&flight.state);
            for browser in &browsers {
                state.probes.push(Probe {
                    browser: *browser,
                    token: Secret::new(new_id().map_err(|_| Refusal::Failed)?),
                    answer: None,
                });
            }
            for probe in &state.probes {
                self.watchers.send_login(Some(probe.browser.conn), |_| {
                    BrowserLogin::PasskeyProbe {
                        request: request.to_owned(),
                        origin: origin.to_owned(),
                        rp_id: rp_id.map(str::to_owned),
                        watcher: probe.token.clone(),
                    }
                });
            }
        }
        let find = async {
            loop {
                let changed = flight.changed.notified();
                if let Some(winner) = pick(&lock(&flight.state).probes)? {
                    return Ok(winner);
                }
                changed.await;
            }
        };
        let (browser, watcher, candidate, received) = tokio::time::timeout(PREFLIGHT, find)
            .await
            .map_err(|_| Refusal::Expired)??;
        if browsers != self.watchers.browsers() {
            return Err(Refusal::Cancelled);
        }
        let PasskeyCandidate::One {
            pin,
            nonce,
            options,
            context,
            remaining_ms,
        } = candidate
        else {
            unreachable!("only one candidate can win");
        };
        if pin.origin != origin
            || pin.frame_id != 0
            || pin.tab_id < 0
            || pin.document_id.is_empty()
            || pin.document_id.len() > 256
            || !token_shape(&nonce)
            || options.allow_credentials.len() > 64
            || options
                .allow_credentials
                .iter()
                .any(|id| id.len() > 1364 || deadbolt_core::webauthn::unb64(id).is_err())
            || crate::webauthn::challenge(options.challenge.expose()).is_err()
            || passkeys::rp_id(origin, Some(&pin.rp_id)).as_ref().ok() != Some(&pin.rp_id)
            || rp_id.is_some_and(|rp| rp != pin.rp_id)
        {
            return Err(Refusal::InvalidRequest);
        }
        audit.rp_id = Some(pin.rp_id.clone());
        audit.context = Some(context);
        let deadline = deadline.min(received + Duration::from_millis(u64::from(remaining_ms)));
        if deadline <= Instant::now() {
            return Err(Refusal::Expired);
        }
        {
            let mut state = lock(&flight.state);
            // A document can abort after its candidate reply and before the
            // other browsers finish preflight.
            if !state.probes.iter().any(|probe| {
                probe.browser == browser
                    && matches!(probe.answer, Some((PasskeyCandidate::One { .. }, _)))
            }) {
                return Err(Refusal::Cancelled);
            }
            state.winner = Some(browser);
            state.focus = Some(BrowserLogin::Focus {
                request: request.to_owned(),
                origin: origin.to_owned(),
                tab: pin.tab_id,
                document: pin.document_id.clone(),
            });
            for loser in state.probes.iter().filter(|p| p.browser != browser) {
                self.watchers
                    .send_login(Some(loser.browser.conn), |_| BrowserLogin::Cancel {
                        request: request.to_owned(),
                    });
            }
        }
        let (profile, keys) = self
            .with(|s| {
                s.check_passkey_epoch(flight.epoch)?;
                let profiles = load(s)?;
                let profile_id = ProfileId(browser.profile).hex();
                let profile = profiles
                    .into_iter()
                    .find(|p| p.id == profile_id)
                    .ok_or_else(|| fail(ErrorCode::Cancelled, "the browser profile was removed"))?;
                let vault = match vault {
                    Some(vault) => match s.resolve(Some(vault)) {
                        Ok(vault) => Some(vault.to_string()),
                        Err(_) => return Ok((profile, Vec::new())),
                    },
                    None => None,
                };
                let (_, mut keys) = passkeys::list(s, origin, Some(&pin.rp_id))?;
                keys.retain(|key| {
                    vault.as_ref().is_none_or(|v| v == &key.passkey.vault)
                        && !key.credential_id.is_empty()
                        && (options.allow_credentials.is_empty()
                            || options.allow_credentials.contains(&key.credential_id))
                });
                Ok((profile, keys))
            })
            .map_err(|error| refusal(&error))?;
        if keys.is_empty() {
            return Err(Refusal::NoPasskey);
        }
        if keys.len() > 64 {
            return Err(Refusal::Failed);
        }
        let can_verify = self.can_verify();
        let uv_required = options.user_verification == Verify::Required;
        if uv_required && !can_verify && !self.has_cross_device_peers() {
            return Err(Refusal::VerificationRequired);
        }
        let candidates = keys
            .iter()
            .map(|key| {
                let title = ask::clean_text(key.username.as_deref().unwrap_or(""), 68, "Passkey");
                let short: String = key.passkey.item.chars().take(6).collect();
                AskCandidate {
                    target: ChosenTarget {
                        vault: key.passkey.vault.clone(),
                        item_id: key.passkey.item.clone(),
                        field: "browser-passkey".into(),
                    },
                    title: format!("{title} · {short}"),
                    vault_name: ask::clean_text(&key.vault, 80, ""),
                    detail: String::new(),
                }
            })
            .collect();
        let (title, note) = match context {
            PasskeyContext::SignIn => (
                "Sign in with a passkey",
                "Approves one passkey assertion in this browser.",
            ),
            PasskeyContext::Reauth | PasskeyContext::Uncertain => (
                "Re-authenticate with a passkey",
                "This may authorize a sensitive action in an existing session.",
            ),
        };
        let who = ask::caller_display(caller);
        let browser_label = ask::clean_text(&profile.label, 80, "Browser");
        let approved = async {
            let (chosen, remote) = self
                .confirm_passkey_on_card(
                    conv,
                    Confirm {
                        scope,
                        caller: &who,
                        service: &browser_label,
                        vault: "",
                        field: "browser-passkey",
                        destination: origin,
                        title,
                        note,
                        allow: "Use passkey once",
                        purpose,
                        username: None,
                        saved_host: Some(&pin.rp_id),
                        open_tab: Some(request),
                        candidates,
                    },
                    ask::PasskeyPrompt {
                        keys: &keys,
                        deadline,
                        context: match context {
                            PasskeyContext::SignIn => {
                                deadbolt_core::approve::PasskeyContext::SignIn
                            }
                            PasskeyContext::Reauth => {
                                deadbolt_core::approve::PasskeyContext::Reauth
                            }
                            PasskeyContext::Uncertain => {
                                deadbolt_core::approve::PasskeyContext::Uncertain
                            }
                        },
                        uv_required,
                        can_verify,
                    },
                )
                .await
                .map_err(|e| {
                    if uv_required
                        && !can_verify
                        && crate::client::code(&e) == Some(ErrorCode::InteractionRequired)
                    {
                        Refusal::VerificationRequired
                    } else {
                        refusal(&e)
                    }
                })?;
            let chosen = chosen.ok_or(Refusal::Cancelled)?;
            let key = keys
                .into_iter()
                .find(|key| key.passkey.vault == chosen.vault && key.passkey.item == chosen.item_id)
                .ok_or(Refusal::Cancelled)?;
            audit.selected = Some(key.passkey.clone());
            let verified = if let Some(remote) = remote {
                remote.uv_verified
            } else if can_verify {
                self.verify_user(conv, Verify::Required, title, None)
                    .await
                    .map_err(|e| refusal(&e))?
            } else {
                false
            };
            if uv_required && !verified {
                return Err(Refusal::VerificationRequired);
            }
            Ok((key, verified, remote))
        };
        let (key, verified, remote) = tokio::time::timeout_at(deadline, approved)
            .await
            .map_err(|_| Refusal::Expired)??;
        let selected = key.passkey.to_string();
        let token = Secret::new(new_id().map_err(|_| Refusal::Failed)?);
        let until = deadline.min(Instant::now() + GRANT_TTL);
        self.with(|s| {
            s.check_passkey_epoch(flight.epoch)?;
            if let Some(remote) = remote {
                remote.check_current(s, &pin.rp_id)?;
            }
            let mut state = lock(&flight.state);
            if self.is_screen_locked()
                || flight.cancelled.borrow().is_some()
                || *flight.caller_closed.borrow()
                || Instant::now() >= until
                || !is_enrolled(&load(s)?, ProfileId(browser.profile))
            {
                return Err(fail(ErrorCode::Cancelled, "passkey approval expired"));
            }
            state.grant = Some(Grant {
                expected: PasskeyRedeem {
                    request: request.to_owned(),
                    grant: token.clone(),
                    watcher,
                    pin: pin.clone(),
                    nonce: nonce.clone(),
                    selected: selected.clone(),
                    options,
                },
                until,
                credential_id: key.credential_id,
                verified,
                remote,
            });
            if self
                .watchers
                .send_login(Some(browser.conn), |_| BrowserLogin::PasskeyGo {
                    request: request.to_owned(),
                    pin: Box::new(pin.clone()),
                    nonce: nonce.clone(),
                    selected: selected.clone(),
                    grant: token.clone(),
                })
                != 1
            {
                return Err(fail(ErrorCode::Cancelled, "the browser disconnected"));
            }
            Ok(())
        })
        .map_err(|e| refusal(&e))?;

        tokio::time::timeout_at(until, async {
            loop {
                let changed = flight.changed.notified();
                match lock(&flight.state).result {
                    Some(PasskeyState::Asserted) => return Ok(()),
                    Some(PasskeyState::Refused) => return Err(Refusal::Cancelled),
                    None => {}
                }
                changed.await;
            }
        })
        .await
        .map_err(|_| Refusal::Expired)?
    }

    pub(in crate::daemon) fn focus_passkey(&self, request: &str) -> bool {
        let Some(flight) = self.passkey_flights.get(request) else {
            return false;
        };
        let state = lock(&flight.state);
        if flight.cancelled.borrow().is_none()
            && let (Some(browser), Some(focus)) = (state.winner, &state.focus)
        {
            self.watchers
                .send_login(Some(browser.conn), |_| focus.clone());
        }
        true
    }

    pub(super) fn passkey_report(
        &self,
        from: ProfileId,
        request: &str,
        report: LoginReport,
    ) -> Result<Reply> {
        let refused = || {
            fail(
                ErrorCode::Forbidden,
                "this browser was not asked for a passkey",
            )
        };
        let flight = self.passkey_flights.get(request).ok_or_else(refused)?;
        let mut state = lock(&flight.state);
        match report {
            LoginReport::PasskeyCandidate { watcher, candidate } => {
                let probe = state
                    .probes
                    .iter_mut()
                    .find(|p| {
                        p.browser.profile == from.0 && p.token == watcher && p.answer.is_none()
                    })
                    .ok_or_else(refused)?;
                probe.answer = Some((candidate, Instant::now()));
            }
            LoginReport::PasskeyResult {
                watcher,
                state: result,
            } => {
                let winner = state.winner;
                let probe = state
                    .probes
                    .iter_mut()
                    .find(|p| p.browser.profile == from.0 && p.token == watcher)
                    .ok_or_else(refused)?;
                if winner.is_none() && result == PasskeyState::Refused {
                    probe.answer = Some((PasskeyCandidate::None, Instant::now()));
                    flight.changed.notify_one();
                    return Ok(Reply::Done);
                }
                if Some(probe.browser) != winner
                    || state.result.is_some()
                    || (result == PasskeyState::Asserted && !state.signed)
                {
                    return Err(refused());
                }
                state.result = Some(result);
                if result == PasskeyState::Refused {
                    flight.cancel_with(&mut state, Refusal::Cancelled);
                }
            }
            _ => return Err(refused()),
        }
        flight.changed.notify_one();
        Ok(Reply::Done)
    }

    pub(in crate::daemon) fn browser_passkey_redeem(
        &self,
        conv: &Conversation,
        profile: Option<&Secret>,
        request: &PasskeyRedeem,
    ) -> Result<Reply> {
        let refused = || fail(ErrorCode::Forbidden, "invalid or spent passkey grant");
        let flight = self
            .passkey_flights
            .for_redemption(request)
            .ok_or_else(refused)?;
        let (signed, verified, changed) = self.with(|s| {
            let mut state = lock(&flight.state);
            let grant = state.grant.take().ok_or_else(refused)?;
            let result = (|| {
                let browser = state.winner.ok_or_else(refused)?;
                let from = profile
                    .map(ProfileId::of)
                    .transpose()?
                    .ok_or_else(refused)?;
                if !grant.matches(request, Instant::now())
                    || from.0 != browser.profile
                    || !self.watchers.browsers().contains(&browser)
                    || !is_enrolled(&load(s)?, from)
                    || flight.epoch != s.epoch
                    || self.is_screen_locked()
                    || *conv.closed.borrow()
                    || *flight.caller_closed.borrow()
                    || flight.cancelled.borrow().is_some()
                    || *self.stopping.borrow()
                {
                    return Err(refused());
                }
                if let Some(remote) = grant.remote {
                    remote
                        .check_current(s, &request.pin.rp_id)
                        .map_err(|_| refused())?;
                }
                let pin = &request.pin;
                let (_, keys) = passkeys::list(s, &pin.origin, Some(&pin.rp_id))?;
                let selected = keys
                    .into_iter()
                    .find(|key| {
                        key.passkey.to_string() == request.selected
                            && key.credential_id == grant.credential_id
                    })
                    .ok_or_else(refused)?;
                let passkey: LoginRef = selected.passkey;
                let signed = passkeys::sign(
                    s,
                    &pin.origin,
                    &pin.rp_id,
                    &passkey,
                    request.options.challenge.expose(),
                    grant.verified,
                )?;
                let changed = passkeys::confirm(s, &passkey, &pin.rp_id, signed.next_sign_count)?;
                Ok((signed, grant.verified, changed))
            })();
            state.signed = result.is_ok();
            if !state.signed {
                flight.cancel_with(&mut state, Refusal::Cancelled);
            }
            result
        })?;
        if changed {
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
}

fn bare_origin(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let (_, authority) = raw.split_once("://")?;
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if raw.chars().any(|c| c.is_whitespace() || c.is_control())
        || authority.contains(['/', '\\', '@', '?', '#'])
    {
        return None;
    }
    page_origin(raw).ok()
}

fn token_shape(token: &Secret) -> bool {
    let s = token.expose();
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

type Candidate = (Browser, Secret, PasskeyCandidate, Instant);

fn pick(probes: &[Probe]) -> Result<Option<Candidate>, Refusal> {
    if probes.iter().any(|p| p.answer.is_none()) {
        return Ok(None);
    }
    let mut winner = None;
    for probe in probes {
        let Some((candidate, received)) = &probe.answer else {
            continue;
        };
        match candidate {
            PasskeyCandidate::None => (),
            PasskeyCandidate::Ambiguous => return Err(Refusal::AmbiguousTab),
            PasskeyCandidate::One { .. } if winner.is_some() => return Err(Refusal::AmbiguousTab),
            PasskeyCandidate::One { .. } => {
                winner = Some((
                    probe.browser,
                    probe.token.clone(),
                    candidate.clone(),
                    *received,
                ))
            }
        }
    }
    winner.map(Some).ok_or(Refusal::NoPending)
}

#[cfg(test)]
#[path = "tests/passkey.rs"]
mod tests;
