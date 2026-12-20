//! First run through a join: the vault arrives before this device is set up.
//!
//! The mobile port of the daemon's "Welcome & passphrase last"
//! (`crates/cli/src/daemon/pairing.rs` `Fresh`, `Home::Memory`): a fresh
//! device key pairs on a node of its own that refuses every sync, the welcome
//! is verified and held in memory, and the store is created on that same key
//! only when the device's passphrase arrives ([`MobilePendingJoin::finish`]).
//! Cancelling or dropping before then saves nothing. The inviter may already
//! have committed this device's `Add`, so the key outlives a failed or
//! cancelled attempt: retried on the same object, the inviter's retried
//! welcome adds no second `Add` (like the extension's and the daemon's
//! `JoinKey`). An abandoned join leaves a member that was never seen, which
//! Remove takes out like any other; once removed, the inviter refuses that
//! key ([`RemovedKey`]) and the next attempt starts over on a new one.

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use deadbolt_core::v2::DeviceKeys;
use deadbolt_net::application::{self, Addr, Offer, RemovedKey, WelcomeReplay, Welcomed};
use deadbolt_net::{
    Blob, HandlerError, Joiner, Node, NodeConfig, PairingCode, PairingContext, PairingOptions,
    PeerId, SyncHandler,
};
use deadbolt_proto::peer::clean_name;
use tokio::sync::watch;
use zeroize::Zeroizing;

use super::pair::join_error;
use crate::pair::{self, JoinCleanupState, PreparedMultiJoin, QrInvite};
use crate::remote::run_async;
use crate::session::{
    DECIDE_PASS_BUDGET, MobileSession, check_new_passphrase, device_label, outbox,
    pair_pass_budget, resolve_now,
};
use crate::store::{KdfParams, random_key};
use crate::types::{MobileError, MobilePairPreview, MobilePendingJoinInfo, Result};

fn handler_error(error: impl std::fmt::Display) -> HandlerError {
    error.to_string().into()
}

fn cancelled() -> MobileError {
    MobileError::InvalidInput {
        message: "the join was cancelled; nothing was saved on this device".into(),
    }
}

/// What a join brought, held until the passphrase.
enum Arrived {
    /// Four words over iroh: one vault.
    Code(Box<Welcomed>),
    /// A `dbjoin1:` invite: the vaults picked from it.
    Invite(Box<PreparedMultiJoin>),
}

impl Arrived {
    fn info(&self) -> MobilePendingJoinInfo {
        match self {
            Arrived::Code(welcomed) => MobilePendingJoinInfo {
                vaults: vec![clean_name(welcomed.vault.name())],
                inviter_name: clean_name(&welcomed.inviter_name),
            },
            Arrived::Invite(prepared) => MobilePendingJoinInfo {
                vaults: prepared
                    .vaults
                    .iter()
                    .map(|v| clean_name(v.vault.name()))
                    .collect(),
                inviter_name: clean_name(&prepared.inviter_name),
            },
        }
    }
}

/// A join on a device that isn't set up yet: its key, its name and, once
/// paired, the vault it received, all in memory. The key lasts across failed
/// and cancelled attempts until a removed-key refusal replaces it; dropping
/// the object discards everything.
///
/// Each try is an attempt ([`Self::begin_attempt`]) that every call names:
/// beginning one ends the one before it, and [`Self::cancel_attempt`] ends
/// only the attempt it names, so a cancel that lands late never ends a newer
/// try, and only the live attempt can leave a vault or replace the key.
#[cfg_attr(feature = "ffi", derive(uniffi::Object))]
pub struct MobilePendingJoin {
    name: String,
    gate: Mutex<Gate>,
    /// What arrived, with the attempt that brought it. Taken before `gate`.
    arrived: Mutex<Option<(u64, Arrived)>>,
    /// Held for the length of a pairing, so they run one at a time.
    pairing: Mutex<()>,
    /// `Gate::live`, for attempts waiting on the network.
    live: watch::Sender<u64>,
}

struct Gate {
    seed: Zeroizing<[u8; 32]>,
    /// The last attempt begun.
    last: u64,
    /// The attempt that may run and arrive: 0 once it's cancelled.
    live: u64,
}

/// Resolves once `attempt` is no longer the live one.
async fn superseded(mut live: watch::Receiver<u64>, attempt: u64) {
    loop {
        if *live.borrow_and_update() != attempt {
            return;
        }
        if live.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

#[cfg_attr(feature = "ffi", uniffi::export)]
impl MobilePendingJoin {
    /// A fresh device key for a device named `device_name`. Nothing is
    /// written anywhere.
    #[cfg_attr(feature = "ffi", uniffi::constructor)]
    pub fn new(device_name: String) -> Result<Arc<Self>> {
        let (live, _) = watch::channel(0);
        Ok(Arc::new(Self {
            name: device_label(&device_name),
            gate: Mutex::new(Gate {
                seed: random_key()?,
                last: 0,
                live: 0,
            }),
            arrived: Mutex::new(None),
            pairing: Mutex::new(()),
            live,
        }))
    }

    /// Begins a try at joining and returns its attempt, for every call that
    /// try makes. The attempt before it ends, and what it brought is
    /// discarded. Never blocks.
    pub fn begin_attempt(&self) -> u64 {
        let mut gate = self.lock_gate();
        gate.last += 1;
        gate.live = gate.last;
        self.live.send_replace(gate.live);
        gate.live
    }

    /// Joins the vault of the device showing the four-word `code`, holding
    /// it in memory. Blocks until the vault arrives or the join fails; a
    /// failed or cancelled join can be tried again on this same object, with
    /// the same key unless the other device refused it as removed.
    pub fn join_iroh(&self, attempt: u64, code: String) -> Result<MobilePendingJoinInfo> {
        self.join_iroh_with_options(attempt, code, PairingOptions::default(), NodeConfig::new)
    }

    /// Checks a `dbjoin1:` invite and lists the vaults it offers, without
    /// sending anything. Ends early, cancelled, once `attempt` does.
    pub fn inspect_qr_invite(
        &self,
        attempt: u64,
        qr_payload: String,
        now_unix: u64,
    ) -> Result<MobilePairPreview> {
        self.check_live(attempt)?;
        let qr_payload = Zeroizing::new(qr_payload);
        let now = resolve_now(now_unix);
        let held = HashSet::new();
        let live = self.live.subscribe();
        run_async(async move {
            let inspect = tokio::time::timeout(
                DECIDE_PASS_BUDGET,
                pair::inspect_invite(&qr_payload, &held, now),
            );
            tokio::select! {
                result = inspect => result.map_err(|_| MobileError::Network {
                    message: "network request timed out".into(),
                })?,
                () = superseded(live, attempt) => Err(cancelled()),
            }
        })
    }

    /// Joins the vaults picked from a `dbjoin1:` invite, holding them in
    /// memory. Blocks like [`Self::join_iroh`].
    pub fn accept_qr_invite(
        &self,
        attempt: u64,
        qr_payload: String,
        selected_vault_ids: Vec<String>,
        now_unix: u64,
    ) -> Result<MobilePendingJoinInfo> {
        let qr_payload = Zeroizing::new(qr_payload);
        let now = resolve_now(now_unix);
        let selected = pair::parse_selected_vaults(&selected_vault_ids)?;
        let invite = QrInvite::decode(&qr_payload)?;
        let (_pairing, keys) = self.start(attempt)?;
        let name = self.name.clone();
        let cleanup = Arc::new(JoinCleanupState::from_invite(&invite));
        let budget = pair_pass_budget();
        let task_cleanup = cleanup.clone();
        let live = self.live.subscribe();
        let result = run_async(async move {
            let prepare =
                pair::prepare_accept_invite(invite, selected, keys, name, now, task_cleanup);
            tokio::select! {
                result = tokio::time::timeout(budget, prepare) => {
                    result.map_err(|_| MobileError::Network {
                        message: "the join timed out".into(),
                    })?
                }
                () = superseded(live, attempt) => Err(cancelled()),
            }
        });
        cleanup.run_if_needed();
        self.arrive(attempt, Arrived::Invite(Box::new(result?)))
    }

    /// Whether the live attempt's vault has arrived and waits for this
    /// device's passphrase.
    pub fn has_arrived(&self) -> bool {
        let slot = self.lock_arrived();
        let live = self.lock_gate().live;
        slot.as_ref().is_some_and(|(by, _)| *by == live)
    }

    /// Sets this device up with `passphrase` on the key that joined, stores
    /// what arrived, and returns the unlocked session. A passphrase that's
    /// too short or weak is refused and the vault keeps waiting.
    pub fn finish(&self, data_dir: String, passphrase: String) -> Result<Arc<MobileSession>> {
        let passphrase = Zeroizing::new(passphrase);
        self.finish_with_params(Path::new(&data_dir), None, &passphrase, KdfParams::DEFAULT)
    }

    /// [`Self::finish`] for the split private/shared layout.
    pub fn finish_split(
        &self,
        private_dir: String,
        shared_dir: String,
        passphrase: String,
    ) -> Result<Arc<MobileSession>> {
        let passphrase = Zeroizing::new(passphrase);
        self.finish_with_params(
            Path::new(&private_dir),
            Some(Path::new(&shared_dir)),
            &passphrase,
            KdfParams::DEFAULT,
        )
    }

    /// Ends `attempt` if it's still the live one, and discards what it
    /// brought; nothing was saved. A newer attempt and its vault stay. The
    /// key stays too, since the other device may already have added it: the
    /// next attempt finishes that admission instead of adding this device
    /// twice.
    pub fn cancel_attempt(&self, attempt: u64) {
        let mut gate = self.lock_gate();
        if gate.live == attempt {
            gate.live = 0;
            self.live.send_replace(0);
        }
        drop(gate);
        self.drop_stale_arrival();
    }

    /// Ends whichever attempt is live and discards what arrived, to give up
    /// on joining; drop the object after it.
    pub fn cancel(&self) {
        self.lock_gate().live = 0;
        self.live.send_replace(0);
        self.drop_stale_arrival();
    }
}

impl MobilePendingJoin {
    fn lock_arrived(&self) -> MutexGuard<'_, Option<(u64, Arrived)>> {
        self.arrived.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_gate(&self) -> MutexGuard<'_, Gate> {
        self.gate.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn check_live(&self, attempt: u64) -> Result<()> {
        if self.lock_gate().live == attempt {
            Ok(())
        } else {
            Err(cancelled())
        }
    }

    /// Discards a vault no live attempt brought.
    fn drop_stale_arrival(&self) {
        let mut slot = self.lock_arrived();
        let live = self.lock_gate().live;
        if slot.as_ref().is_some_and(|(by, _)| *by != live) {
            slot.take();
        }
    }

    /// Starts pairing for `attempt` once the pairing before it (a cancelled
    /// one winding down) has ended, with the key as it is now.
    fn start(&self, attempt: u64) -> Result<(MutexGuard<'_, ()>, DeviceKeys)> {
        let pairing = self.pairing.lock().unwrap_or_else(PoisonError::into_inner);
        let mut slot = self.lock_arrived();
        let gate = self.lock_gate();
        if gate.live != attempt {
            return Err(cancelled());
        }
        if slot.as_ref().is_some_and(|(by, _)| *by == attempt) {
            return Err(MobileError::Conflict {
                message: "a vault already arrived; choose this device's passphrase".into(),
            });
        }
        slot.take();
        Ok((pairing, DeviceKeys::from_seed(&gate.seed)))
    }

    /// Keeps what `attempt` brought, unless it's no longer live.
    fn arrive(&self, attempt: u64, arrived: Arrived) -> Result<MobilePendingJoinInfo> {
        let mut slot = self.lock_arrived();
        if self.lock_gate().live != attempt {
            return Err(cancelled());
        }
        let info = arrived.info();
        *slot = Some((attempt, arrived));
        Ok(info)
    }

    /// The other device refused this key as removed: it can never join that
    /// vault again, so the next attempt starts over on a new key. Only the
    /// live attempt replaces it; a refusal that lands after a cancel doesn't.
    pub(crate) fn forget_removed_key(&self, attempt: u64) -> Result<bool> {
        let fresh = random_key()?;
        let mut gate = self.lock_gate();
        if gate.live != attempt {
            return Ok(false);
        }
        gate.seed = fresh;
        Ok(true)
    }

    /// The device this object would join as now.
    #[cfg(test)]
    pub(crate) fn device_id(&self) -> deadbolt_core::DeviceId {
        DeviceKeys::from_seed(&self.lock_gate().seed).device_id()
    }

    /// Rust-only: [`Self::join_iroh`] with test timeouts and a node built by
    /// `config` from this device's transport key (`NodeConfig::local_only`).
    pub fn join_iroh_with_options(
        &self,
        attempt: u64,
        code: String,
        options: PairingOptions,
        config: impl FnOnce([u8; 32]) -> NodeConfig,
    ) -> Result<MobilePendingJoinInfo> {
        let code: PairingCode = code.trim().parse().map_err(|error: deadbolt_net::Error| {
            MobileError::InvalidInput {
                message: error.to_string(),
            }
        })?;
        let (_pairing, keys) = self.start(attempt)?;
        let config = config(*keys.net_key().to_bytes());
        let name = self.name.clone();
        let live = self.live.subscribe();
        let mut removed = false;
        let refused = &mut removed;
        let welcomed = run_async(async move {
            let node = Node::spawn(config, Arc::new(|_: &PeerId| false), NoSync)
                .await
                .map_err(super::network_error)?;
            node.online(super::RELAY_WAIT).await;
            let joiner = FreshJoiner {
                keys,
                name,
                addr: Addr::from(node.addr()),
                offer: Mutex::new(None),
                welcomed: Mutex::new(None),
            };
            let result = tokio::select! {
                result = node.pair(&code, options, &joiner) => result.map(|_| ()).map_err(|error| {
                    *refused = RemovedKey::from_refusal(&error).is_some();
                    join_error(error)
                }),
                () = superseded(live, attempt) => Err(cancelled()),
            };
            // A device that isn't set up needs its node only to pair.
            node.shutdown().await;
            result?;
            joiner
                .welcomed
                .into_inner()
                .unwrap_or_else(PoisonError::into_inner)
                .ok_or_else(|| MobileError::Corrupt {
                    message: "pairing finished without a vault".into(),
                })
        });
        if removed {
            self.forget_removed_key(attempt)?;
        }
        self.arrive(attempt, Arrived::Code(Box::new(welcomed?)))
    }

    /// Rust-only: [`Self::finish`] with explicit `KdfParams`.
    pub fn finish_with_params(
        &self,
        private_dir: &Path,
        shared_dir: Option<&Path>,
        passphrase: &str,
        params: KdfParams,
    ) -> Result<Arc<MobileSession>> {
        check_new_passphrase(passphrase)?;
        let mut slot = self.lock_arrived();
        let seed = {
            let gate = self.lock_gate();
            match &*slot {
                Some((by, _)) if *by == gate.live => gate.seed.clone(),
                _ => {
                    return Err(MobileError::InvalidInput {
                        message: "no vault has arrived yet".into(),
                    });
                }
            }
        };
        let session = MobileSession::create_with_seed(
            private_dir,
            shared_dir,
            passphrase,
            &self.name,
            params,
            &seed,
        )?;
        let (_, arrived) = slot.take().ok_or_else(cancelled)?;
        drop(slot);
        session.adopt(arrived)?;
        Ok(session)
    }
}

impl MobileSession {
    /// Stores what a pending join received, then lets the scheduler push
    /// this device's card to the inviter as soon as the network starts.
    fn adopt(&self, arrived: Arrived) -> Result<()> {
        let mut s = self.lock_inner()?;
        match arrived {
            Arrived::Code(welcomed) => {
                let Welcomed {
                    vault,
                    inviter,
                    inviter_name,
                    inviter_addr,
                    peers,
                } = *welcomed;
                s.engine
                    .add_vault(vault)
                    .map_err(MobileError::from_anyhow)?;
                s.engine
                    .learn(&inviter, Some(&inviter_name), inviter_addr, peers);
                if let Err(error) = s.engine.save_peers() {
                    tracing::warn!(%error, "saving learned peers failed");
                }
            }
            Arrived::Invite(prepared) => {
                let now = resolve_now(0);
                let added = pair::install_accepted_invites(&mut s.engine, *prepared)?;
                for vault in added {
                    drop(outbox::repack_vault(&mut s, vault, now));
                }
            }
        }
        drop(s);
        self.state.push_changes();
        Ok(())
    }
}

/// The node of a device that isn't set up refuses every sync.
struct NoSync;

impl SyncHandler for NoSync {
    type ReceiveState = ();

    async fn heads(&self, _: PeerId) -> std::result::Result<Vec<u8>, HandlerError> {
        Err("this device is not set up".into())
    }

    async fn missing_for(
        &self,
        _: PeerId,
        _: Vec<u8>,
    ) -> std::result::Result<deadbolt_net::Outgoing<'_>, HandlerError> {
        Err("this device is not set up".into())
    }

    async fn receive(
        &self,
        _: PeerId,
        _: Vec<Blob>,
        _: &mut (),
        _: bool,
    ) -> std::result::Result<(), HandlerError> {
        Err("this device is not set up".into())
    }
}

/// New-device side of a pairing before set up: consents with the fresh key
/// and keeps the verified welcome.
struct FreshJoiner {
    keys: DeviceKeys,
    name: String,
    addr: Addr,
    offer: Mutex<Option<Offer>>,
    welcomed: Mutex<Option<Welcomed>>,
}

impl Joiner for FreshJoiner {
    type Welcome = WelcomeReplay;

    async fn join(
        &self,
        _ctx: &PairingContext,
        offer_bytes: Vec<u8>,
    ) -> std::result::Result<Vec<u8>, HandlerError> {
        let (offer, vault) =
            application::read_offer(&offer_bytes).map_err(|e| handler_error(format!("{e:#}")))?;
        let inviter = offer
            .inviter()
            .map_err(|e| handler_error(format!("{e:#}")))?;
        let blob = application::join_blob(
            &self.keys,
            &self.name,
            inviter,
            &vault,
            Some(self.addr.clone()),
        )
        .map_err(|e| handler_error(format!("{e:#}")))?;
        *self.offer.lock().unwrap_or_else(PoisonError::into_inner) = Some(offer);
        Ok(blob)
    }

    async fn receive(
        &self,
        ctx: &PairingContext,
        welcome: WelcomeReplay,
    ) -> std::result::Result<(), HandlerError> {
        let offer = self
            .offer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or_else(|| handler_error("no offer to verify"))?;
        let inviter = offer
            .inviter()
            .map_err(|e| handler_error(format!("{e:#}")))?;
        let welcomed = application::verify_welcome(&self.keys, inviter, offer, welcome)
            .map_err(|e| handler_error(format!("{e:#}")))?;
        application::check_transport(&welcomed.vault, &inviter, &ctx.remote)
            .map_err(|e| handler_error(format!("{e:#}")))?;
        *self.welcomed.lock().unwrap_or_else(PoisonError::into_inner) = Some(welcomed);
        Ok(())
    }
}
