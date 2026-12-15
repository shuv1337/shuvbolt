//! The device as the extension sees it: not set up, locked, a join waiting
//! for its passphrase, or unlocked; and the requests its own pages make.
//!
//! First run matches the desktop app's (docs/app.md, "First run"): Create
//! sets the device up with a passphrase and makes the first vault, whose
//! recovery kit is shown once; Join pairs with the code another device's
//! Add device shows, holds the vault in memory, and stores nothing until
//! this device's passphrase is chosen (`join-finish`).

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use anyhow::{Result, anyhow, bail};
use deadbolt_core::listing::{KINDS, primary_field};
use deadbolt_core::{DeviceId, accounts, schema, site_password};
use deadbolt_engine::store::set_json;
use deadbolt_engine::{Engine, fail, items};
use deadbolt_net::PairingOptions;
use deadbolt_proto::browser::{Body, HostStatus, Request};
use deadbolt_proto::daemon::{
    DeviceInfo, ErrorCode, FieldInput, ItemInfo, PassphraseStrength, Secret, passphrase_strength,
};
use n0_future::time::Instant;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::browser::Refusal;
use crate::files::Files;
use crate::kdf::KdfParams;
use crate::pair::{Fresh, JoinKey, join_fresh};
use crate::passkey_grace;
use crate::session::{Session, Shared, WallClock, lock};
use crate::store::{ExtStore, closed, is_initialized};
use crate::{Event, Events, NetConfig};

/// The first vault a new device makes, as the desktop app names it.
pub const FIRST_VAULT: &str = "personal";

enum Phase {
    /// Nothing stored, nothing joined.
    Empty,
    /// Set up and locked, possibly while an unlock waits on IndexedDB.
    Locked {
        clear_grace_on_unlock: bool,
    },
    /// Joined: the vault waits in memory for this device's passphrase.
    Joined(Box<Fresh>),
    Unlocked(Arc<Session>),
}

pub struct Device {
    files: Files,
    phase: Mutex<Phase>,
    /// One setup at a time: create, unlock, join.
    setup: tokio::sync::Mutex<()>,
    /// Ends a join that's still pairing (Cancel).
    join_cancelled: tokio::sync::Notify,
    /// The key every join attempt uses until this device is set up (Create,
    /// or a join's passphrase), erased, or refused as removed; or the worker
    /// restarts, since it's never stored. Cancelling an attempt keeps it: a
    /// cancelled attempt may already have been admitted.
    join_key: Mutex<Option<JoinKey>>,
    events: Events,
    params: KdfParams,
    net_config: NetConfig,
    pairing: PairingOptions,
    version: String,
    last_unlock_timing: Mutex<Option<UnlockTiming>>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UnlockTiming {
    total_ms: f64,
    kdf_ms: f64,
    local_ms: f64,
    engine_ms: f64,
    durable_ms: f64,
    publish_ms: f64,
}

fn elapsed_ms(since: Instant) -> f64 {
    since.elapsed().as_secs_f64() * 1_000.0
}

/// A page's request.
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Page {
    Status,
    Strength {
        passphrase: Secret,
    },
    Create {
        passphrase: Secret,
        name: String,
    },
    Unlock {
        passphrase: Secret,
    },
    Lock,
    JoinStart {
        code: String,
        name: String,
    },
    JoinFinish {
        passphrase: Secret,
    },
    JoinCancel,
    Devices,
    DeviceAdd,
    DeviceAddWait,
    DeviceAddCancel,
    DeviceRemove {
        id: String,
    },
    Items {
        #[serde(default)]
        query: String,
    },
    /// An item of `vault` (the default vault when left out), by its id.
    Item {
        #[serde(default)]
        vault: Option<String>,
        id: String,
    },
    ItemNew {
        kind: String,
        #[serde(default)]
        name: Option<String>,
        fields: Vec<FieldInput>,
    },
    ItemSet {
        #[serde(default)]
        vault: Option<String>,
        id: String,
        #[serde(default)]
        name: Option<String>,
        fields: Vec<FieldInput>,
        #[serde(default)]
        unset: Vec<String>,
    },
    ItemRemove {
        #[serde(default)]
        vault: Option<String>,
        id: String,
        #[serde(default)]
        delete_linked_passkeys: Vec<String>,
    },
    Schemas,
    Password {
        length: usize,
        symbols: bool,
    },
    ChangePassphrase {
        current: Secret,
        passphrase: Secret,
    },
    /// Background only: the conditional request's already allowed passkeys.
    MenuLinks {
        origin: String,
        #[serde(rename = "rpId")]
        rp_id: String,
        refs: Vec<String>,
    },
    PasskeyGrace,
    SetPasskeyGrace {
        seconds: u64,
    },
    ClearPasskeyGrace,
    SyncNow,
    /// Erases everything this device holds. Only when it isn't unlocked, or
    /// with its passphrase.
    Forget {
        #[serde(default)]
        passphrase: Option<Secret>,
    },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Status {
    state: HostStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    joined: Option<crate::pair::Arrived>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vault: Option<String>,
}

fn strength(passphrase: &str) -> &'static str {
    match passphrase_strength(passphrase) {
        PassphraseStrength::TooShort => "too-short",
        PassphraseStrength::Weak => "weak",
        PassphraseStrength::Fair => "fair",
        PassphraseStrength::Strong => "strong",
    }
}

/// A new passphrase: at least 8 characters, as every Deadbolt asks.
fn check_new(passphrase: &Secret) -> Result<()> {
    if passphrase_strength(passphrase.expose()) == PassphraseStrength::TooShort {
        bail!("A passphrase is at least 8 characters.");
    }
    Ok(())
}

fn device_list(engine: &Engine, connected: &HashSet<DeviceId>) -> Result<Vec<Value>> {
    let id = engine.resolve(None)?;
    let mut devices: Vec<DeviceInfo> = engine
        .vault(&id)
        .members()
        .map(|member| engine.device_info(&member, connected))
        .collect();
    devices.sort_by(|a, b| (!a.this, &a.name, &a.id).cmp(&(!b.this, &b.name, &b.id)));
    Ok(devices
        .into_iter()
        .map(|d| {
            let online =
                d.this || DeviceId::from_hex(&d.id).is_some_and(|id| engine.online(&id, connected));
            json!({
                "id": d.id,
                "name": d.name,
                "this": d.this,
                "online": online,
                "lastSeen": d.last_seen,
            })
        })
        .collect())
}

impl Device {
    pub fn new(
        files: Files,
        events: Events,
        params: KdfParams,
        net_config: NetConfig,
        version: impl Into<String>,
    ) -> Self {
        let phase = if is_initialized(&files) {
            Phase::Locked {
                clear_grace_on_unlock: false,
            }
        } else {
            Phase::Empty
        };
        Self {
            files,
            phase: Mutex::new(phase),
            setup: tokio::sync::Mutex::new(()),
            join_cancelled: tokio::sync::Notify::new(),
            join_key: Mutex::default(),
            events,
            params,
            net_config,
            pairing: PairingOptions::default(),
            version: version.into(),
            last_unlock_timing: Mutex::default(),
        }
    }

    /// How long a join looks for the device showing its code (tests).
    pub fn with_pairing(mut self, pairing: PairingOptions) -> Self {
        self.pairing = pairing;
        self
    }

    pub fn files(&self) -> &Files {
        &self.files
    }

    #[cfg(any(test, all(target_family = "wasm", target_os = "unknown")))]
    pub(crate) fn last_unlock_timing(&self) -> Option<String> {
        lock(&self.last_unlock_timing)
            .as_ref()
            .and_then(|timing| serde_json::to_string(timing).ok())
    }

    /// The unlocked session, if it is.
    pub fn session(&self) -> Option<Arc<Session>> {
        match &*lock(&self.phase) {
            Phase::Unlocked(session) => Some(session.clone()),
            _ => None,
        }
    }

    fn unlocked(&self, clear_grace_if_locked: bool) -> Result<Arc<Session>> {
        match &mut *lock(&self.phase) {
            Phase::Unlocked(session) => Ok(session.clone()),
            Phase::Locked {
                clear_grace_on_unlock,
            } => {
                *clear_grace_on_unlock |= clear_grace_if_locked;
                Err(closed())
            }
            _ => Err(fail(ErrorCode::NotInitialized, "Shuvbolt isn't set up yet")),
        }
    }

    pub fn status(&self) -> HostStatus {
        match &*lock(&self.phase) {
            Phase::Unlocked(_) => HostStatus::Ready,
            Phase::Locked { .. } => HostStatus::Locked,
            Phase::Empty | Phase::Joined(_) => HostStatus::NotSetUp,
        }
    }

    fn open(&self, session: Arc<Session>) {
        {
            let mut phase = lock(&self.phase);
            if matches!(
                *phase,
                Phase::Locked {
                    clear_grace_on_unlock: true
                }
            ) {
                lock(&session.passkey_grace).clear();
            }
            *phase = Phase::Unlocked(session.clone());
        }
        (self.events)(Event::Unlocked);
        // The network starts in the background: the vault is usable now.
        n0_future::task::spawn(async move {
            if let Err(error) = session.ensure_network().await {
                tracing::warn!(%error, "starting the network failed");
            }
        });
    }

    /// Locks, if unlocked: the session and its keys are dropped.
    pub fn lock(&self) {
        let mut phase = lock(&self.phase);
        if let Phase::Unlocked(session) = &*phase {
            session.close();
            *phase = Phase::Locked {
                clear_grace_on_unlock: false,
            };
            drop(phase);
            (self.events)(Event::Locked);
        }
    }

    /// Answers one of the extension's requests for a page.
    pub async fn browser(&self, request: Request) -> Body {
        match request {
            Request::Hello { .. } => crate::browser::hello(self.status(), &self.version),
            request => {
                let session = match self.unlocked(false) {
                    Ok(session) => session,
                    Err(error) => return Refusal::from(error).body(),
                };
                let before = session.write_watermark();
                let answer = match request {
                    Request::PasskeyCreate(create) => session.passkey_create(create),
                    Request::PasskeyGet(get) => session.passkey_get(get),
                    request => session.browser(request),
                };
                let after = session.write_watermark();
                if after > before {
                    session.durable_through(after).await;
                }
                if session.is_closed() {
                    return Refusal::from(closed()).body();
                }
                answer.unwrap_or_else(Refusal::body)
            }
        }
    }

    #[cfg(all(target_family = "wasm", target_os = "unknown"))]
    pub(crate) fn diagnostics(&self) -> Option<String> {
        self.session()
            .and_then(|session| serde_json::to_string(&session.diagnostics()).ok())
    }

    /// Answers one of the extension's own pages.
    pub async fn page(&self, request: Page) -> Result<Value> {
        match request {
            Page::Status => self.page_status(),
            Page::Strength { passphrase } => {
                Ok(json!({ "strength": strength(passphrase.expose()) }))
            }
            Page::Create { passphrase, name } => self.create(passphrase, name).await,
            Page::Unlock { passphrase } => self.unlock(passphrase).await,
            Page::Lock => {
                self.lock();
                Ok(Value::Null)
            }
            Page::JoinStart { code, name } => self.join_start(&code, &name).await,
            Page::JoinFinish { passphrase } => self.join_finish(passphrase).await,
            Page::JoinCancel => {
                self.join_cancelled.notify_waiters();
                let mut phase = lock(&self.phase);
                if matches!(&*phase, Phase::Joined(_)) {
                    *phase = Phase::Empty;
                }
                Ok(Value::Null)
            }
            Page::Forget { passphrase } => self.forget(passphrase).await,
            request => {
                let session = self.unlocked(matches!(request, Page::ClearPasskeyGrace))?;
                let value = self.unlocked_page(&session, request).await?;
                session.durable().await;
                Ok(value)
            }
        }
    }

    fn page_status(&self) -> Result<Value> {
        let phase = lock(&self.phase);
        let status = match &*phase {
            Phase::Unlocked(session) => session.read(|engine| Status {
                state: HostStatus::Ready,
                joined: None,
                device: Some(engine.meta.device_name.clone()),
                vault: engine
                    .resolve(None)
                    .ok()
                    .map(|id| engine.vault(&id).name().to_owned()),
            }),
            Phase::Joined(fresh) => Status {
                state: HostStatus::NotSetUp,
                joined: Some(fresh.arrived()),
                device: None,
                vault: None,
            },
            Phase::Locked { .. } => Status {
                state: HostStatus::Locked,
                joined: None,
                device: None,
                vault: None,
            },
            Phase::Empty => Status {
                state: HostStatus::NotSetUp,
                joined: None,
                device: None,
                vault: None,
            },
        };
        Ok(serde_json::to_value(status)?)
    }

    async fn create(&self, passphrase: Secret, name: String) -> Result<Value> {
        let _setup = self.setup.lock().await;
        if !matches!(&*lock(&self.phase), Phase::Empty) {
            bail!("This device is already set up.");
        }
        check_new(&passphrase)?;
        let name = deadbolt_net::application::clean_name(&name);
        if name.is_empty() {
            bail!("The device needs a name.");
        }
        lock(&self.join_key).take();
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut_slice()).map_err(|e| anyhow!("rng: {e}"))?;
        let store = Arc::new(ExtStore::init(
            &self.files,
            passphrase.expose().as_bytes(),
            &seed,
            self.params,
        )?);
        let mut engine =
            Engine::create(Box::new(Shared(store.clone())), Box::new(WallClock), &name)?;
        let (vault, kit) = engine.create_vault_with_kit(FIRST_VAULT)?;
        engine.changes = Default::default();
        let vault_name = engine.vault(&vault).name().to_owned();
        let session = Session::new(store, engine, self.events.clone(), self.net_config.clone());
        session.durable().await;
        self.open(session);
        Ok(json!({ "vault": vault_name, "kit": kit.as_str() }))
    }

    /// Tell the background whether a passphrase was actually checked: an
    /// already-open vault must not reset the shared guess counter.
    async fn unlock(&self, passphrase: Secret) -> Result<Value> {
        let total_at = Instant::now();
        let _setup = self.setup.lock().await;
        match &mut *lock(&self.phase) {
            Phase::Unlocked(_) => return Ok(Value::Bool(false)),
            Phase::Locked {
                clear_grace_on_unlock,
            } => *clear_grace_on_unlock = false,
            _ => return Err(fail(ErrorCode::NotInitialized, "Shuvbolt isn't set up yet")),
        }
        let (store, store_timing) = ExtStore::unlock(&self.files, passphrase.expose().as_bytes())?;
        let store = Arc::new(store);
        let engine_at = Instant::now();
        let engine = Engine::open(Box::new(Shared(store.clone())), Box::new(WallClock))?;
        let engine_ms = elapsed_ms(engine_at);
        let session = Session::new(store, engine, self.events.clone(), self.net_config.clone());
        session.read(|engine| {
            lock(&session.passkey_grace).record(
                engine.vaults.keys().copied(),
                session.passkey_grace_seconds(),
                WallClock.sample(),
            );
        });
        let durable_at = Instant::now();
        session.durable().await;
        let durable_ms = elapsed_ms(durable_at);
        let publish_at = Instant::now();
        self.open(session);
        let publish_ms = elapsed_ms(publish_at);
        *lock(&self.last_unlock_timing) = Some(UnlockTiming {
            total_ms: elapsed_ms(total_at),
            kdf_ms: store_timing.kdf_ms,
            local_ms: store_timing.local_ms,
            engine_ms,
            durable_ms,
            publish_ms,
        });
        Ok(Value::Bool(true))
    }

    async fn join_start(&self, code: &str, name: &str) -> Result<Value> {
        let _setup = self.setup.lock().await;
        match &*lock(&self.phase) {
            Phase::Empty | Phase::Joined(_) => {}
            _ => bail!("This device is already set up."),
        }
        let key = match &mut *lock(&self.join_key) {
            Some(key) => key.clone(),
            pending => pending.insert(JoinKey::new(name)?).clone(),
        };
        let fresh = tokio::select! {
            fresh = join_fresh(code, &key, &self.net_config, self.pairing) => fresh,
            () = self.join_cancelled.notified() => bail!("Join cancelled. Nothing was saved."),
        };
        let fresh = fresh.inspect_err(|error| {
            if error.is::<deadbolt_net::application::RemovedKey>() {
                lock(&self.join_key).take();
            }
        })?;
        let arrived = serde_json::to_value(fresh.arrived())?;
        *lock(&self.phase) = Phase::Joined(Box::new(fresh));
        Ok(arrived)
    }

    async fn join_finish(&self, passphrase: Secret) -> Result<Value> {
        let _setup = self.setup.lock().await;
        check_new(&passphrase)?;
        let fresh = {
            let mut phase = lock(&self.phase);
            match std::mem::replace(&mut *phase, Phase::Empty) {
                Phase::Joined(fresh) => fresh,
                other => {
                    *phase = other;
                    bail!("No vault is waiting for a passphrase.");
                }
            }
        };
        let session = fresh
            .persist(
                &self.files,
                passphrase.expose().as_bytes(),
                self.params,
                self.events.clone(),
                self.net_config.clone(),
            )
            .inspect_err(|_| {
                // A store made before the failure holds the key now, not memory.
                if is_initialized(&self.files) {
                    lock(&self.join_key).take();
                }
            })?;
        session.durable().await;
        let vault = session.read(|engine| {
            engine
                .resolve(None)
                .ok()
                .map(|id| engine.vault(&id).name().to_owned())
        });
        lock(&self.join_key).take();
        self.open(session.clone());
        // The welcome committed this device's Add and card: tell everyone.
        session.push_changes();
        Ok(json!({ "vault": vault }))
    }

    async fn forget(&self, passphrase: Option<Secret>) -> Result<Value> {
        let _setup = self.setup.lock().await;
        if let Some(session) = self.session() {
            let right = match &passphrase {
                Some(p) => session.store.verify_passphrase(p.expose().as_bytes())?,
                None => false,
            };
            if !right {
                return Err(fail(ErrorCode::WrongPassphrase, "wrong passphrase"));
            }
            self.lock();
        }
        self.files.clear();
        self.files.durable().await;
        lock(&self.join_key).take();
        *lock(&self.phase) = Phase::Empty;
        (self.events)(Event::Locked);
        Ok(Value::Null)
    }

    async fn unlocked_page(&self, session: &Arc<Session>, request: Page) -> Result<Value> {
        match request {
            Page::Devices => {
                let connected: HashSet<DeviceId> = session.connected();
                let devices = session.read(|engine| device_list(engine, &connected))?;
                Ok(json!({ "devices": devices }))
            }
            Page::DeviceAdd => Ok(serde_json::to_value(session.start_add(None).await?)?),
            Page::DeviceAddWait => {
                let device = session.wait_add().await?;
                Ok(json!({ "id": device.id, "name": device.name }))
            }
            Page::DeviceAddCancel => {
                session.cancel_add();
                Ok(Value::Null)
            }
            Page::DeviceRemove { id } => {
                session.with(|engine| {
                    let vault = engine.resolve(None)?;
                    let target = engine.resolve_device(&vault, &id)?;
                    if target == engine.id {
                        bail!("This device can’t remove itself. Remove it from another device.");
                    }
                    engine.update(vault, |v, author| Ok(v.remove(author, target)?))
                })?;
                Ok(Value::Null)
            }
            Page::Items { query } => {
                let words: Vec<String> = query.split_whitespace().map(str::to_owned).collect();
                let groups = session
                    .read(|engine| items::accounts::list(engine, None, &words, &[], false))?;
                let counts: std::collections::BTreeMap<_, _> = groups
                    .children
                    .iter()
                    .map(|(id, keys)| (id, keys.len()))
                    .collect();
                Ok(json!({ "vault": groups.vault, "items": groups.heads, "counts": counts }))
            }
            Page::Item { vault, id } => session.read(|engine| {
                let vault = vault.as_deref();
                let query = std::slice::from_ref(&id);
                let item = items::get(engine, vault, query, true, false, &[], false)?;
                if item.id != id {
                    bail!("no such item");
                }
                let keys = if item.kind == "login" {
                    items::accounts::list(engine, vault, query, &[], false)?
                        .children
                        .remove(&id)
                        .unwrap_or_default()
                } else {
                    vec![]
                };
                let mut reply = page_item(item);
                reply["passkeys"] = json!(keys);
                reply["vault"] = json!(engine.resolve(vault)?.to_string());
                Ok(reply)
            }),
            Page::ItemNew { kind, name, fields } => {
                let item =
                    session.with(|engine| items::create(engine, None, &kind, name, fields))?;
                Ok(json!({ "item": item }))
            }
            Page::ItemSet {
                vault,
                id,
                name,
                fields,
                unset,
            } => {
                let item = session.with(|engine| {
                    items::set(engine, vault.as_deref(), &[id], fields, name, &unset)
                })?;
                Ok(json!({ "item": item }))
            }
            Page::ItemRemove {
                vault,
                id,
                delete_linked_passkeys,
            } => {
                session.with(|engine| {
                    let vault = engine.resolve(vault.as_deref())?;
                    let id = deadbolt_core::ItemId::from_bytes(deadbolt_core::unhex(&id)?);
                    items::remove_id(engine, vault, id, &delete_linked_passkeys)
                })?;
                Ok(Value::Null)
            }
            Page::Schemas => Ok(schemas()),
            Page::Password { length, symbols } => {
                let password = site_password::generate_for_url(None, length, symbols)?;
                Ok(json!({ "password": password.as_str() }))
            }
            Page::ChangePassphrase {
                current,
                passphrase,
            } => session.with(|_| {
                check_new(&passphrase)?;
                session.check_open()?;
                if !session
                    .store
                    .verify_passphrase(current.expose().as_bytes())?
                {
                    return Err(fail(ErrorCode::WrongPassphrase, "wrong passphrase"));
                }
                session
                    .store
                    .change_passphrase(passphrase.expose().as_bytes(), self.params)?;
                lock(&session.passkey_grace).clear();
                Ok(Value::Null)
            }),
            Page::MenuLinks {
                origin,
                rp_id,
                refs,
            } => Ok(serde_json::to_value(
                session.menu_links(&origin, &rp_id, refs)?,
            )?),
            Page::PasskeyGrace => session.read(|_| {
                session.check_open()?;
                Ok(json!({ "seconds": session.passkey_grace_seconds() }))
            }),
            Page::SetPasskeyGrace { seconds } => session.with(|_| {
                session.check_open()?;
                if !passkey_grace::valid_seconds(seconds) {
                    bail!("Choose Off, 1 min, 5 min, 15 min, or 1 h.");
                }
                let changed = seconds != session.passkey_grace_seconds();
                set_json(session.store.as_ref(), passkey_grace::SETTING, &seconds)?;
                if changed {
                    lock(&session.passkey_grace).clear();
                }
                Ok(json!({ "seconds": seconds }))
            }),
            Page::ClearPasskeyGrace => session.with(|_| {
                session.check_open()?;
                lock(&session.passkey_grace).clear();
                Ok(Value::Null)
            }),
            Page::SyncNow => {
                session.ensure_network().await?;
                session.sync_now();
                Ok(Value::Null)
            }
            Page::Status
            | Page::Strength { .. }
            | Page::Create { .. }
            | Page::Unlock { .. }
            | Page::Lock
            | Page::JoinStart { .. }
            | Page::JoinFinish { .. }
            | Page::JoinCancel
            | Page::Forget { .. } => Err(anyhow!("answered before the session")),
        }
    }
}

impl Session {
    /// The devices whose sync connection is open now.
    pub(crate) fn connected(&self) -> HashSet<DeviceId> {
        let Some(net) = self.net() else {
            return HashSet::new();
        };
        let peers = net.node.connected_peers();
        self.read(|engine| {
            peers
                .iter()
                .filter_map(|p| {
                    engine.device_for_net(&deadbolt_core::v2::NetPublic::from_bytes(*p))
                })
                .collect()
        })
    }
}

fn page_item(mut item: ItemInfo) -> Value {
    item.fields
        .retain(|f| !accounts::is_link(&item.kind, &f.name));
    json!({ "item": item })
}

/// Every item kind, its words and its fields, for the item editor.
fn schemas() -> Value {
    let kinds: Vec<Value> = KINDS
        .iter()
        .filter_map(|(kind, singular, plural)| {
            let s = schema(kind)?;
            let fields: Vec<Value> = s
                .fields
                .iter()
                .filter(|f| !accounts::is_link(kind, f.name))
                .map(|f| {
                    json!({
                        "name": f.name,
                        "kind": f.kind.as_str(),
                        "required": f.required,
                        "multiline": f.multiline,
                    })
                })
                .collect();
            Some(json!({
                "kind": kind,
                "singular": singular,
                "plural": plural,
                "primary": primary_field(kind),
                "fields": fields,
            }))
        })
        .collect();
    json!({ "kinds": kinds })
}

#[test]
fn legacy_secret_link_never_reaches_the_page_or_editor() {
    let schema = schemas();
    let passkey = schema["kinds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["kind"] == "passkey")
        .unwrap();
    assert!(!passkey.to_string().contains("linked-login"));
    let item = serde_json::from_value(json!({
        "id": "a".repeat(32), "short": "aaaa", "kind": "passkey", "label": "example.org",
        "fields": [
            {"name": "rp-id", "kind": "text", "value": "example.org"},
            {"name": "linked-login", "kind": "secret", "value": "legacy-secret"}
        ]
    }))
    .unwrap();
    let reply = page_item(item);
    assert_eq!(reply["item"]["fields"].as_array().unwrap().len(), 1);
    assert_eq!(reply["item"]["fields"][0]["name"], "rp-id");
    assert!(!reply.to_string().contains("legacy-secret"));
}

/// A page's error as it goes back: its code (`wrong_passphrase`, ...) and words.
pub fn page_error(error: &anyhow::Error) -> Value {
    let code = match deadbolt_engine::code(error) {
        // Unlock shares the browser ceremonies' wrong-passphrase counter.
        Some(ErrorCode::WrongPassphrase) => {
            json!(deadbolt_proto::browser::ErrorCode::WrongPassphrase)
        }
        other => json!(other),
    };
    json!({ "code": code, "message": format!("{error:#}") })
}
