//! Two devices in one process, on local-only nodes: the extension's first
//! run, Add device and Join, sync, and the store surviving a reload.

mod files;
mod menu_links;
mod passkey_grace;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use deadbolt_net::{NodeConfig, PairingOptions};
use deadbolt_proto::browser::{Body, HostStatus, Request};
use serde_json::{Value, json};

use crate::device::Page;
use crate::files::Files;
use crate::{Device, Event, KdfParams};

struct Fixture {
    device: Device,
    events: Arc<Mutex<Vec<Event>>>,
}

fn device(files: Files) -> Fixture {
    let events = Arc::new(Mutex::new(Vec::new()));
    let heard = events.clone();
    let device = Device::new(
        files,
        Arc::new(move |e| heard.lock().unwrap().push(e)),
        KdfParams::FAST,
        Arc::new(NodeConfig::local_only),
        "test",
    )
    .with_pairing(PairingOptions {
        find_timeout: Duration::from_secs(10),
        ..PairingOptions::default()
    });
    Fixture { device, events }
}

async fn page(d: &Device, request: Value) -> anyhow::Result<Value> {
    d.page(serde_json::from_value::<Page>(request)?).await
}

async fn ok(d: &Device, request: Value) -> Value {
    page(d, request.clone())
        .await
        .unwrap_or_else(|e| panic!("{request}: {e:#}"))
}

async fn create(d: &Device) -> Value {
    ok(
        d,
        json!({"type": "create", "passphrase": "correct horse battery", "name": "Chrome on Linux"}),
    )
    .await
}

#[tokio::test]
async fn create_shows_the_kit_once_and_unlocks() {
    let f = device(Files::memory());
    assert_eq!(f.device.status(), HostStatus::NotSetUp);
    let weak = page(
        &f.device,
        json!({"type": "create", "passphrase": "short", "name": "x"}),
    )
    .await;
    assert!(weak.is_err(), "a passphrase under 8 characters is refused");
    let created = create(&f.device).await;
    assert_eq!(created["vault"], "personal");
    let kit = created["kit"].as_str().unwrap();
    assert_eq!(kit.split_whitespace().count(), 24);
    assert_eq!(f.device.status(), HostStatus::Ready);
    assert!(f.events.lock().unwrap().contains(&Event::Unlocked));
    let again = page(
        &f.device,
        json!({"type": "create", "passphrase": "another passphrase", "name": "x"}),
    )
    .await;
    assert!(again.is_err(), "a set-up device isn't set up twice");
}

#[tokio::test]
async fn lock_and_unlock_with_the_passphrase() {
    let f = device(Files::memory());
    create(&f.device).await;
    ok(&f.device, json!({"type": "lock"})).await;
    assert_eq!(f.device.status(), HostStatus::Locked);
    let Body::Error { code, .. } = f
        .device
        .browser(Request::List {
            origin: "https://example.com".into(),
        })
        .await
    else {
        panic!("a locked device lists nothing");
    };
    assert_eq!(code, deadbolt_proto::browser::ErrorCode::Locked);
    let wrong = page(
        &f.device,
        json!({"type": "unlock", "passphrase": "not the passphrase"}),
    )
    .await
    .unwrap_err();
    assert_eq!(
        deadbolt_engine::code(&wrong),
        Some(deadbolt_proto::daemon::ErrorCode::WrongPassphrase)
    );
    assert_eq!(
        crate::device::page_error(&wrong)["code"],
        "wrong_passphrase"
    );
    ok(
        &f.device,
        json!({"type": "unlock", "passphrase": "correct horse battery"}),
    )
    .await;
    assert_eq!(f.device.status(), HostStatus::Ready);
    let timing: Value = serde_json::from_str(&f.device.last_unlock_timing().unwrap()).unwrap();
    for stage in [
        "totalMs",
        "kdfMs",
        "localMs",
        "engineMs",
        "durableMs",
        "publishMs",
    ] {
        assert!(
            timing[stage].as_f64().is_some_and(|ms| ms >= 0.0),
            "{stage}"
        );
    }
}

fn save(origin: &str, user: &str, password: &str) -> Request {
    serde_json::from_value(json!({
        "type": "save",
        "origin": origin,
        "entry": {"title": "Example", "url": format!("{origin}/login"), "username": user, "password": password},
    }))
    .unwrap()
}

#[tokio::test]
async fn saves_lists_and_fills_a_login() {
    let f = device(Files::memory());
    create(&f.device).await;
    let origin = "https://example.com";
    let Body::Save { login, created } = f.device.browser(save(origin, "ada", "hunter22!x")).await
    else {
        panic!("saved");
    };
    assert!(created);
    let Body::List { accounts, .. } = f
        .device
        .browser(Request::List {
            origin: origin.into(),
        })
        .await
    else {
        panic!("listed");
    };
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].username.as_deref(), Some("ada"));
    let fill: Request = serde_json::from_value(
        json!({"type": "fill", "origin": origin, "ref": login, "want": ["password"]}),
    )
    .unwrap();
    let Body::Fill { values } = f.device.browser(fill).await else {
        panic!("filled");
    };
    assert_eq!(values.password.unwrap().expose(), "hunter22!x");
    let other: Request = serde_json::from_value(
        json!({"type": "fill", "origin": "https://evil.test", "ref": login, "want": ["password"]}),
    )
    .unwrap();
    assert!(matches!(f.device.browser(other).await, Body::Error { .. }));
    let items = ok(&f.device, json!({"type": "items"})).await;
    assert_eq!(items["items"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn the_store_survives_a_reload_from_indexeddb() {
    let files = Files::load(Vec::new());
    let f = device(files.clone());
    let persist = {
        let files = files.clone();
        let stored = Arc::new(Mutex::new(std::collections::BTreeMap::new()));
        let held = stored.clone();
        tokio::spawn(async move {
            loop {
                files.dirty().await;
                let (ops, written) = files.take();
                let mut stored = held.lock().unwrap();
                for op in ops {
                    files::apply(&mut stored, op);
                }
                drop(stored);
                files.flushed(written);
            }
        });
        stored
    };
    create(&f.device).await;
    f.device
        .browser(save("https://example.com", "ada", "hunter22!x"))
        .await;
    let key = register_key(&f.device).await;
    ok(&f.device, json!({"type": "lock"})).await;
    let reloaded = device(files::reload(&persist.lock().unwrap()));
    assert_eq!(reloaded.device.status(), HostStatus::Locked);
    ok(
        &reloaded.device,
        json!({"type": "unlock", "passphrase": "correct horse battery"}),
    )
    .await;
    let items = ok(&reloaded.device, json!({"type": "items"})).await;
    assert_eq!(items["items"].as_array().unwrap().len(), 1);
    let login = &items["items"][0]["id"];
    let page = ok(&reloaded.device, json!({"type": "item", "id": login})).await;
    assert_eq!(page["passkeys"][0]["item"]["id"], key);
}

async fn eventually<T>(mut probe: impl AsyncFnMut() -> Option<T>) -> T {
    for _ in 0..200 {
        if let Some(found) = probe().await {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_device_joins_with_the_code_another_shows_and_items_replicate() {
    let a = device(Files::memory());
    create(&a.device).await;
    passkey_grace::set_seconds(&a.device, 300).await;
    let shown = ok(&a.device, json!({"type": "device-add"})).await;
    let code = shown["code"].as_str().unwrap().to_owned();
    assert_eq!(code.split('-').count(), 4, "{code}");
    let a = Arc::new(a);
    let inviter = a.clone();
    let waiting =
        tokio::spawn(
            async move { page(&inviter.device, json!({"type": "device-add-wait"})).await },
        );

    let b_files = Files::memory();
    let b = device(b_files.clone());
    let arrived = ok(
        &b.device,
        json!({"type": "join-start", "code": code, "name": "Phone"}),
    )
    .await;
    assert_eq!(arrived["vault"], "personal");
    assert_eq!(arrived["inviter"], "Chrome on Linux");
    assert!(arrived["joinBytes"].as_u64().unwrap() > 0);
    assert!(arrived["joinGapMs"].as_f64().unwrap().is_finite());
    // The vault waits in memory: nothing is stored before the passphrase.
    assert!(b_files.paths().is_empty(), "{:?}", b_files.paths());
    let status = ok(&b.device, json!({"type": "status"})).await;
    assert_eq!(status["joined"]["vault"], "personal");
    ok(
        &b.device,
        json!({"type": "join-finish", "passphrase": "another good passphrase"}),
    )
    .await;
    assert_eq!(b.device.status(), HostStatus::Ready);

    let added = waiting.await.unwrap().unwrap();
    assert_eq!(added["name"], "Phone");

    a.device
        .browser(save("https://example.com", "ada", "hunter22!x"))
        .await;
    eventually(async || {
        let items = ok(&b.device, json!({"type": "items"})).await;
        (items["items"].as_array().unwrap().len() == 1).then_some(())
    })
    .await;
    b.device
        .browser(save("https://other.example", "bob", "pa55word!!"))
        .await;
    eventually(async || {
        let items = ok(&a.device, json!({"type": "items"})).await;
        (items["items"].as_array().unwrap().len() == 2).then_some(())
    })
    .await;
    let devices = ok(&a.device, json!({"type": "devices"})).await;
    assert_eq!(devices["devices"].as_array().unwrap().len(), 2);
    passkey_grace::paired_passkeys(&a.device, &b.device).await;
    let synced = ok(&b.device, json!({"type": "items"})).await;
    assert_eq!(synced["items"].as_array().unwrap().len(), 2);
    let linked = synced["counts"].as_object().unwrap();
    assert_eq!(linked.len(), 1);
    assert_eq!(linked.values().next().unwrap(), 1);
}

/// Files whose IndexedDB takes `commit` milliseconds to hold each batch: the
/// worker's commits, as slow as a busy browser makes them.
fn slow_files(commit: Arc<AtomicU64>) -> Files {
    let files = Files::load(Vec::new());
    let worker = files.clone();
    tokio::spawn(async move {
        loop {
            worker.dirty().await;
            let (_, written) = worker.take();
            tokio::time::sleep(Duration::from_millis(commit.load(Ordering::SeqCst))).await;
            worker.flushed(written);
        }
    });
    files
}

/// A read doesn't join a slow flush started by sync-like work, while a write
/// still waits through its own IndexedDB watermark before it is acknowledged.
#[tokio::test]
async fn browser_requests_wait_only_for_their_own_writes() {
    let commit = Arc::new(AtomicU64::new(0));
    let f = device(slow_files(commit.clone()));
    create(&f.device).await;
    commit.store(500, Ordering::SeqCst);

    // The session's direct browser path stands in for an unrelated incoming
    // sync batch: it has written in memory, but its flush is still in flight.
    let pending =
        f.device
            .session()
            .unwrap()
            .browser(save("https://sync.example", "sync", "pending"));
    assert!(pending.is_ok());
    let read = tokio::time::timeout(
        Duration::from_millis(100),
        f.device.browser(Request::List {
            origin: "https://example.com".into(),
        }),
    )
    .await
    .expect("a read waited for the unrelated flush");
    assert!(matches!(read, Body::List { .. }));

    let mut write = Box::pin(
        f.device
            .browser(save("https://example.com", "ada", "hunter22!x")),
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(100), write.as_mut())
            .await
            .is_err(),
        "the write was acknowledged before its flush"
    );
    assert!(matches!(write.await, Body::Save { .. }));
    assert!(f.device.files().is_durable());
}

/// A device showing a code, and its wait for the device that uses it.
async fn showing(a: &Arc<Fixture>) -> (String, tokio::task::JoinHandle<anyhow::Result<Value>>) {
    let shown = ok(&a.device, json!({"type": "device-add"})).await;
    let inviter = a.clone();
    let waiting =
        tokio::spawn(
            async move { page(&inviter.device, json!({"type": "device-add-wait"})).await },
        );
    (shown["code"].as_str().unwrap().to_owned(), waiting)
}

/// A new device that looks for the code's device for `find` and lets the
/// exchange after stand still for `idle`.
fn joining(find: Duration, idle: Duration) -> Device {
    device(Files::memory()).device.with_pairing(PairingOptions {
        find_timeout: find,
        idle_timeout: idle,
        ..PairingOptions::default()
    })
}

/// The vault takes longer to come than the new device looks for the code's
/// device (here its inviter is slow to store the admission, as a vault's
/// history is slow through a relay): it still joins, because it found the
/// device long before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_vault_slower_than_the_search_for_its_device_still_arrives() {
    let commit = Arc::new(AtomicU64::new(0));
    let a = Arc::new(device(slow_files(commit.clone())));
    create(&a.device).await;
    let (code, waiting) = showing(&a).await;
    let find = Duration::from_secs(4);
    commit.store(6_000, Ordering::SeqCst);
    let b = joining(find, PairingOptions::default().idle_timeout);
    let started = std::time::Instant::now();
    let arrived = ok(
        &b,
        json!({"type": "join-start", "code": code, "name": "Chrome on Linux"}),
    )
    .await;
    assert!(started.elapsed() > find, "{:?}", started.elapsed());
    assert_eq!(arrived["vault"], "personal");
    commit.store(0, Ordering::SeqCst);
    assert_eq!(waiting.await.unwrap().unwrap()["name"], "Chrome on Linux");
}

/// A vault that never comes, from a device that was found and took the code:
/// the page says that, not that no device is showing the code.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_vault_that_never_comes_is_not_a_wrong_code() {
    let commit = Arc::new(AtomicU64::new(0));
    let a = Arc::new(device(slow_files(commit.clone())));
    create(&a.device).await;
    let (code, waiting) = showing(&a).await;
    commit.store(600_000, Ordering::SeqCst);
    let b = joining(Duration::from_secs(10), Duration::from_secs(1));
    let join = page(
        &b,
        json!({"type": "join-start", "code": code, "name": "Chrome on Linux"}),
    );
    let error = tokio::time::timeout(Duration::from_secs(20), join)
        .await
        .expect("the join never gave up")
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "the other device stopped responding. Make a new code with Add device and try again"
    );
    assert_eq!(b.status(), HostStatus::NotSetUp);
    let refused = waiting.await.unwrap().unwrap_err();
    assert_eq!(refused.to_string(), LEFT_BEHIND);
}

/// What Add device says when the device it admitted didn't finish joining.
const LEFT_BEHIND: &str = "Chrome on Linux was added but didn’t finish joining. Remove it in Devices if it doesn’t try again.";

/// One join from `b` that `a` admits and that then fails (`a` stores the
/// admission slower than `b` waits for the vault), leaving its tell pending.
async fn admission_with_tell_pending(a: &Arc<Fixture>, commit: &AtomicU64, b: &Device) -> String {
    a.events.lock().unwrap().clear();
    let (code, waiting) = showing(a).await;
    commit.store(3_000, Ordering::SeqCst);
    let joined = page(
        b,
        json!({"type": "join-start", "code": code, "name": "Chrome on Linux"}),
    )
    .await;
    assert!(joined.is_err(), "{joined:?}");
    let said = waiting.await.unwrap().unwrap_err().to_string();
    assert!(!a.device.session().unwrap().store.files().is_durable());
    said
}

/// The pending tell finishes normally once the admission is durable.
async fn admitted_then_failed(a: &Arc<Fixture>, commit: &AtomicU64, b: &Device) -> String {
    let said = admission_with_tell_pending(a, commit, b).await;
    commit.store(0, Ordering::SeqCst);
    a.device.session().unwrap().durable().await;
    assert_eq!(b.status(), HostStatus::NotSetUp);
    // Its pages hear of the device the failed exchange left.
    eventually(async || {
        a.events
            .lock()
            .unwrap()
            .contains(&Event::Devices)
            .then_some(())
    })
    .await;
    said
}

/// A deferred admission tell belongs to the session: lock ends it without a
/// notification and without keeping either the session or its keyed store.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn locking_ends_a_pending_admission_tell() {
    let commit = Arc::new(AtomicU64::new(0));
    let a = Arc::new(device(slow_files(commit.clone())));
    create(&a.device).await;
    let b = joining(Duration::from_secs(10), Duration::from_secs(1));
    admission_with_tell_pending(&a, &commit, &b).await;
    let session = a.device.session().unwrap();
    let weak_session = Arc::downgrade(&session);
    let weak_store = Arc::downgrade(&session.store);
    a.device.lock();
    drop(session);
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(
        weak_session.upgrade().is_none(),
        "the tell retained the session"
    );
    assert!(
        weak_store.upgrade().is_none(),
        "the tell retained the store"
    );
    assert!(!a.events.lock().unwrap().contains(&Event::Devices));
}

/// Erase also closes the session before its file deletion becomes durable;
/// the old admission must not be told while that flush catches up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn erasing_ends_a_pending_admission_tell() {
    let commit = Arc::new(AtomicU64::new(0));
    let a = Arc::new(device(slow_files(commit.clone())));
    create(&a.device).await;
    let b = joining(Duration::from_secs(10), Duration::from_secs(1));
    admission_with_tell_pending(&a, &commit, &b).await;
    let session = a.device.session().unwrap();
    let weak_session = Arc::downgrade(&session);
    let weak_store = Arc::downgrade(&session.store);
    let erasing = tokio::spawn({
        let a = a.clone();
        async move {
            page(
                &a.device,
                json!({"type": "forget", "passphrase": "correct horse battery"}),
            )
            .await
        }
    });
    eventually(async || session.is_closed().then_some(())).await;
    commit.store(0, Ordering::SeqCst);
    erasing.await.unwrap().unwrap();
    drop(session);
    assert!(
        weak_session.upgrade().is_none(),
        "the tell retained the session"
    );
    assert!(
        weak_store.upgrade().is_none(),
        "the tell retained the store"
    );
    assert!(!a.events.lock().unwrap().contains(&Event::Devices));
}

/// `b` joins `a`'s vault with a new code and sets its passphrase.
async fn joins(a: &Arc<Fixture>, b: &Device) -> anyhow::Result<()> {
    let (code, waiting) = showing(a).await;
    page(
        b,
        json!({"type": "join-start", "code": code, "name": "Chrome on Linux"}),
    )
    .await?;
    page(
        b,
        json!({"type": "join-finish", "passphrase": "another good passphrase"}),
    )
    .await?;
    waiting.await.unwrap()?;
    Ok(())
}

/// The ids of the devices in the vault, and which one is `d`.
async fn members(d: &Device) -> (Vec<String>, String) {
    let devices = ok(d, json!({"type": "devices"})).await;
    let devices = devices["devices"].as_array().unwrap();
    let id = |d: &Value| d["id"].as_str().unwrap().to_owned();
    let this = devices.iter().find(|d| d["this"] == true).map(id).unwrap();
    (devices.iter().map(id).collect(), this)
}

/// A join that failed after the inviter admitted the new device is retried
/// with the same key: the retry finishes that admission and adds no one else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_retried_join_finishes_the_admission_a_failed_one_left() {
    let commit = Arc::new(AtomicU64::new(0));
    let a = Arc::new(device(slow_files(commit.clone())));
    create(&a.device).await;
    let b = joining(Duration::from_secs(10), Duration::from_secs(1));
    assert_eq!(admitted_then_failed(&a, &commit, &b).await, LEFT_BEHIND);
    let (admitted, _) = members(&a.device).await;
    assert_eq!(admitted.len(), 2, "the failed join left a member");
    joins(&a, &b).await.unwrap();
    let (after, _) = members(&a.device).await;
    assert_eq!(after, admitted, "the retry added no one");
    let (_, joined) = members(&b).await;
    assert!(
        admitted.contains(&joined),
        "{joined} joined with the admitted key"
    );
}

/// A key the inviter removed is refused, and the next attempt starts over
/// with a new one; so does a join after erasing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_or_erased_join_starts_over_with_a_new_key() {
    let commit = Arc::new(AtomicU64::new(0));
    let a = Arc::new(device(slow_files(commit.clone())));
    create(&a.device).await;
    let b = joining(Duration::from_secs(10), Duration::from_secs(1));
    admitted_then_failed(&a, &commit, &b).await;
    let (admitted, this) = members(&a.device).await;
    let ghost = admitted.iter().find(|id| **id != this).unwrap().clone();
    ok(&a.device, json!({"type": "device-remove", "id": ghost})).await;
    let refused = joins(&a, &b).await.unwrap_err();
    assert_eq!(
        refused.to_string(),
        "the other device refused: that device was removed from personal and can't rejoin it"
    );
    joins(&a, &b).await.unwrap();
    let (_, joined) = members(&b).await;
    assert_ne!(joined, ghost);

    let c = joining(Duration::from_secs(10), Duration::from_secs(1));
    admitted_then_failed(&a, &commit, &c).await;
    let (before, _) = members(&a.device).await;
    ok(&c, json!({"type": "forget"})).await;
    joins(&a, &c).await.unwrap();
    let (after, _) = members(&a.device).await;
    assert_eq!(after.len(), before.len() + 1, "erasing dropped the key");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_a_join_before_the_passphrase_saves_nothing() {
    let a = Arc::new(device(Files::memory()));
    create(&a.device).await;
    let shown = ok(&a.device, json!({"type": "device-add"})).await;
    let code = shown["code"].as_str().unwrap().to_owned();
    let inviter = a.clone();
    let waiting =
        tokio::spawn(
            async move { page(&inviter.device, json!({"type": "device-add-wait"})).await },
        );
    let b_files = Files::memory();
    let b = device(b_files.clone());
    ok(
        &b.device,
        json!({"type": "join-start", "code": code, "name": "Laptop"}),
    )
    .await;
    waiting.await.unwrap().unwrap();
    ok(&b.device, json!({"type": "join-cancel"})).await;
    assert!(b_files.paths().is_empty());
    assert_eq!(b.device.status(), HostStatus::NotSetUp);
    let status = ok(&b.device, json!({"type": "status"})).await;
    assert!(status.get("joined").is_none());
}

fn request(value: Value) -> Request {
    serde_json::from_value(value).unwrap()
}

async fn register_key(d: &Device) -> String {
    let Body::PasskeyCreated(made) = d.browser(request(json!({
        "type": "passkey-create", "origin": "https://example.com", "challenge": "AAECAwQFBgcICQoLDA0ODw",
        "user": {"id": "dXNlcg", "name": "ada"}, "userVerification": "required",
        "passphrase": "correct horse battery"
    }))).await else { panic!("registration failed") };
    let key: deadbolt_proto::daemon::LoginRef = made.passkey.parse().unwrap();
    key.item
}

#[tokio::test]
async fn vault_page_groups_registered_keys_and_checks_delete_consent() {
    for both in [false, true] {
        let f = device(Files::memory());
        let d = &f.device;
        create(d).await;
        let origin = "https://example.com";
        d.browser(save(origin, "ada", "login-secret")).await;
        let ids = [register_key(d).await, register_key(d).await];
        let groups = ok(d, json!({"type":"items"})).await;
        let items = groups["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["kind"], "login");
        let login = items[0]["id"].as_str().unwrap();
        assert_eq!(groups["counts"][login], 2);
        assert!(!groups.to_string().contains("login-secret"));
        let hit = ok(d, json!({"type":"items","query":ids[0]})).await;
        assert_eq!(hit["items"], groups["items"]);
        let vault = &groups["vault"];
        let detail = ok(d, json!({"type":"item","id":login,"vault":vault})).await;
        let keys = detail["passkeys"].as_array().unwrap();
        assert_eq!(keys.len(), 2);
        for key in keys {
            assert_eq!(key["rp_id"], "example.com");
            assert!(key["credential_short"].as_str().unwrap().len() >= 8);
            assert_eq!(key["item"]["fields"], json!([]));
            let id = &key["item"]["id"];
            let child = ok(d, json!({"type":"item","id":id,"vault":vault})).await;
            assert_eq!(child["item"]["id"], *id);
            assert!(!child.to_string().contains("linked-login"));
            assert!(!child.to_string().contains("private-key"));
        }
        let mut delete = json!({"type":"item-remove","id":login,"vault":vault,
                                "delete_linked_passkeys":[ids[0]]});
        assert!(page(d, delete.clone()).await.is_err());
        assert_eq!(ok(d, json!({"type":"items"})).await, groups);
        delete["delete_linked_passkeys"] = if both { json!(ids) } else { json!([]) };
        ok(d, delete).await;
        let left = ok(d, json!({"type":"items"})).await;
        let left = left["items"].as_array().unwrap();
        assert_eq!(left.len(), if both { 0 } else { 2 });
        assert!(left.iter().all(|i| i["kind"] == "passkey"));
    }
}

#[tokio::test]
async fn passkeys_register_and_sign_with_the_passphrase_as_verification() {
    let f = device(Files::memory());
    create(&f.device).await;
    let origin = "https://example.com";
    // 16 bytes of base64url.
    let challenge = "AAECAwQFBgcICQoLDA0ODw";
    let Body::Passkeys(listed) = f
        .device
        .browser(request(json!({"type": "passkey-list", "origin": origin})))
        .await
    else {
        panic!("listed");
    };
    assert!(listed.passkeys.is_empty());
    assert!(listed.can_verify_passphrase && !listed.can_verify);
    let create = |verify: &str, passphrase: Option<&str>| {
        let mut body = json!({
            "type": "passkey-create", "origin": origin, "challenge": challenge,
            "user": {"id": "dXNlcg", "name": "ada"}, "userVerification": verify,
        });
        if let Some(p) = passphrase {
            body["passphrase"] = json!(p);
        }
        request(body)
    };
    let Body::Error { code, .. } = f.device.browser(create("required", None)).await else {
        panic!("a site that requires verification gets the passphrase asked");
    };
    assert_eq!(code, deadbolt_proto::browser::ErrorCode::Forbidden);
    let Body::Error { code, .. } = f
        .device
        .browser(create("required", Some("not it at all")))
        .await
    else {
        panic!("a wrong passphrase verifies nothing");
    };
    assert_eq!(code, deadbolt_proto::browser::ErrorCode::WrongPassphrase);
    let Body::PasskeyCreated(made) = f
        .device
        .browser(create("required", Some("correct horse battery")))
        .await
    else {
        panic!("registered");
    };
    assert!(made.verified);
    let Body::PasskeyAssertion(signed) = f
        .device
        .browser(request(json!({
            "type": "passkey-get", "origin": origin, "ref": made.passkey,
            "challenge": challenge, "userVerification": "preferred",
        })))
        .await
    else {
        panic!("signed");
    };
    assert_eq!(signed.credential_id, made.credential_id);
    assert!(!signed.verified, "no passphrase: not verified");
    let Body::Error { code, .. } = f
        .device
        .browser(request(json!({
            "type": "passkey-get", "origin": origin, "ref": made.passkey,
            "challenge": challenge, "userVerification": "preferred", "freshVerification": true,
        })))
        .await
    else {
        panic!("an automatic assertion needs fresh verification");
    };
    assert_eq!(code, deadbolt_proto::browser::ErrorCode::Forbidden);

    // A synced imported counter must advance even when the browser is its
    // own device. Also exercise the fork's maximum challenge through this host.
    let passkey: deadbolt_proto::daemon::LoginRef = made.passkey.parse().unwrap();
    f.device
        .session()
        .unwrap()
        .with(|s| {
            deadbolt_engine::items::set(
                s,
                Some(&passkey.vault),
                std::slice::from_ref(&passkey.item),
                vec![deadbolt_proto::daemon::FieldInput {
                    name: "sign-count".into(),
                    kind: Some("secret".into()),
                    value: "41".into(),
                }],
                None,
                &[],
            )
            .map(drop)
        })
        .unwrap();
    let large = deadbolt_core::webauthn::b64(&vec![7; deadbolt_core::webauthn::MAX_CHALLENGE]);
    for expected in [42u32, 43] {
        let Body::PasskeyAssertion(assertion) = f
            .device
            .browser(request(json!({
                "type": "passkey-get", "origin": origin, "ref": made.passkey,
                "challenge": large, "userVerification": "preferred",
            })))
            .await
        else {
            panic!("signed with the imported counter and a 64 KiB challenge");
        };
        let data = deadbolt_core::webauthn::unb64(&assertion.authenticator_data).unwrap();
        assert_eq!(&data[33..37], &expected.to_be_bytes());
    }
    let Body::Error { code, .. } = f
        .device
        .browser(request(json!({
            "type": "passkey-get", "origin": "https://evil.test", "ref": made.passkey,
            "challenge": challenge, "userVerification": "preferred",
        })))
        .await
    else {
        panic!("another site gets no signature");
    };
    assert_eq!(code, deadbolt_proto::browser::ErrorCode::DomainMismatch);
}

#[tokio::test]
async fn generated_passwords_are_saved_by_their_id() {
    let f = device(Files::memory());
    create(&f.device).await;
    let origin = "https://example.com";
    let Body::Generate {
        password,
        generated,
    } = f
        .device
        .browser(request(json!({"type": "generate", "origin": origin})))
        .await
    else {
        panic!("generated");
    };
    // It went into the page: kept until it's saved.
    let kept = f
        .device
        .browser(request(
            json!({"type": "generate-keep", "origin": origin, "generated": generated}),
        ))
        .await;
    assert!(matches!(kept, Body::GenerateKeep));
    let Body::Save { login, created } = f
        .device
        .browser(request(json!({
            "type": "save", "origin": origin,
            "entry": {"title": "Example", "url": "https://example.com/signup", "username": "ada", "generated": generated},
        })))
        .await
    else {
        panic!("saved");
    };
    assert!(created);
    let Body::Fill { values } = f
        .device
        .browser(request(
            json!({"type": "fill", "origin": origin, "ref": login, "want": ["password"]}),
        ))
        .await
    else {
        panic!("filled");
    };
    assert_eq!(values.password.unwrap().expose(), password.expose());
}

#[tokio::test]
async fn erasing_needs_the_passphrase_and_leaves_nothing() {
    let files = Files::memory();
    let f = device(files.clone());
    create(&f.device).await;
    assert!(
        page(
            &f.device,
            json!({"type": "forget", "passphrase": "wrong one!"})
        )
        .await
        .is_err()
    );
    assert_eq!(f.device.status(), HostStatus::Ready);
    ok(
        &f.device,
        json!({"type": "forget", "passphrase": "correct horse battery"}),
    )
    .await;
    assert!(files.paths().is_empty());
    assert_eq!(f.device.status(), HostStatus::NotSetUp);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_code_nobody_shows_says_so_in_the_desktop_s_words_and_saves_nothing() {
    let files = Files::memory();
    let f = device(files.clone());
    let f = Fixture {
        device: f.device.with_pairing(PairingOptions {
            find_timeout: Duration::from_secs(2),
            ..PairingOptions::default()
        }),
        events: f.events,
    };
    let error = page(
        &f.device,
        json!({"type": "join-start", "code": "violin-garden-tiger-lamp", "name": "Chrome"}),
    )
    .await
    .unwrap_err();
    assert_eq!(error.to_string(), "No device is showing that code.");
    assert!(files.paths().is_empty());
    assert_eq!(f.device.status(), HostStatus::NotSetUp);
}
