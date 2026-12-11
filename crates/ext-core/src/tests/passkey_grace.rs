use std::future::poll_fn;
use std::task::Poll;

use deadbolt_core::{VaultId, webauthn};
use deadbolt_engine::{Engine, items, passkeys};
use deadbolt_proto::browser::{ErrorCode, Passkeys};
use deadbolt_proto::daemon::{FieldInput, LoginRef};
use n0_future::time::Instant;

use super::*;
use crate::passkey_grace::{PasskeyGrace, SETTING};
use crate::session::{WallClock, lock};

const ORIGIN: &str = "https://example.com";
const CHALLENGE: &str = "AAECAwQFBgcICQoLDA0ODw";
const PASSPHRASE: &str = "correct horse battery";

#[test]
fn proof_windows_are_fixed_bounded_by_both_clocks_and_per_vault() {
    let a = VaultId::from_bytes([1; 32]);
    let b = VaultId::from_bytes([2; 32]);
    let start = Instant::now();
    let time = |mono, wall| (start + Duration::from_secs(mono), Duration::from_secs(wall));
    let mut grace = PasskeyGrace::default();
    grace.record([a], 0, time(0, 100));
    assert!(!grace.contains(&a));
    for (stored, current) in [(60, 60), (300, 60), (60, 300)] {
        grace.clear();
        grace.record([a], stored, time(0, 100));
        grace.expire(current, time(59, 159));
        assert!(grace.contains(&a));
        assert!(!grace.contains(&b));
        grace.expire(current, time(60, 160));
        assert!(!grace.contains(&a));
        grace.expire(current, time(61, 161));
        assert!(!grace.contains(&a));
    }
    for (last, invalid) in [
        (time(1, 101), time(1, 160)), // wall time sees suspend
        (time(1, 102), time(2, 101)), // wall rollback even after the proof time
        (time(2, 101), time(1, 102)), // monotonic regression
        (time(1, 101), time(2, 0)),   // invalid wall sample
    ] {
        grace.clear();
        grace.record([a], 60, time(0, 100));
        grace.expire(60, last);
        assert!(grace.contains(&a));
        grace.expire(60, invalid);
        assert!(!grace.contains(&a));
        grace.expire(60, time(3, 103));
        assert!(
            !grace.contains(&a),
            "a corrected clock can't revive a proof"
        );
    }
    grace.record([a], 60, time(4, 104));
    grace.expire(0, time(5, 105));
    grace.expire(60, time(6, 106));
    assert!(!grace.contains(&a));
    grace.record([a], 60, time(5, 105));
    assert!(
        !grace.contains(&a),
        "a regressing sample can't start a window"
    );
}

#[test]
fn two_seconds_of_clock_divergence_since_any_proof_clears_every_vault() {
    let a = VaultId::from_bytes([1; 32]);
    let b = VaultId::from_bytes([2; 32]);
    let start = Instant::now();
    for wall_ahead in [true, false] {
        let time = |slow, fast| {
            let (mono, wall) = if wall_ahead {
                (slow, fast)
            } else {
                (fast, slow)
            };
            (
                start + Duration::from_millis(mono),
                Duration::from_millis(100_000 + wall),
            )
        };
        let mut grace = PasskeyGrace::default();
        grace.record([a], 60, time(0, 0));
        grace.record([b], 60, time(1100, 2100));
        grace.expire(60, time(2200, 4199));
        assert!(grace.contains(&a) && grace.contains(&b));

        // Both clocks advanced. Only a's proof has accumulated the full 2 s.
        grace.expire(60, time(3200, 5200));
        assert!(!grace.contains(&a) && !grace.contains(&b));
        grace.expire(60, time(6000, 6000));
        assert!(!grace.contains(&a) && !grace.contains(&b));
        grace.record([b], 60, time(7000, 7000));
        assert!(grace.contains(&b));
    }
}

pub(super) async fn set_seconds(d: &Device, seconds: u64) {
    assert_eq!(
        ok(d, json!({"type": "set-passkey-grace", "seconds": seconds})).await,
        json!({"seconds": seconds})
    );
}

async fn listed(d: &Device) -> Passkeys {
    let Body::Passkeys(list) = call(d, json!({"type": "passkey-list"})).await else {
        panic!("expected passkey list");
    };
    list
}

async fn call(d: &Device, mut body: Value) -> Body {
    body["origin"] = json!(ORIGIN);
    d.browser(request(body)).await
}

fn registration(verify: &str, passphrase: Option<&str>) -> Value {
    json!({
        "type": "passkey-create", "challenge": CHALLENGE,
        "userVerification": verify, "passphrase": passphrase,
        "user": {"id": "dXNlcg", "name": "ada"}
    })
}

fn assertion(passkey: &str, verify: &str, passphrase: Option<&str>, fresh: bool) -> Value {
    json!({
        "type": "passkey-get", "challenge": CHALLENGE, "ref": passkey,
        "userVerification": verify, "passphrase": passphrase, "freshVerification": fresh
    })
}

fn auth_data(body: Body, uv: bool) -> (String, u32) {
    let (id, encoded, verified) = match body {
        Body::PasskeyCreated(made) => (made.passkey, made.authenticator_data, made.verified),
        Body::PasskeyAssertion(got) => (got.credential_id, got.authenticator_data, got.verified),
        other => panic!(
            "expected a credential, got {}",
            serde_json::to_value(other).unwrap()
        ),
    };
    let data = webauthn::unb64(&encoded).unwrap();
    assert_eq!(verified, uv);
    assert_eq!(data[32] & 4 != 0, uv, "signed UV bit");
    (id, u32::from_be_bytes(data[33..37].try_into().unwrap()))
}

fn assert_error(body: Body, expected: ErrorCode) {
    assert!(matches!(body, Body::Error { code, .. } if code == expected));
}

fn age_proof(d: &Device, age: u64) {
    let session = d.session().unwrap();
    let vault = session.read(|s| s.resolve(None).unwrap());
    let mut grace = lock(&session.passkey_grace);
    let (mono, wall) = WallClock.sample();
    let age = Duration::from_secs(age);
    grace.clear();
    grace.record([vault], 60, (mono - age, wall - age));
}

#[tokio::test]
async fn ceremonies_use_fresh_proof_or_reuse_only_for_their_vault() {
    let f = device(Files::memory());
    let d = &f.device;
    create(d).await;
    let (key, _) = auth_data(call(d, registration("preferred", None)).await, false);
    for mode in ["required", "preferred", "discouraged"] {
        let create = call(d, registration(mode, None)).await;
        let get = call(d, assertion(&key, mode, None, false)).await;
        if mode == "required" {
            assert_error(create, ErrorCode::Forbidden);
            assert_error(get, ErrorCode::Forbidden);
        } else {
            auth_data(create, false);
            assert_eq!(auth_data(get, false).1, 0);
        }
    }
    set_seconds(d, 60).await;
    assert!(!listed(d).await.verified);
    auth_data(
        call(d, registration("required", Some(PASSPHRASE))).await,
        true,
    );
    let list = listed(d).await;
    assert!(list.verified && list.can_verify_passphrase && !list.can_verify);
    assert!(list.passkeys.iter().all(|row| row.verified));
    for mode in ["required", "preferred", "discouraged"] {
        let uv = mode != "discouraged";
        auth_data(call(d, registration(mode, None)).await, uv);
        auth_data(call(d, assertion(&key, mode, None, false)).await, uv);
    }
    assert_error(
        call(d, assertion(&key, "preferred", None, true)).await,
        ErrorCode::Forbidden,
    );
    assert_error(
        call(d, assertion(&key, "discouraged", Some(PASSPHRASE), true)).await,
        ErrorCode::BadRequest,
    );
    age_proof(d, 59);
    assert_error(
        call(d, assertion(&key, "required", Some("wrong"), false)).await,
        ErrorCode::WrongPassphrase,
    );
    auth_data(
        call(d, assertion(&key, "required", None, false)).await,
        true,
    );
    for age in [60, 61] {
        age_proof(d, age);
        assert_error(
            call(d, assertion(&key, "required", None, false)).await,
            ErrorCode::Forbidden,
        );
    }
    auth_data(
        call(d, assertion(&key, "preferred", Some(PASSPHRASE), true)).await,
        true,
    );
    auth_data(
        call(d, assertion(&key, "required", None, false)).await,
        true,
    );

    let session = d.session().unwrap();
    let other = session
        .with(|s| Ok(s.create_vault_with_kit("second")?.0))
        .unwrap();
    let new = session
        .read(|s| passkeys::check_create(s, ORIGIN, None, CHALLENGE, "dXNlcg", "other", &[]))
        .unwrap();
    let made = deadbolt_core::passkeys::register(&new, false, "2026-12-11").unwrap();
    session
        .with(|s| {
            s.update(other, |v, author| {
                Ok(v.create_items(author, vec![made.create])?)
            })
        })
        .unwrap();
    let list = listed(d).await;
    assert!(list.verified, "the default vault is still verified");
    let row = list
        .passkeys
        .iter()
        .find(|row| row.vault == "second")
        .unwrap();
    assert!(!row.verified);
    assert_error(
        call(d, assertion(&row.passkey, "required", None, false)).await,
        ErrorCode::Forbidden,
    );
    d.lock();
    ok(d, json!({"type": "unlock", "passphrase": PASSPHRASE})).await;
    assert!(listed(d).await.passkeys.iter().all(|row| row.verified));
}

#[tokio::test]
async fn grace_lifecycle_and_local_setting() {
    let f = device(Files::memory());
    let d = &f.device;
    create(d).await;
    assert_eq!(
        ok(d, json!({"type": "passkey-grace"})).await,
        json!({"seconds": 0})
    );
    assert!(!listed(d).await.verified);
    let unlock = json!({"type": "unlock", "passphrase": PASSPHRASE});
    d.lock();
    assert!(page(d, json!({"type": "passkey-grace"})).await.is_err());
    assert!(
        page(d, json!({"type": "set-passkey-grace", "seconds": 60}))
            .await
            .is_err()
    );
    assert_eq!(ok(d, unlock.clone()).await, json!(true));
    assert!(
        !listed(d).await.verified,
        "off means even an unlock doesn't seed grace"
    );
    set_seconds(d, 60).await;
    assert_eq!(ok(d, unlock.clone()).await, json!(false));
    assert!(!listed(d).await.verified, "already unlocked");
    d.lock();
    ok(d, unlock).await;
    assert!(listed(d).await.verified);
    set_seconds(d, 60).await;
    assert!(
        page(d, json!({"type": "set-passkey-grace", "seconds": 61}))
            .await
            .is_err()
    );
    assert!(
        listed(d).await.verified,
        "same value and refused edits preserve the window"
    );
    set_seconds(d, 300).await;
    assert!(!listed(d).await.verified);
    auth_data(
        call(d, registration("required", Some(PASSPHRASE))).await,
        true,
    );
    ok(d, json!({"type": "clear-passkey-grace"})).await;
    assert!(!listed(d).await.verified);
    auth_data(
        call(d, registration("required", Some(PASSPHRASE))).await,
        true,
    );
    let new = "replacement passphrase";
    ok(
        d,
        json!({"type": "change-passphrase", "current": PASSPHRASE, "passphrase": new}),
    )
    .await;
    assert!(!listed(d).await.verified);
    assert_eq!(
        ok(d, json!({"type": "passkey-grace"})).await["seconds"],
        300
    );

    let session = d.session().unwrap();
    let vault = session.read(|s| s.resolve(None).unwrap());
    auth_data(call(d, registration("required", Some(new))).await, true);
    for bytes in [b"invalid".as_slice(), b"3601", b"61"] {
        deadbolt_engine::VaultStore::meta_set(session.store.as_ref(), SETTING, bytes).unwrap();
        assert!(!listed(d).await.verified);
        assert_eq!(ok(d, json!({"type": "passkey-grace"})).await["seconds"], 0);
    }
    set_seconds(d, 60).await;
    auth_data(call(d, registration("required", Some(new))).await, true);
    ok(d, json!({"type": "forget", "passphrase": new})).await;
    assert!(!lock(&session.passkey_grace).contains(&vault));
    create(d).await;
    assert_eq!(ok(d, json!({"type": "passkey-grace"})).await["seconds"], 0);
    assert!(!listed(d).await.verified);
}

fn write_counter(s: &mut Engine, key: &LoginRef, count: u32) -> anyhow::Result<()> {
    items::set(
        s,
        Some(&key.vault),
        std::slice::from_ref(&key.item),
        vec![FieldInput {
            name: "sign-count".into(),
            kind: Some("secret".into()),
            value: count.to_string(),
        }],
        None,
        &[],
    )
    .map(drop)
}

fn count(d: &Device, key: &LoginRef) -> Option<u32> {
    d.session().unwrap().read(|s| {
        let (_, item) = passkeys::find(s, key, "example.com").unwrap();
        deadbolt_core::passkeys::stored_sign_count(&item)
    })
}

pub(super) async fn paired_passkeys(a: &Device, b: &Device) {
    let (key, _) = auth_data(
        call(a, registration("required", Some(PASSPHRASE))).await,
        true,
    );
    assert!(listed(a).await.verified);
    assert_eq!(ok(b, json!({"type": "passkey-grace"})).await["seconds"], 0);
    eventually(async || {
        let list = listed(b).await;
        (!list.passkeys.is_empty()).then(|| {
            assert!(!list.verified && !list.passkeys[0].verified);
        })
    })
    .await;
    assert_error(
        call(b, assertion(&key, "required", None, false)).await,
        ErrorCode::Forbidden,
    );
    let key: LoginRef = key.parse().unwrap();
    let a_session = a.session().unwrap();
    let b_session = b.session().unwrap();
    // Hold both engines while writing so the writes are concurrent in vault history.
    {
        let mut a_engine = a_session.engine();
        let mut b_engine = b_session.engine();
        write_counter(&mut a_engine, &key, 45).unwrap();
        write_counter(&mut b_engine, &key, 43).unwrap();
    }
    a_session.push_changes();
    b_session.push_changes();
    eventually(async || (count(b, &key) == Some(45)).then_some(())).await;
    assert_eq!(count(a, &key), Some(45));
    assert_eq!(
        auth_data(
            call(b, assertion(&key.to_string(), "preferred", None, false)).await,
            false
        )
        .1,
        46
    );
    eventually(async || (count(a, &key) == Some(46)).then_some(())).await;
}

/// Poll once without acknowledging writes, as when IndexedDB hasn't committed yet.
async fn pending(mut future: std::pin::Pin<&mut impl Future>) {
    poll_fn(|cx| {
        assert!(future.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
}

#[tokio::test]
async fn screen_lock_clears_grace_before_an_in_flight_unlock_publishes() {
    let journal = Files::load([]);
    let fixture = device(journal.clone());
    let d = &fixture.device;
    let mut stored = files::Stored::new();
    let mut setup = std::pin::pin!(create(d));
    pending(setup.as_mut()).await;
    files::flush(&journal, &mut stored);
    setup.await;

    let mut registration = std::pin::pin!(call(d, registration("preferred", None)));
    pending(registration.as_mut()).await;
    files::flush(&journal, &mut stored);
    let (key, _) = auth_data(registration.await, false);

    // Leave the setting written in memory but not yet acknowledged by IndexedDB.
    let mut setting = std::pin::pin!(set_seconds(d, 60));
    pending(setting.as_mut()).await;
    d.lock();
    let mut unlock = std::pin::pin!(ok(d, json!({"type": "unlock", "passphrase": PASSPHRASE})));
    pending(unlock.as_mut()).await;
    assert_eq!(d.status(), HostStatus::Locked);
    let error = page(d, json!({"type": "clear-passkey-grace"}))
        .await
        .unwrap_err();
    assert_eq!(
        deadbolt_engine::code(&error),
        Some(deadbolt_proto::daemon::ErrorCode::Locked)
    );

    files::flush(&journal, &mut stored);
    setting.await;
    unlock.await;
    assert!(!listed(d).await.verified);
    assert_error(
        call(d, assertion(&key, "required", None, false)).await,
        ErrorCode::Forbidden,
    );
}

#[tokio::test]
async fn indexeddb_ack_and_reload_preserve_setting_and_imported_counter() {
    let journal = Files::load([]);
    let fixture = device(journal.clone());
    let d = &fixture.device;
    let mut stored = files::Stored::new();
    let mut setup = std::pin::pin!(create(d));
    pending(setup.as_mut()).await;
    files::flush(&journal, &mut stored);
    setup.await;

    let mut setting = std::pin::pin!(set_seconds(d, 60));
    pending(setting.as_mut()).await;
    files::flush(&journal, &mut stored);
    setting.await;
    let mut registration = std::pin::pin!(call(d, registration("preferred", None)));
    pending(registration.as_mut()).await;
    files::flush(&journal, &mut stored);
    let (key, _) = auth_data(registration.await, false);
    let parsed = key.parse().unwrap();
    d.session()
        .unwrap()
        .with(|s| write_counter(s, &parsed, 41))
        .unwrap();
    for (proof, expected) in [(Some(PASSPHRASE), 42), (None, 43)] {
        let mut get = std::pin::pin!(call(d, assertion(&key, "required", proof, false)));
        pending(get.as_mut()).await;
        files::flush(&journal, &mut stored);
        assert_eq!(auth_data(get.await, true).1, expected);
    }
    let reload = files::reload(&stored);
    let reloaded = device(reload.clone());
    let d = &reloaded.device;
    ok(d, json!({"type": "unlock", "passphrase": PASSPHRASE})).await;
    assert_eq!(ok(d, json!({"type": "passkey-grace"})).await["seconds"], 60);
    assert_eq!(count(d, &parsed), Some(43));
    let mut next = std::pin::pin!(call(d, assertion(&key, "required", None, false)));
    pending(next.as_mut()).await;
    files::flush(&reload, &mut stored);
    assert_eq!(auth_data(next.await, true).1, 44);

    let mut get = std::pin::pin!(call(d, assertion(&key, "required", None, false)));
    pending(get.as_mut()).await;
    d.lock();
    files::flush(&reload, &mut stored);
    assert_error(get.await, ErrorCode::Locked);
    ok(d, json!({"type": "unlock", "passphrase": PASSPHRASE})).await;
    assert_eq!(
        count(d, &parsed),
        Some(45),
        "lock suppresses the reply, not the committed counter"
    );
}

#[tokio::test]
async fn challenge_signal_and_counter_bounds() {
    let f = device(Files::memory());
    let d = &f.device;
    create(d).await;
    let (key, _) = auth_data(call(d, registration("preferred", None)).await, false);
    let parsed = key.parse().unwrap();
    for (size, valid) in [(15, false), (16, true), (65_536, true), (65_537, false)] {
        let challenge = webauthn::b64(&vec![3; size]);
        let mut create = registration("preferred", None);
        let mut get = assertion(&key, "preferred", None, false);
        create["challenge"] = json!(challenge);
        get["challenge"] = json!(challenge);
        for reply in [call(d, create).await, call(d, get).await] {
            if valid {
                assert_eq!(auth_data(reply, false).1, 0);
            } else {
                assert!(matches!(reply, Body::Error { .. }));
            }
        }
    }
    let session = d.session().unwrap();
    for value in [0, u32::MAX] {
        session.with(|s| write_counter(s, &parsed, value)).unwrap();
        let reply = call(d, assertion(&key, "preferred", None, false)).await;
        if value == 0 {
            assert_eq!(auth_data(reply, false).1, 0);
        } else {
            assert!(matches!(reply, Body::Error { .. }));
            assert_eq!(count(d, &parsed), Some(u32::MAX));
        }
    }
    for id in ["!".to_string(), "A".repeat(1365), "=".to_string()] {
        assert_error(call(d, json!({
            "type": "passkey-signal",
            "signal": {"kind": "accepted", "rpId": "example.com", "userId": "dXNlcg", "allAcceptedCredentialIds": [id]}
        })).await, ErrorCode::BadRequest);
        session.read(|s| {
            let (_, item) = passkeys::find(s, &parsed, "example.com").unwrap();
            assert!(!item.fields.contains_key("rp-unknown"));
        });
    }
}
