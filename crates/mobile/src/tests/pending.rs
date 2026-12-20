//! A device that isn't set up joins first and chooses its passphrase after
//! (the daemon's "Welcome & passphrase last"): nothing is on disk until
//! `finish`, cancelling saves nothing, a failed or cancelled join is retried
//! on the same key, and a key refused as removed is replaced.

use std::path::Path;
use std::time::Duration;

use deadbolt_core::v2::{DeviceKeys, RecoverySecret};
use deadbolt_core::{Author, Error, Vault};
use deadbolt_net::{NodeConfig, PairingOptions, Rendezvous};

use super::iroh::{PAIR_OPTIONS, add_item, item_labels, start_network, wait_until};
use super::{NOW, PASS, mem_remote, test_session};
use crate::pair::{
    INVITE_TTL_SECS, INVITE_VERSION, PairOffer, PairTransport, PairWelcome, QrInvite, VaultOffer,
    VaultWelcome, fetch_join, publish_offer, publish_welcome,
};
use crate::{KdfParams, MobileError, MobilePendingJoin, MobileSession};

fn local(rendezvous: &Path) -> impl FnOnce([u8; 32]) -> NodeConfig {
    let rendezvous = rendezvous.to_path_buf();
    move |key| {
        let mut config = NodeConfig::local_only(key);
        config.rendezvous = Rendezvous::Dir(rendezvous);
        config
    }
}

fn finish(pending: &MobilePendingJoin, dir: &Path) -> crate::Result<std::sync::Arc<MobileSession>> {
    pending.finish_with_params(dir, None, PASS, KdfParams::FAST_TEST)
}

#[test]
fn a_new_device_keeps_the_vault_in_memory_until_its_passphrase() {
    let rendezvous = tempfile::tempdir().unwrap();
    let a_dir = tempfile::tempdir().unwrap();
    let b_root = tempfile::tempdir().unwrap();
    let a = test_session(a_dir.path(), "Alpha Mac");
    start_network(&a, rendezvous.path());
    let vault = a.create_vault("personal".into()).unwrap();
    let vault_id = vault.vault.id.clone();
    add_item(&a, &vault_id, "Before", "before-secret");

    for keep in [false, true] {
        let store = b_root.path().join(if keep { "kept" } else { "dropped" });
        let pending = MobilePendingJoin::new("Beta iPhone".into()).unwrap();
        let handle = a
            .start_iroh_add_with_options(Some("personal".into()), PAIR_OPTIONS)
            .unwrap();
        let code = handle.code();
        let added = std::thread::spawn(move || handle.wait_for_device());
        let info = pending
            .join_iroh_with_options(code, PAIR_OPTIONS, local(rendezvous.path()))
            .unwrap();
        let added = added.join().unwrap().unwrap();
        assert_eq!(info.vaults, vec!["personal".to_owned()]);
        assert_eq!(info.inviter_name, "Alpha Mac");
        assert_eq!(added.name.as_deref(), Some("Beta iPhone"));
        assert!(pending.has_arrived());
        assert!(!store.exists());

        if !keep {
            pending.cancel();
            assert!(!pending.has_arrived());
            assert!(finish(&pending, &store).is_err());
            assert!(!store.exists());
            // The inviter admitted it; it shows as never seen until removed.
            a.remove_device(Some(vault_id.clone()), added.id.clone(), false, None)
                .unwrap();
            continue;
        }

        // A weak passphrase is refused and the vault keeps waiting.
        assert!(matches!(
            pending.finish_with_params(&store, None, "password", KdfParams::FAST_TEST),
            Err(MobileError::InvalidInput { .. })
        ));
        assert!(pending.has_arrived());
        assert!(!store.exists());

        let b = finish(&pending, &store).unwrap();
        assert!(!pending.has_arrived());
        assert_eq!(b.device_id().unwrap(), added.id);
        assert_eq!(b.device_name().unwrap(), "Beta iPhone");
        let vaults = b.list_vaults().unwrap();
        assert_eq!(vaults.len(), 1);
        assert_eq!(vaults[0].id, vault_id);
        assert_eq!(item_labels(&b, &vault_id), vec!["Before".to_owned()]);
        drop(b);

        let b =
            MobileSession::unlock_passphrase(store.to_string_lossy().into(), PASS.into()).unwrap();
        assert_eq!(b.list_vaults().unwrap()[0].id, vault_id);
        // It learned the inviter and syncs with it.
        start_network(&b, rendezvous.path());
        add_item(&a, &vault_id, "After", "after-secret");
        let a_id = a.device_id().unwrap();
        let report = b.sync_peers().unwrap();
        assert!(
            report
                .iter()
                .any(|peer| peer.device_id == a_id && peer.error.is_none()),
            "{report:?}"
        );
        assert!(
            wait_until(|| item_labels(&b, &vault_id)
                .iter()
                .any(|label| label == "After")
                .then_some(()))
            .is_some(),
            "the joined device never pulled the inviter's item"
        );
        b.stop_network();
    }
    a.stop_network();
}

#[test]
fn a_failed_join_keeps_its_key_and_can_be_retried() {
    let rendezvous = tempfile::tempdir().unwrap();
    let a_dir = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let a = test_session(a_dir.path(), "Alpha Mac");
    start_network(&a, rendezvous.path());
    a.create_vault("personal".into()).unwrap();
    let pending = MobilePendingJoin::new("Beta".into()).unwrap();

    let quick = PairingOptions {
        find_timeout: Duration::from_secs(2),
        ..PAIR_OPTIONS
    };
    let missing = pending.join_iroh_with_options(
        "violin-garden-tiger-lamp".into(),
        quick,
        local(rendezvous.path()),
    );
    assert!(
        matches!(&missing, Err(MobileError::InvalidInput { message }) if message == "No device is showing that code."),
        "{missing:?}"
    );
    assert!(!pending.has_arrived());

    let handle = a
        .start_iroh_add_with_options(Some("personal".into()), PAIR_OPTIONS)
        .unwrap();
    let code = handle.code();
    let added = std::thread::spawn(move || handle.wait_for_device());
    pending
        .join_iroh_with_options(code, PAIR_OPTIONS, local(rendezvous.path()))
        .unwrap();
    let added = added.join().unwrap().unwrap();
    // A second join on the same object waits for the passphrase instead.
    assert!(matches!(
        pending.join_iroh_with_options(
            "violin-garden-tiger-lamp".into(),
            quick,
            local(rendezvous.path())
        ),
        Err(MobileError::Conflict { .. })
    ));
    let b = finish(&pending, b_dir.path()).unwrap();
    assert_eq!(b.device_id().unwrap(), added.id);
    a.stop_network();
}

#[test]
fn cancelling_a_running_join_ends_it_and_saves_nothing() {
    let rendezvous = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let pending = MobilePendingJoin::new("Beta".into()).unwrap();
    let running = pending.clone();
    let path = rendezvous.path().to_path_buf();
    let started = std::time::Instant::now();
    let join = std::thread::spawn(move || {
        running.join_iroh_with_options(
            "violin-garden-tiger-lamp".into(),
            PAIR_OPTIONS,
            local(&path),
        )
    });
    std::thread::sleep(Duration::from_millis(300));
    pending.cancel();
    let result = join.join().unwrap();
    assert!(
        matches!(&result, Err(MobileError::InvalidInput { message }) if message.contains("cancelled")),
        "{result:?}"
    );
    assert!(started.elapsed() < PAIR_OPTIONS.find_timeout);
    assert!(finish(&pending, b_dir.path()).is_err());
    assert!(!crate::mobile_is_initialized(
        b_dir.path().to_string_lossy().into()
    ));
    // Cancel ended that attempt, not the object: the next one runs.
    let quick = PairingOptions {
        find_timeout: Duration::from_secs(2),
        ..PAIR_OPTIONS
    };
    let retried = pending.join_iroh_with_options(
        "violin-garden-tiger-lamp".into(),
        quick,
        local(rendezvous.path()),
    );
    assert!(
        matches!(&retried, Err(MobileError::InvalidInput { message }) if message == "No device is showing that code."),
        "{retried:?}"
    );
}

/// Joins `pending` to `a`'s `personal` with a new code, returning the
/// inviter's outcome and the joiner's.
fn join_once(
    a: &MobileSession,
    pending: &MobilePendingJoin,
    rendezvous: &Path,
) -> (
    crate::Result<crate::MobileDeviceInfo>,
    crate::Result<crate::MobilePendingJoinInfo>,
) {
    let handle = a
        .start_iroh_add_with_options(Some("personal".into()), PAIR_OPTIONS)
        .unwrap();
    let code = handle.code();
    let added = std::thread::spawn(move || handle.wait_for_device());
    let joined = pending.join_iroh_with_options(code, PAIR_OPTIONS, local(rendezvous));
    (added.join().unwrap(), joined)
}

/// Cancel (iOS Back or Cancel) keeps the key: the inviter may already have
/// added it, so the retry finishes that admission and adds no one else.
#[test]
fn a_cancelled_join_keeps_its_key_for_the_retry() {
    let rendezvous = tempfile::tempdir().unwrap();
    let a_dir = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let a = test_session(a_dir.path(), "Alpha Mac");
    start_network(&a, rendezvous.path());
    a.create_vault("personal".into()).unwrap();
    let pending = MobilePendingJoin::new("Beta iPhone".into()).unwrap();

    let (added, joined) = join_once(&a, &pending, rendezvous.path());
    let added = added.unwrap();
    joined.unwrap();
    assert_eq!(a.list_vaults().unwrap()[0].members, 2);
    pending.cancel();
    assert!(!pending.has_arrived());

    let (again, joined) = join_once(&a, &pending, rendezvous.path());
    joined.unwrap();
    assert_eq!(again.unwrap().id, added.id, "the retry used the same key");
    assert_eq!(
        a.list_vaults().unwrap()[0].members,
        2,
        "the retry added no one"
    );
    let b = finish(&pending, b_dir.path()).unwrap();
    assert_eq!(b.device_id().unwrap(), added.id);
    a.stop_network();
}

/// Once the half-joined device is removed, the inviter refuses its key, and
/// the next attempt joins on a new one without a new `MobilePendingJoin`.
#[test]
fn a_removed_key_is_refused_once_and_the_retry_joins_on_a_new_key() {
    let rendezvous = tempfile::tempdir().unwrap();
    let a_dir = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let a = test_session(a_dir.path(), "Alpha Mac");
    start_network(&a, rendezvous.path());
    let vault_id = a.create_vault("personal".into()).unwrap().vault.id;
    let pending = MobilePendingJoin::new("Beta iPhone".into()).unwrap();

    let (ghost, joined) = join_once(&a, &pending, rendezvous.path());
    let ghost = ghost.unwrap();
    joined.unwrap();
    pending.cancel();
    a.remove_device(Some(vault_id.clone()), ghost.id.clone(), false, None)
        .unwrap();

    let (_, refused) = join_once(&a, &pending, rendezvous.path());
    assert!(
        matches!(&refused, Err(MobileError::Forbidden { message })
            if message.ends_with("that device was removed from personal and can't rejoin it")),
        "{refused:?}"
    );
    assert!(!pending.has_arrived());

    let (added, joined) = join_once(&a, &pending, rendezvous.path());
    joined.unwrap();
    let added = added.unwrap();
    assert_ne!(added.id, ghost.id, "the retry joined on a new key");
    let b = finish(&pending, b_dir.path()).unwrap();
    assert_eq!(b.device_id().unwrap(), added.id);
    a.stop_network();
}

#[test]
fn a_qr_invite_joins_before_set_up_and_stores_after_the_passphrase() {
    let (store, cfg) = mem_remote("pending-qr");
    let mac = Author::new(DeviceKeys::from_seed(&[0x71; 32]), NOW * 1000);
    let (mut mac_vault, _) = Vault::create(
        &RecoverySecret::from_bytes([0x72; 32]),
        &mac,
        "team",
        "Work Mac",
    )
    .unwrap();
    let vid = mac_vault.id().to_string();
    let invite = QrInvite::generate(
        mac_vault.id(),
        PairTransport::Remote {
            config: cfg.clone(),
        },
        NOW,
        INVITE_TTL_SECS,
    )
    .unwrap();
    let qr = invite.encode().unwrap().to_string();
    let offer = PairOffer {
        v: INVITE_VERSION,
        inviter: mac.id().to_string(),
        inviter_name: "Work Mac".into(),
        issued_unix: NOW,
        expires_unix: NOW + INVITE_TTL_SECS,
        vaults: vec![VaultOffer::from_vault(&mac_vault, true)],
    };
    crate::remote::run_async(publish_offer(&store, &invite, &offer)).unwrap();

    let pending = MobilePendingJoin::new("Sam's iPhone".into()).unwrap();
    let preview = pending.inspect_qr_invite(qr.clone(), NOW + 5).unwrap();
    assert_eq!(preview.vaults[0].name, "team");
    assert!(!preview.vaults[0].already_joined);

    let responder_store = store.clone();
    let responder_invite = invite.clone();
    let responder = std::thread::spawn(move || {
        crate::remote::run_async(async move {
            let join = loop {
                if let Some(j) = fetch_join(&responder_store, &responder_invite).await? {
                    break j;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            };
            let parsed = join.parse()?;
            let (_, consent) = parsed.vault_consents.into_iter().next().unwrap();
            mac_vault
                .transact(
                    |w| {
                        w.add(&mac, parsed.device_id, parsed.kem_pub, consent)?;
                        w.card(&mac, parsed.device_id, parsed.net_pub, &parsed.device_name)?;
                        Ok::<_, Error>(())
                    },
                    |_, _| Ok(()),
                )
                .unwrap();
            let welcome = PairWelcome {
                v: INVITE_VERSION,
                inviter: mac.id().to_string(),
                inviter_name: "Work Mac".into(),
                vaults: vec![VaultWelcome::from_vault(&mac_vault, None, Some(cfg))],
            };
            publish_welcome(&responder_store, &responder_invite, &welcome).await
        })
    });
    let info = pending
        .accept_qr_invite(qr, vec![vid.clone()], NOW + 10)
        .unwrap();
    responder.join().unwrap().unwrap();
    assert_eq!(info.vaults, vec!["team".to_owned()]);
    assert_eq!(info.inviter_name, "Work Mac");

    let dir = tempfile::tempdir().unwrap();
    let phone_dir = dir.path().join("phone");
    assert!(!phone_dir.exists());
    let phone = finish(&pending, &phone_dir).unwrap();
    let vaults = phone.list_vaults().unwrap();
    assert_eq!(vaults.len(), 1);
    assert_eq!(vaults[0].id, vid);
    assert_eq!(vaults[0].members, 2);
    assert!(vaults[0].has_remote);
}

#[test]
fn finishing_before_a_vault_arrives_touches_no_store() {
    let dir = tempfile::tempdir().unwrap();
    let existing = test_session(dir.path(), "Existing");
    let id = existing.device_id().unwrap();
    drop(existing);
    let pending = MobilePendingJoin::new("Beta".into()).unwrap();
    // Nothing arrived: refused before any store is touched.
    assert!(matches!(
        finish(&pending, dir.path()),
        Err(MobileError::InvalidInput { .. })
    ));
    let reopened =
        MobileSession::unlock_passphrase(dir.path().to_string_lossy().into(), PASS.into()).unwrap();
    assert_eq!(reopened.device_id().unwrap(), id);
}
