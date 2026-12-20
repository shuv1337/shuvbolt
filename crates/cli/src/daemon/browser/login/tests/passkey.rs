use std::sync::atomic::Ordering;

use super::super::tests::{agent, enrolled, next_card, next_login};
use super::*;
use crate::daemon::browser::tests::touch_id;
use crate::daemon::passkeys::tests::daemon::{conversation, unlocked};
use crate::protocol::{AskDecision, AskPrompt, FieldInput, PasskeyOptions, PasskeyPin, Tier};
use deadbolt_core::webauthn::{b64, unb64};

const PAGE: &str = "https://acme.test:8443";
const RP: &str = "acme.test";
const PURPOSE: &str = "the caller's unverified explanation";

fn create(d: &Daemon) -> passkeys::Created {
    d.with(|s| {
        let new = passkeys::check_create(
            s,
            PAGE,
            Some(RP),
            &b64(&[1; 32]),
            &b64(b"alex"),
            "alex",
            &[],
        )?;
        let made = passkeys::create_passkey(s, &new, false, 0)?;
        deadbolt_engine::items::set(
            s,
            Some(&made.passkey.vault),
            std::slice::from_ref(&made.passkey.item),
            vec![FieldInput {
                name: "sign-count".into(),
                kind: Some("text".into()),
                value: "41".into(),
            }],
            None,
            &[],
        )?;
        Ok(made)
    })
    .unwrap()
}

fn start(d: &Arc<Daemon>) -> tokio::task::JoinHandle<PasskeyStatus> {
    let d = d.clone();
    tokio::spawn(async move {
        let (conv, _closed) = conversation();
        let reply = d
            .browser_passkey(&agent(), &conv, PAGE.into(), None, None, PURPOSE.into())
            .await
            .unwrap();
        let Reply::BrowserPasskey { status } = reply else {
            panic!("expected terminal passkey status")
        };
        status
    })
}

fn candidate(credential_id: String, verify: Verify) -> PasskeyCandidate {
    PasskeyCandidate::One {
        pin: PasskeyPin {
            origin: PAGE.into(),
            rp_id: RP.into(),
            tab_id: 7,
            frame_id: 0,
            document_id: "document-seven".into(),
        },
        options: PasskeyOptions {
            challenge: Secret::new(b64(&[2; 32])),
            allow_credentials: vec![credential_id],
            user_verification: verify,
        },
        nonce: Secret::new("03".repeat(16)),
        context: PasskeyContext::Reauth,
        remaining_ms: 30_000,
    }
}

async fn offer(
    d: &Daemon,
    browser: &crate::daemon::watchers::Subscription<'_>,
    profile: &Secret,
    candidate: &PasskeyCandidate,
) -> Secret {
    let BrowserLogin::PasskeyProbe {
        request,
        origin,
        watcher,
        ..
    } = next_login(browser).await
    else {
        panic!("expected passkey probe");
    };
    assert_eq!(origin, PAGE);
    d.browser_login_report(
        Some(profile),
        &request,
        LoginReport::PasskeyCandidate {
            watcher: watcher.clone(),
            candidate: candidate.clone(),
        },
    )
    .unwrap();
    watcher
}

async fn answer(d: &Arc<Daemon>, prompt: &AskPrompt, decision: AskDecision) -> Result<Reply> {
    let mut app = agent();
    app.class = crate::protocol::CallerClass::App;
    let (conv, _closed) = conversation();
    d.ask_decide(
        &app,
        &conv,
        &prompt.id,
        decision,
        vec![prompt.candidates[0].target.clone()],
    )
    .await
}

async fn decide(d: &Arc<Daemon>, prompt: &AskPrompt, decision: AskDecision) {
    answer(d, prompt, decision).await.unwrap();
}

async fn grant(
    browser: &crate::daemon::watchers::Subscription<'_>,
    candidate: PasskeyCandidate,
    watcher: Secret,
) -> PasskeyRedeem {
    let BrowserLogin::PasskeyGo {
        request,
        pin,
        grant,
        selected,
        nonce,
    } = next_login(browser).await
    else {
        panic!("expected single-use grant");
    };
    let PasskeyCandidate::One { options, .. } = candidate else {
        panic!("expected one ceremony")
    };
    PasskeyRedeem {
        request,
        grant,
        watcher,
        pin: *pin,
        nonce,
        selected,
        options,
    }
}

fn counter(d: &Daemon, key: &LoginRef) -> String {
    d.with(|s| {
        Ok(passkeys::find(s, key, RP)?.1.fields["sign-count"]
            .value
            .as_str()
            .to_owned())
    })
    .unwrap()
}

#[tokio::test]
async fn browser_passkey_signs_once_and_audits_delivery_without_ceremony_data() {
    let fixture = unlocked().await;
    let d = &fixture.daemon;
    let made = create(d);
    let profile = enrolled(&fixture, 9).await;
    let touches = touch_id(&fixture);
    let previous = std::fs::read_to_string(&d.paths.config).unwrap();
    std::fs::write(
        &d.paths.config,
        format!(
            "{previous}\nauto_approve_vaults = [\"personal\"]\npasskey_verify_grace_secs = 45\n"
        ),
    )
    .unwrap();
    let vid = d
        .with(|s| {
            let vid = s.resolve(None)?;
            s.record_passkey_verification(vid, Duration::from_secs(45));
            Ok(vid)
        })
        .unwrap();
    let prior_grace = d.with(|s| Ok(s.passkey_verified_at[&vid])).unwrap();
    let browser = d
        .watchers
        .subscribe_browser(ProfileId::of(&profile).unwrap().0);
    let app = d.watchers.subscribe(true);
    for delivered in [true, false] {
        let run = start(d);
        let candidate = candidate(made.credential_id.clone(), Verify::Required);
        let watcher = offer(d, &browser, &profile, &candidate).await;
        let prompt = next_card(&app).await;
        let confirm = prompt.confirm.as_ref().unwrap();
        assert_eq!(prompt.destination, PAGE);
        assert!(prompt.service.contains("profile"));
        assert_eq!(confirm.saved_host.as_deref(), Some(RP));
        assert_eq!(confirm.title, "Re-authenticate with a passkey");
        assert_eq!(
            confirm.note,
            "This may authorize a sensitive action in an existing session."
        );
        assert_eq!(confirm.allow, "Use passkey once");
        assert_eq!(prompt.purpose, PURPOSE);
        assert!(prompt.expires_secs <= 30);
        decide(d, &prompt, AskDecision::AllowOnce).await;
        let redeem = grant(&browser, candidate, watcher.clone()).await;
        let (conv, _closed) = conversation();
        let Reply::PasskeyAssertion {
            authenticator_data,
            verified,
            ..
        } = d
            .browser_passkey_redeem(&conv, Some(&profile), &redeem)
            .unwrap()
        else {
            panic!("expected an assertion")
        };
        assert!(verified);
        let auth = unb64(&authenticator_data).unwrap();
        assert_eq!(auth[32] & 0b100, 0b100);
        assert_eq!(
            u32::from_be_bytes(auth[33..37].try_into().unwrap()),
            if delivered { 42 } else { 43 }
        );
        assert!(
            d.browser_passkey_redeem(&conv, Some(&profile), &redeem)
                .is_err()
        );
        if delivered {
            d.browser_login_report(
                Some(&profile),
                &redeem.request,
                LoginReport::PasskeyResult {
                    watcher,
                    state: PasskeyState::Asserted,
                },
            )
            .unwrap();
        } else {
            // A port disappearing before acknowledgement is not a refusal
            // to sign and must not let another attempt increment the counter.
            d.passkey_flights
                .browser_gone(browser.browser().unwrap().conn);
        }
        let status = run.await.unwrap();
        assert_eq!(
            status.reason,
            (!delivered).then_some(Refusal::DeliveryUnknown)
        );
        assert_eq!(
            status.state,
            if delivered {
                PasskeyState::Asserted
            } else {
                PasskeyState::Refused
            }
        );
        let Reply::Activity { entries } = d.activity_list(None, None, None).unwrap() else {
            panic!("expected Activity")
        };
        let entry = entries
            .into_iter()
            .find(|e| e.fields.contains(&format!("request={}", status.request)))
            .unwrap();
        assert_eq!(entry.tier, Tier::Use);
        assert_eq!(entry.items[0].title, PAGE);
        assert_eq!(entry.items[0].id.as_ref(), Some(&made.passkey.item));
        assert!(entry.fields.contains(&"context=reauth".into()));
        assert!(entry.fields.contains(&"decision=allowed_once".into()));
        let entry = serde_json::to_string(&entry).unwrap();
        for excluded in [
            PURPOSE,
            redeem.grant.expose(),
            redeem.watcher.expose(),
            redeem.nonce.expose(),
            redeem.options.challenge.expose(),
            &authenticator_data,
        ] {
            assert!(
                !entry.contains(excluded),
                "activity contained ceremony data"
            );
        }
        assert!(matches!(
            next_login(&browser).await,
            BrowserLogin::Cancel { .. }
        ));
    }
    assert_eq!(touches.load(Ordering::SeqCst), 2);
    assert_eq!(
        d.with(|s| Ok(s.passkey_verified_at[&vid])).unwrap(),
        prior_grace
    );
    assert_eq!(counter(d, &made.passkey), "43");
}

#[tokio::test]
async fn browser_passkey_mismatches_burn_the_grant_before_signing() {
    let fixture = unlocked().await;
    let d = &fixture.daemon;
    let made = create(d);
    let profile = enrolled(&fixture, 11).await;
    let wrong_profile = enrolled(&fixture, 12).await;
    let browser = d
        .watchers
        .subscribe_browser(ProfileId::of(&profile).unwrap().0);
    let app = d.watchers.subscribe(true);
    for field in [
        "request",
        "origin",
        "rp",
        "tab",
        "frame",
        "document",
        "nonce",
        "challenge",
        "ref",
        "watcher",
        "profile",
        "allow-list",
        "uv",
        "grant",
        "ttl",
        "epoch",
        "lock",
    ] {
        let run = start(d);
        let candidate = candidate(made.credential_id.clone(), Verify::Preferred);
        let watcher = offer(d, &browser, &profile, &candidate).await;
        decide(d, &next_card(&app).await, AskDecision::AllowOnce).await;
        let exact = grant(&browser, candidate, watcher.clone()).await;
        let mut wrong = exact.clone();
        let flight = d.passkey_flights.get(&exact.request).unwrap();
        match field {
            "request" => wrong.request = "f8".repeat(16),
            "origin" => wrong.pin.origin = "https://acme.test".into(),
            "rp" => wrong.pin.rp_id = "other.test".into(),
            "tab" => wrong.pin.tab_id += 1,
            "frame" => wrong.pin.frame_id += 1,
            "document" => wrong.pin.document_id.push('x'),
            "nonce" => wrong.nonce = Secret::new("04".repeat(16)),
            "challenge" => wrong.options.challenge = Secret::new(b64(&[3; 32])),
            "ref" => wrong.selected.push('x'),
            "watcher" => wrong.watcher = Secret::new("05".repeat(16)),
            "profile" => {}
            "allow-list" => wrong.options.allow_credentials.clear(),
            "uv" => wrong.options.user_verification = Verify::Required,
            "grant" => wrong.grant = Secret::new("06".repeat(16)),
            "ttl" => lock(&flight.state).grant.as_mut().unwrap().until = Instant::now(),
            "epoch" => d
                .with(|s| {
                    s.epoch += 1;
                    Ok(())
                })
                .unwrap(),
            "lock" => {
                d.passkey_flights.on_lock();
                assert!(lock(&flight.state).grant.is_none());
            }
            _ => panic!("missing mismatch"),
        }
        let (conv, _closed) = conversation();
        let from = if field == "profile" {
            &wrong_profile
        } else {
            &profile
        };
        assert!(
            d.browser_passkey_redeem(&conv, Some(from), &wrong).is_err(),
            "{field}"
        );
        assert!(
            d.browser_passkey_redeem(&conv, Some(&profile), &exact)
                .is_err(),
            "{field} must burn the grant"
        );
        assert_eq!(counter(d, &made.passkey), "41");
        let status = tokio::time::timeout(Duration::from_secs(1), run)
            .await
            .expect("burning a grant must end the flight before its TTL")
            .unwrap();
        assert_eq!(
            status.reason,
            Some(if field == "lock" {
                Refusal::Locked
            } else {
                Refusal::Cancelled
            })
        );
        assert!(matches!(
            next_login(&browser).await,
            BrowserLogin::Cancel { .. }
        ));
    }
}

#[tokio::test]
async fn browser_passkey_refuses_session_leases_denial_cooldown_and_unavailable_uv() {
    let fixture = unlocked().await;
    let d = &fixture.daemon;
    let made = create(d);
    let profile = enrolled(&fixture, 13).await;
    crate::config::set_touch_id(&d.paths.config, false, false).unwrap();
    let browser = d
        .watchers
        .subscribe_browser(ProfileId::of(&profile).unwrap().0);
    let app = d.watchers.subscribe(true);

    let run = start(d);
    offer(
        d,
        &browser,
        &profile,
        &candidate(made.credential_id.clone(), Verify::Required),
    )
    .await;
    assert_eq!(
        run.await.unwrap().reason,
        Some(Refusal::VerificationRequired)
    );
    assert!(matches!(
        next_login(&browser).await,
        BrowserLogin::Cancel { .. }
    ));
    let run = start(d);
    offer(
        d,
        &browser,
        &profile,
        &candidate(made.credential_id.clone(), Verify::Preferred),
    )
    .await;
    let prompt = next_card(&app).await;
    assert!(answer(d, &prompt, AskDecision::AllowSession).await.is_err());
    decide(d, &prompt, AskDecision::Deny).await;
    assert_eq!(run.await.unwrap().reason, Some(Refusal::Denied));
    assert!(matches!(
        next_login(&browser).await,
        BrowserLogin::Cancel { .. }
    ));
    assert_eq!(start(d).await.unwrap().reason, Some(Refusal::Denied));
    assert_eq!(counter(d, &made.passkey), "41");
}

#[tokio::test]
async fn browser_passkey_discovery_requires_one_answer_across_all_profiles() {
    let fixture = unlocked().await;
    let d = &fixture.daemon;
    let made = create(d);
    let profile = enrolled(&fixture, 17).await;
    let other = enrolled(&fixture, 18).await;
    let one = d
        .watchers
        .subscribe_browser(ProfileId::of(&profile).unwrap().0);
    let two = d
        .watchers
        .subscribe_browser(ProfileId::of(&other).unwrap().0);
    let candidate = candidate(made.credential_id.clone(), Verify::Preferred);

    let run = start(d);
    offer(d, &one, &profile, &candidate).await;
    offer(d, &two, &other, &candidate).await;
    assert_eq!(run.await.unwrap().reason, Some(Refusal::AmbiguousTab));
    assert!(matches!(
        next_login(&one).await,
        BrowserLogin::Cancel { .. }
    ));
    assert!(matches!(
        next_login(&two).await,
        BrowserLogin::Cancel { .. }
    ));

    let app = d.watchers.subscribe(true);
    let run = start(d);
    let watcher = offer(d, &one, &profile, &candidate).await;
    offer(d, &two, &other, &PasskeyCandidate::None).await;
    assert!(matches!(
        next_login(&two).await,
        BrowserLogin::Cancel { .. }
    ));
    let prompt = next_card(&app).await;
    let mut desktop = agent();
    desktop.class = crate::protocol::CallerClass::App;
    let request = prompt.confirm.as_ref().unwrap().open_tab.as_ref().unwrap();
    d.browser_fill_focus(&desktop, request).unwrap();
    assert!(matches!(
        next_login(&one).await,
        BrowserLogin::Focus { tab: 7, .. }
    ));
    d.browser_login_report(
        Some(&profile),
        request,
        LoginReport::PasskeyResult {
            watcher,
            state: PasskeyState::Refused,
        },
    )
    .unwrap();
    assert_eq!(run.await.unwrap().reason, Some(Refusal::Cancelled));
    assert_eq!(counter(d, &made.passkey), "41");
}

#[cfg(unix)]
#[tokio::test]
async fn mcp_passkey_cancel_and_stdin_eof_withdraw_pending_approval() {
    use crate::protocol::Change;
    use serde_json::{Value, json};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    let fixture = unlocked().await;
    let d = &fixture.daemon;
    let made = create(d);
    let profile = enrolled(&fixture, 32).await;
    let browser = d
        .watchers
        .subscribe_browser(ProfileId::of(&profile).unwrap().0);
    let app = d.watchers.subscribe(true);
    let listener = UnixListener::bind(&d.paths.socket).unwrap();
    let step = Duration::from_secs(3);
    for disconnect in [false, true] {
        let (client, server) = tokio::io::duplex(8192);
        let (r, mut w) = tokio::io::split(client);
        let (input, output) = tokio::io::split(server);
        let paths = d.paths.clone();
        let mcp = tokio::spawn(async move {
            crate::mcp::serve(&paths, BufReader::new(input), output)
                .await
                .unwrap();
        });
        let request = json!({
            "jsonrpc": "2.0", "method": "tools/call", "id": 7,
            "params": {"name":"deadbolt_browser_passkey", "arguments":{"origin":PAGE, "purpose":PURPOSE}}
        });
        w.write_all(format!("{request}\n").as_bytes())
            .await
            .unwrap();
        let (server, _) = tokio::time::timeout(step, listener.accept())
            .await
            .unwrap()
            .unwrap();
        let handled = tokio::spawn(d.clone().handle(server, crate::protocol::MAX_LINE));
        offer(
            d,
            &browser,
            &profile,
            &candidate(made.credential_id.clone(), Verify::Preferred),
        )
        .await;
        let prompt = next_card(&app).await;
        if disconnect {
            w.shutdown().await.unwrap();
        } else {
            w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\"}\n")
                .await
                .unwrap();
            for id in [8, 7] {
                let cancel = json!({
                    "jsonrpc": "2.0", "method":"notifications/cancelled", "params":{"requestId":id}
                });
                w.write_all(format!("{cancel}\n").as_bytes()).await.unwrap();
                if id == 8 {
                    assert!(
                        tokio::time::timeout(Duration::from_millis(100), app.next())
                            .await
                            .is_err()
                    );
                }
            }
        }
        let changes = tokio::time::timeout(step, app.next()).await.unwrap();
        assert!(
            changes
                .iter()
                .any(|c| matches!(c, Change::AskGone { id } if id == &prompt.id))
        );
        assert!(matches!(
            next_login(&browser).await,
            BrowserLogin::Cancel { .. }
        ));
        drop(tokio::time::timeout(step, handled).await.unwrap().unwrap());
        if !disconnect {
            let mut lines = BufReader::new(r).lines();
            let reply = tokio::time::timeout(step, lines.next_line())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(serde_json::from_str::<Value>(&reply).unwrap()["id"], 9);
            w.shutdown().await.unwrap();
        }
        tokio::time::timeout(step, mcp).await.unwrap().unwrap();
        assert_eq!(counter(d, &made.passkey), "41");
    }
}

#[cfg(unix)]
async fn paired_passkey() -> (
    crate::daemon::passkeys::tests::daemon::Fixture,
    passkeys::Created,
    Arc<Daemon>,
    tempfile::TempDir,
) {
    let fixture = unlocked().await;
    let d = &fixture.daemon;
    // Use the production transport gate and the vault's D_net key for P2P.
    d.lock().await;
    d.unlock(zeroize::Zeroizing::new("test".into()), None)
        .await
        .unwrap();
    let made = create(d);
    let remote_dir = tempfile::tempdir().unwrap();
    let remote = Daemon::new(
        crate::daemon::tests::test_paths(remote_dir.path()),
        true,
        crate::disk::KdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        },
    );
    remote
        .setup(
            zeroize::Zeroizing::new("remote password".into()),
            "Test Mac".into(),
        )
        .await
        .unwrap();
    let vault = d.with(|s| s.resolve(None)).unwrap();
    ask::admit_test_peer(d, &remote, vault);
    (fixture, made, remote, remote_dir)
}

#[cfg(unix)]
#[tokio::test]
async fn headless_required_uv_uses_the_remote_desktop_and_remote_deny_cools_down() {
    let (fixture, made, remote, _remote_dir) = paired_passkey().await;
    let d = &fixture.daemon;
    let profile = enrolled(&fixture, 19).await;
    crate::config::set_touch_id(&d.paths.config, false, false).unwrap();
    assert!(!d.can_verify());
    let touches = ask::enable_mock_touch_id_with_key(&remote).0;
    let local_app = d.watchers.subscribe(true);
    let app = remote.watchers.subscribe(true);
    let browser = d
        .watchers
        .subscribe_browser(ProfileId::of(&profile).unwrap().0);

    let mut pending = candidate(made.credential_id.clone(), Verify::Required);
    if let PasskeyCandidate::One { remaining_ms, .. } = &mut pending {
        *remaining_ms = 149_000;
    }
    let run = start(d);
    let watcher = offer(d, &browser, &profile, &pending).await;
    let prompt = next_card(&app).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(100), next_card(&local_app))
            .await
            .is_err()
    );
    assert!(prompt.remote);
    assert!(prompt.expires_secs > 60 && prompt.expires_secs <= 149);
    assert_eq!(prompt.destination, PAGE);
    assert_eq!(
        prompt.confirm.as_ref().unwrap().saved_host.as_deref(),
        Some(RP)
    );
    assert!(
        answer(&remote, &prompt, AskDecision::AllowSession)
            .await
            .is_err()
    );
    let mut tampered = prompt.clone();
    tampered.candidates[0].target.item_id = "00".repeat(16);
    assert!(
        answer(&remote, &tampered, AskDecision::AllowOnce)
            .await
            .is_err()
    );
    assert_eq!(touches.load(Ordering::SeqCst), 0);
    decide(&remote, &prompt, AskDecision::AllowOnce).await;
    assert_eq!(touches.load(Ordering::SeqCst), 1);

    let redeem = grant(&browser, pending.clone(), watcher.clone()).await;
    let (conv, _closed) = conversation();
    let Reply::PasskeyAssertion {
        verified,
        authenticator_data,
        ..
    } = d
        .browser_passkey_redeem(&conv, Some(&profile), &redeem)
        .unwrap()
    else {
        panic!("expected a remotely verified assertion");
    };
    assert!(verified);
    assert_ne!(unb64(&authenticator_data).unwrap()[32] & 4, 0);
    assert!(
        d.browser_passkey_redeem(&conv, Some(&profile), &redeem)
            .is_err()
    );
    d.browser_login_report(
        Some(&profile),
        &redeem.request,
        LoginReport::PasskeyResult {
            watcher,
            state: PasskeyState::Asserted,
        },
    )
    .unwrap();
    assert_eq!(run.await.unwrap().state, PasskeyState::Asserted);

    // Drain the browser cleanup for the completed ceremony.
    assert!(matches!(
        next_login(&browser).await,
        BrowserLogin::Cancel { .. }
    ));
    let run = start(d);
    offer(d, &browser, &profile, &pending).await;
    let prompt = next_card(&app).await;
    decide(&remote, &prompt, AskDecision::Deny).await;
    assert_eq!(run.await.unwrap().reason, Some(Refusal::Denied));
    assert_eq!(start(d).await.unwrap().reason, Some(Refusal::Denied));
    assert_eq!(touches.load(Ordering::SeqCst), 1);
    assert_eq!(counter(d, &made.passkey), "42");
}

#[cfg(unix)]
#[tokio::test]
async fn local_answer_withdraws_the_desktop_passkey_card() {
    let (fixture, made, remote, _remote_dir) = paired_passkey().await;
    let d = &fixture.daemon;
    let profile = enrolled(&fixture, 20).await;

    let local_app = d.watchers.subscribe(true);
    let remote_app = remote.watchers.subscribe(true);
    let browser = d
        .watchers
        .subscribe_browser(ProfileId::of(&profile).unwrap().0);
    let run = start(d);
    offer(
        d,
        &browser,
        &profile,
        &candidate(made.credential_id, Verify::Required),
    )
    .await;
    let local_card = next_card(&local_app).await;
    let remote_card = next_card(&remote_app).await;
    decide(d, &local_card, AskDecision::Deny).await;
    assert_eq!(run.await.unwrap().reason, Some(Refusal::Denied));

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if remote_app.next().await.into_iter().any(|change| {
                matches!(change, crate::protocol::Change::AskGone { id } if id == remote_card.id)
            }) {
                break;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(counter(d, &made.passkey), "41");
}

/// A Linux logind `Lock` request ends a pending browser passkey flight as
/// `locked`, like a macOS or Windows screen lock, even with
/// `lock_on_screen_lock = false` keeping the vault open, and refuses new ones
/// until there is unlock evidence: no timer lets them through.
#[tokio::test]
async fn logind_screen_lock_cancels_a_pending_browser_passkey() {
    use crate::daemon::system::logind::{Input, Tracker};

    let fixture = unlocked().await;
    let d = &fixture.daemon;
    let made = create(d);
    let profile = enrolled(&fixture, 14).await;
    let previous = std::fs::read_to_string(&d.paths.config).unwrap();
    std::fs::write(
        &d.paths.config,
        format!("{previous}\nlock_on_screen_lock = false\n"),
    )
    .unwrap();
    let browser = d
        .watchers
        .subscribe_browser(ProfileId::of(&profile).unwrap().0);
    let app = d.watchers.subscribe(true);
    let run = start(d);
    offer(
        d,
        &browser,
        &profile,
        &candidate(made.credential_id.clone(), Verify::Preferred),
    )
    .await;
    next_card(&app).await;

    let mut tracker = Tracker::default();
    let (tx, rx) = tokio::sync::mpsc::channel(2);
    for input in [Input::Snapshot(false), Input::LockRequested] {
        if let Some(event) = tracker.step(input) {
            tx.try_send(event).unwrap();
        }
    }
    drop(tx);
    d.clone().follow_system(rx).await;

    let status = tokio::time::timeout(Duration::from_secs(1), run)
        .await
        .expect("a screen lock ends the flight before its TTL")
        .unwrap();
    assert_eq!(status.reason, Some(Refusal::Locked));
    assert!(matches!(
        next_login(&browser).await,
        BrowserLogin::Cancel { .. }
    ));
    assert!(d.is_screen_locked());
    assert!(
        d.with(|s| Ok(s.epoch)).is_ok(),
        "lock_on_screen_lock = false keeps the vault open"
    );

    // The locker never confirms nor reports an unlock: well past any grace,
    // a fresh request is still refused rather than failing open.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(60)).await;
    tokio::time::resume();
    let fresh = tokio::time::timeout(Duration::from_secs(1), start(d))
        .await
        .expect("refused at once")
        .unwrap();
    assert_eq!(fresh.reason, Some(Refusal::Locked));
    assert!(d.is_screen_locked());

    // Checking the passphrase ends the unconfirmed lock, and requests flow.
    d.unlock(zeroize::Zeroizing::new("test".into()), None)
        .await
        .unwrap();
    assert!(!d.is_screen_locked());
    let run = start(d);
    offer(
        d,
        &browser,
        &profile,
        &candidate(made.credential_id.clone(), Verify::Preferred),
    )
    .await;
    next_card(&app).await;
    d.passkey_flights.on_lock();
    assert_eq!(run.await.unwrap().reason, Some(Refusal::Locked));
}
