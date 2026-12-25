//! Exercise the same preview, duplicate filtering and per-item writes as iOS.
use deadbolt_core::accounts::{LINK, linked_login};
use deadbolt_core::{Item, webauthn};
use serde_json::{Value, json};

use super::{field, test_session};
use crate::{MobileError, MobileImportChange, MobileSession, mobile_parse_import};

fn key(id: &str) -> Value {
    let generated = webauthn::generate().unwrap();
    json!({
        "keyType": "public-key", "keyAlgorithm": "ECDSA", "keyCurve": "P-256",
        "credentialId": format!("b64.{id}"), "rpId": "example.com", "userHandle": "YWxleA",
        "userName": "alex", "keyValue": webauthn::b64(&generated.private_key)
    })
}

fn login(user: &str, keys: Value) -> Value {
    json!({"type": 1, "name": "Work", "login": {
        "username": user, "password": "pw", "uris": [{"uri": "https://example.com/login"}],
        "fido2Credentials": keys
    }})
}

fn import(
    session: &MobileSession,
    vault: &str,
    records: Value,
) -> (Vec<u32>, usize, Option<String>) {
    let export = json!({"items": records});
    let items = mobile_parse_import(serde_json::to_vec(&export).unwrap())
        .unwrap()
        .items;
    let mut preview = items.clone();
    for item in &mut preview {
        if let Some(pk) = &mut item.passkey {
            pk.private_key_pkcs8.clear();
        }
    }
    let plan = session.prepare_bitwarden(vault.into(), preview).unwrap();
    let duplicates = plan.duplicates();
    let mut rejected = 0;
    // One item per batch forces every parent and child into separate calls.
    for (i, item) in items.into_iter().enumerate() {
        if duplicates.contains(&(i as u32)) {
            continue;
        }
        match session.import_bitwarden_item(plan.clone(), i as u32, item) {
            Ok(_) => {}
            Err(MobileError::InvalidInput { message })
                if message == "invalid or duplicate passkey" =>
            {
                rejected += 1
            }
            Err(error) => panic!("unexpected import failure: {error:?}"),
        }
    }
    (duplicates, rejected, plan.warning())
}

fn find(session: &MobileSession, kind: &str, name: &str, value: &str) -> Item {
    let s = session.lock_inner().unwrap();
    let vault = s.engine.vault(&s.engine.resolve(None).unwrap());
    vault
        .iter_items_of_kind(kind)
        .find(|i| i.fields[name].value.as_str() == value)
        .unwrap()
}

#[test]
fn bitwarden_source_survives_batches_and_filtered_logins_without_guessing() {
    let dir = tempfile::tempdir().unwrap();
    let session = test_session(dir.path(), "iPhone");
    let vault = session.create_vault("personal".into()).unwrap().vault.id;
    let mut first = key("YQ");
    let second = key("Yg");
    let records = json!([
        login("alex", json!([])),
        // Adjacent AND matches the username and RP. Still a separate record.
        {"type": 1, "login": {"fido2Credentials": [key("Yw")]}},
        login("sam", json!([first, second])),
        login("sam", json!([key("ZA")]))
    ]);
    assert_eq!(import(&session, &vault, records), (vec![5], 0, None));
    let sam = find(&session, "login", "username", "sam").id;
    let alex = find(&session, "login", "username", "alex").id;
    let saved = |id| find(&session, "passkey", "credential-id", id);
    for credential in ["YQ", "Yg", "ZA"] {
        assert_eq!(linked_login(&saved(credential)), Some(sam));
    }
    assert!(!saved("Yw").fields.contains_key(LINK));

    // Keep a manual unlink and a manual move, including during counter backfill.
    for id in ["YQ", "Yg"] {
        session
            .update_item(
                None,
                saved(id).id.to_string(),
                None,
                vec![],
                vec![LINK.into()],
                None,
                vec![],
                vec![],
            )
            .unwrap();
    }
    session
        .update_item(
            None,
            saved("Yg").id.to_string(),
            None,
            vec![field(LINK, &alex.to_string())],
            vec![],
            None,
            vec![],
            vec![],
        )
        .unwrap();
    let mut keys = Vec::new();
    for count in [12, 20, 15] {
        first["counter"] = json!(count);
        keys.push(first.clone());
    }
    let mut collision = key("YQ");
    collision["counter"] = json!(99);
    keys.extend([collision, second, key("ZQ")]);
    let again = json!([login("sam", json!(keys))]);
    assert_eq!(
        import(&session, &vault, again.clone()),
        (vec![0, 5], 1, None)
    );
    assert_eq!(saved("YQ").fields["sign-count"].value.as_str(), "20");
    assert!(!saved("YQ").fields.contains_key(LINK));
    assert_eq!(linked_login(&saved("Yg")), Some(alex));
    assert_eq!(linked_login(&saved("ZQ")), Some(sam));
    assert_eq!(
        import(&session, &vault, again),
        (vec![0, 1, 2, 3, 5, 6], 1, None)
    );
    assert_eq!(saved("YQ").fields["sign-count"].value.as_str(), "20");
}

#[test]
fn bitwarden_ambiguous_saved_login_warns_only_for_new_keys() {
    let dir = tempfile::tempdir().unwrap();
    let session = test_session(dir.path(), "iPhone");
    let vault = session.create_vault("personal".into()).unwrap().vault.id;
    for name in ["First", "Second"] {
        session
            .create_item(
                None,
                "login".into(),
                Some(name.into()),
                vec![
                    field("username", "sam"),
                    field("password", "pw"),
                    field("url", "https://example.com"),
                ],
                false,
                vec![],
            )
            .unwrap();
    }
    let records = json!([login("sam", json!([key("YQ")]))]);
    assert_eq!(
        import(&session, &vault, records.clone()),
        (
            vec![0],
            0,
            Some(
                "1 passkey left unlinked because its Bitwarden login matches multiple saved logins"
                    .into()
            )
        )
    );
    assert!(
        !find(&session, "passkey", "credential-id", "YQ")
            .fields
            .contains_key(LINK)
    );
    assert_eq!(import(&session, &vault, records), (vec![0, 1], 0, None));
}

#[test]
fn valid_key_survives_a_failed_or_deleted_bitwarden_parent() {
    for deleted in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let session = test_session(dir.path(), "iPhone");
        let vault = session.create_vault("personal".into()).unwrap().vault.id;
        let mut record = login("sam", json!([key("YQ")]));
        if deleted {
            import(&session, &vault, json!([login("sam", json!([]))]));
        } else {
            record["login"]["uris"]
                .as_array_mut()
                .unwrap()
                .push(json!({"uri": "https://bad url.example"}));
        }
        let items = mobile_parse_import(serde_json::to_vec(&json!({"items":[record]})).unwrap())
            .unwrap()
            .items;
        let plan = session.prepare_bitwarden(vault, items.clone()).unwrap();
        if deleted {
            assert_eq!(plan.duplicates(), [0]);
            let id = find(&session, "login", "username", "sam").id;
            session.delete_item(None, id.to_string(), vec![]).unwrap();
        } else {
            assert!(
                session
                    .import_bitwarden_item(plan.clone(), 0, items[0].clone())
                    .is_err()
            );
        }
        assert_eq!(plan.warning(), None);
        session
            .import_bitwarden_item(plan.clone(), 1, items[1].clone())
            .unwrap();
        assert!(
            !find(&session, "passkey", "credential-id", "YQ")
                .fields
                .contains_key(LINK)
        );
        assert_eq!(
            plan.warning().as_deref(),
            Some(
                "1 passkey left unlinked because its Bitwarden login could not be saved or is no longer available"
            )
        );
    }
}

#[test]
fn bitwarden_counter_backfills_count_one_update_without_rejecting_lower_copies() {
    use MobileImportChange::{Duplicate, Updated};
    let dir = tempfile::tempdir().unwrap();
    let session = test_session(dir.path(), "iPhone");
    let vault = session.create_vault("personal".into()).unwrap().vault.id;
    let mut credential = key("YQ");
    let record = |keys: Value| json!({"type":1, "login":{"fido2Credentials":keys}});
    import(&session, &vault, json!([record(json!([credential]))]));
    let copies: Vec<_> = [12, 20, 15]
        .into_iter()
        .map(|count| {
            credential["counter"] = json!(count);
            credential.clone()
        })
        .collect();
    let export = json!({"items":[record(json!(copies))]});
    let items = mobile_parse_import(serde_json::to_vec(&export).unwrap())
        .unwrap()
        .items;
    let plan = session.prepare_bitwarden(vault, items.clone()).unwrap();
    assert!(plan.duplicates().is_empty());
    let changes: Vec<_> = (0..)
        .zip(items)
        .map(|(i, item)| {
            session
                .import_bitwarden_item(plan.clone(), i, item)
                .unwrap()
        })
        .collect();
    assert_eq!(changes, [Updated, Duplicate, Duplicate]);
    assert_eq!(
        find(&session, "passkey", "credential-id", "YQ").fields["sign-count"]
            .value
            .as_str(),
        "20"
    );
    assert_eq!(plan.warning(), None);
}

#[test]
fn rejected_optional_input_preserves_bitwarden_duplicate_and_ambiguity_detection() {
    let dir = tempfile::tempdir().unwrap();
    let session = test_session(dir.path(), "iPhone");
    let vault = session.create_vault("personal".into()).unwrap().vault.id;
    let mut record = login("sam", json!([key("YQ")]));
    record["login"]["uris"]
        .as_array_mut()
        .unwrap()
        .push(json!({"uri":"https://bad url"}));
    let mut items = mobile_parse_import(serde_json::to_vec(&json!({"items":[record]})).unwrap())
        .unwrap()
        .items;
    // Simulate an optional OTP accepted by the frontend but rejected by Rust.
    items[0].fields.push(field("otp", "not-a-code!"));
    for (index, name) in ["First", "Second"].into_iter().enumerate() {
        let parent = session
            .create_item(
                None,
                "login".into(),
                Some(name.into()),
                vec![
                    field("username", "sam"),
                    field("password", "pw"),
                    field("url", "https://example.com"),
                ],
                false,
                vec![],
            )
            .unwrap();
        let mut child = items[1].clone();
        child.passkey.as_mut().unwrap().credential_id = vec![index as u8];
        let plan = session
            .prepare_bitwarden(vault.clone(), items.clone())
            .unwrap();
        assert_eq!(plan.duplicates(), [0]);
        assert_eq!(
            session
                .import_bitwarden_item(plan.clone(), 1, child)
                .unwrap(),
            MobileImportChange::Created
        );
        let saved = find(
            &session,
            "passkey",
            "credential-id",
            &webauthn::b64(&[index as u8]),
        );
        if index == 0 {
            assert_eq!(linked_login(&saved).unwrap().to_string(), parent.id);
            assert_eq!(plan.warning(), None);
        } else {
            assert!(!saved.fields.contains_key(LINK));
            assert_eq!(
                plan.warning().as_deref(),
                Some(
                    "1 passkey left unlinked because its Bitwarden login matches multiple saved logins"
                )
            );
        }
    }
}

#[test]
fn rejected_otps_keep_passwordless_bitwarden_logins_and_their_passkeys_separate() {
    let dir = tempfile::tempdir().unwrap();
    let session = test_session(dir.path(), "iPhone");
    let vault = session.create_vault("personal".into()).unwrap().vault.id;
    let record = |id| {
        json!({"type": 1, "name": "Work", "login": {
            "username": "sam", "fido2Credentials": [key(id)]
        }})
    };
    let export = json!({"items": [record("YQ"), record("Yg")]});
    let mut items = mobile_parse_import(serde_json::to_vec(&export).unwrap())
        .unwrap()
        .items;

    // Swift accepts these as OTP fields. Rust rejects five-digit codes.
    let otps = [
        "otpauth://totp/Work:sam?secret=JBSWY3DPEHPK3PXP&digits=5",
        "otpauth://totp/Work:sam?secret=JBSWY3DPEHPK3PXQ&digits=5",
    ];
    for (pair, otp) in items.as_chunks_mut::<2>().0.iter_mut().zip(otps) {
        pair[0].fields.push(field("otp", otp));
    }
    let plan = session.prepare_bitwarden(vault, items.clone()).unwrap();
    assert!(plan.duplicates().is_empty());
    for (ordinal, mut item) in (0..).zip(items) {
        if item.kind == "login" {
            assert!(matches!(
                session.import_bitwarden_item(plan.clone(), ordinal, item.clone()),
                Err(MobileError::InvalidInput { .. })
            ));
            // Mirror ImportItem.relaxed() preserving the URI as a secret extra.
            let otp = item.fields.iter_mut().find(|f| f.name == "otp").unwrap();
            otp.name = "otp-2".into();
            otp.kind = Some("secret".into());
        }
        assert_eq!(
            session
                .import_bitwarden_item(plan.clone(), ordinal, item)
                .unwrap(),
            MobileImportChange::Created
        );
    }
    for (id, otp) in ["YQ", "Yg"].into_iter().zip(otps) {
        let parent = find(&session, "login", "otp-2", otp);
        let child = find(&session, "passkey", "credential-id", id);
        assert_eq!(linked_login(&child), Some(parent.id));
    }
    assert_eq!(plan.warning(), None);
}
