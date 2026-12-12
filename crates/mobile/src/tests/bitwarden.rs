//! Exercise the same preview, duplicate filtering and per-item writes as iOS.
use deadbolt_core::accounts::{LINK, linked_login};
use deadbolt_core::{Item, webauthn};
use serde_json::{Value, json};

use super::{field, test_session};
use crate::{MobileError, MobileSession, mobile_parse_import};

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
            Ok(()) => {}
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
        (vec![0, 5], 2, None)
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
