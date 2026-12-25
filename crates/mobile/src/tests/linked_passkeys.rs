//! One account is one row: grouped listings, links in both details, and
//! what deleting a login does to its passkeys.
use std::sync::Arc;

use deadbolt_core::accounts::LINK;
use deadbolt_core::webauthn;

use super::{field, test_session};
use crate::{MobileError, MobileItemDetail, MobileItemSummary, MobileSession, mobile_item_schemas};

struct Rig {
    session: Arc<MobileSession>,
    login: String,
    _dir: tempfile::TempDir,
}

impl Rig {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let session = test_session(dir.path(), "iPhone");
        session.create_vault("personal".into()).unwrap();
        let login = session
            .create_item(
                None,
                "login".into(),
                Some("Example".into()),
                vec![
                    field("username", "alex"),
                    field("password", "pw"),
                    field("url", "https://example.com"),
                ],
                false,
                vec!["web".into()],
            )
            .unwrap()
            .id;
        Self {
            session,
            login,
            _dir: dir,
        }
    }

    /// `credential` is the raw id, so tests choose where two of them part.
    fn passkey(&self, rp: &str, credential: &[u8], linked: bool) -> String {
        let mut private_key = field(
            "private-key",
            &webauthn::b64(&webauthn::generate().unwrap().private_key),
        );
        private_key.kind = Some("secret".into());
        let mut fields = vec![
            field("rp-id", rp),
            field("username", "alex"),
            field("credential-id", &webauthn::b64(credential)),
            field("user-handle", &webauthn::b64(b"handle")),
            field("created", "2026-12-01"),
            private_key,
        ];
        if linked {
            fields.push(field(LINK, &self.login));
        }
        self.session
            .create_item(None, "passkey".into(), None, fields, false, vec![])
            .unwrap()
            .id
    }

    fn list(&self, query: &[&str], kind: Option<&str>, deleted: bool) -> Vec<MobileItemSummary> {
        let query = query.iter().map(|w| (*w).to_owned()).collect();
        self.session
            .list_items(None, query, kind.map(str::to_owned), vec![], false, deleted)
            .unwrap()
    }

    fn get(&self, id: &str) -> MobileItemDetail {
        self.session.get_item(None, id.to_owned(), false).unwrap()
    }

    fn delete(&self, keys: &[&str]) -> Result<MobileItemSummary, MobileError> {
        let keys = keys.iter().map(|k| (*k).to_owned()).collect();
        self.session.delete_item(None, self.login.clone(), keys)
    }
}

fn ids(items: &[MobileItemSummary]) -> Vec<&str> {
    let mut ids: Vec<_> = items.iter().map(|i| i.id.as_str()).collect();
    ids.sort_unstable();
    ids
}

fn sorted(mut ids: Vec<&str>) -> Vec<&str> {
    ids.sort_unstable();
    ids
}

#[test]
fn a_linked_passkey_shows_only_under_its_login() {
    let rig = Rig::new();
    let linked = rig.passkey("auth.example.com", b"linked", true);
    let alone = rig.passkey("other.example", b"alone", false);

    let all = rig.list(&[], None, false);
    assert_eq!(ids(&all), sorted(vec![&rig.login, &alone]));
    let login = all.iter().find(|i| i.id == rig.login).unwrap();
    assert_eq!(login.passkeys.len(), 1);
    assert_eq!(login.passkeys[0].id, linked);
    assert!(
        all.iter()
            .find(|i| i.id == alone)
            .unwrap()
            .passkeys
            .is_empty()
    );

    // A word only the passkey has finds the login, with the passkey under it.
    let found = rig.list(&["auth.example.com"], None, false);
    assert_eq!(ids(&found), [rig.login.as_str()]);
    assert_eq!(found[0].passkeys.len(), 1);
    assert_eq!(
        ids(&rig.list(&["other.example"], None, false)),
        [alone.as_str()]
    );

    // The kind filter reaches each passkey, and other kinds never gain one.
    let passkeys = rig.list(&[], Some("passkey"), false);
    assert_eq!(ids(&passkeys), sorted(vec![&linked, &alone]));
    assert!(passkeys.iter().all(|i| i.passkeys.is_empty()));
    let logins = rig.list(&[], Some("login"), false);
    assert_eq!(ids(&logins), [rig.login.as_str()]);
    assert_eq!(logins[0].passkeys.len(), 1);
    assert!(rig.list(&[], Some("card"), false).is_empty());

    // Tags narrow accounts too.
    let tagged = rig
        .session
        .list_items(None, vec![], None, vec!["web".into()], false, false)
        .unwrap();
    assert_eq!(ids(&tagged), [rig.login.as_str()]);
}

#[test]
fn details_link_both_ways_and_never_expose_the_link_field() {
    let rig = Rig::new();
    // Credential ids whose first eight characters match need longer prefixes.
    let first = rig.passkey("example.com", b"same-prefix-1", true);
    let second = rig.passkey("example.com", b"same-prefix-2", true);
    let alone = rig.passkey("example.com", b"alone", false);

    let login = rig.get(&rig.login);
    assert_eq!(login.linked_login, None);
    let mut keys: Vec<_> = login.passkeys.iter().map(|k| k.id.as_str()).collect();
    keys.sort_unstable();
    assert_eq!(keys, sorted(vec![&first, &second]));
    for key in &login.passkeys {
        assert_eq!(key.rp_id, "example.com");
        assert_eq!(key.username.as_deref(), Some("alex"));
        assert_eq!(key.created.as_deref(), Some("2026-12-01"));
        assert!(key.id.starts_with(&key.short_id));
        assert!(!key.label.is_empty());
    }
    assert_ne!(
        login.passkeys[0].credential_short,
        login.passkeys[1].credential_short
    );

    let passkey = rig.get(&first);
    let parent = passkey.linked_login.as_ref().unwrap();
    assert_eq!(parent.id, rig.login);
    assert_eq!(parent.label, "Example");
    assert!(rig.login.starts_with(&parent.short_id));
    assert!(passkey.passkeys.is_empty());
    assert!(passkey.fields.iter().all(|f| f.name != LINK));
    assert_eq!(rig.get(&alone).linked_login, None);

    let schemas = mobile_item_schemas();
    let schema = schemas.iter().find(|s| s.kind == "passkey").unwrap();
    assert!(schema.fields.iter().all(|f| f.name != LINK));
}

#[test]
fn deleting_a_login_keeps_and_unlinks_its_passkeys_by_default() {
    let rig = Rig::new();
    let first = rig.passkey("example.com", b"first", true);
    let second = rig.passkey("example.com", b"second", true);
    assert_eq!(rig.delete(&[]).unwrap().id, rig.login);

    assert_eq!(
        ids(&rig.list(&[], None, false)),
        sorted(vec![&first, &second])
    );
    assert_eq!(ids(&rig.list(&[], None, true)), [rig.login.as_str()]);
    // Unlinked for good, not waiting for the login: restoring it regroups nothing.
    let restored = rig.session.restore_item(None, rig.login.clone()).unwrap();
    assert!(restored.passkeys.is_empty());
    assert_eq!(rig.get(&first).linked_login, None);
    assert_eq!(rig.list(&[], None, false).len(), 3);
}

#[test]
fn deleting_a_login_with_its_passkeys_takes_exactly_those() {
    let rig = Rig::new();
    let first = rig.passkey("example.com", b"first", true);
    let second = rig.passkey("example.com", b"second", true);
    let alone = rig.passkey("example.com", b"alone", false);
    rig.delete(&[&second, &first]).unwrap();

    assert_eq!(ids(&rig.list(&[], None, false)), [alone.as_str()]);
    // Recently Deleted lists each on its own, so each can be restored.
    let deleted = rig.list(&[], None, true);
    assert_eq!(ids(&deleted), sorted(vec![&rig.login, &first, &second]));
    assert!(deleted.iter().all(|i| i.passkeys.is_empty()));
    rig.session.restore_item(None, first.clone()).unwrap();
    assert_eq!(
        rig.get(&first).linked_login,
        None,
        "its login is still deleted"
    );
    let restored = rig.session.restore_item(None, rig.login.clone()).unwrap();
    assert_eq!(restored.passkeys.len(), 1);
    assert_eq!(restored.passkeys[0].id, first);
}

#[test]
fn consent_for_a_changed_set_of_passkeys_deletes_nothing() {
    let rig = Rig::new();
    let first = rig.passkey("example.com", b"first", true);
    let consented = [first.as_str()];

    let stale = |keys: &[&str]| {
        let before = rig.list(&[], Some("passkey"), false).len();
        let error = rig.delete(keys).unwrap_err();
        assert!(
            matches!(&error, MobileError::InvalidInput { message }
                if message == "linked passkeys changed; review them and try again"),
            "{error:?}"
        );
        assert_eq!(rig.get(&rig.login).id, rig.login);
        assert_eq!(rig.list(&[], Some("passkey"), false).len(), before);
        assert!(rig.list(&[], None, true).is_empty());
    };

    // One more linked since the dialog opened.
    let second = rig.passkey("example.com", b"second", true);
    stale(&consented);
    // One unlinked since: the ids it named no longer all belong to the login.
    rig.session
        .update_item(
            None,
            second.clone(),
            None,
            vec![],
            vec![LINK.into()],
            None,
            vec![],
            vec![],
        )
        .unwrap();
    stale(&[&first, &second]);
    stale(&[&second]);

    rig.delete(&consented).unwrap();
    assert_eq!(ids(&rig.list(&[], None, false)), [second.as_str()]);
}
