use super::*;
use crate::items::accounts::{auto_link, list};
use crate::passkeys::{check_create, create_passkey};
use deadbolt_core::accounts::LINK;
use deadbolt_core::webauthn::b64;
use deadbolt_proto::daemon::accounts::LinkDecision;

fn login(s: &mut Engine, vault: Option<&str>) -> String {
    create(
        s,
        vault,
        "login",
        None,
        vec![
            input("username", "Alex"),
            input("url", "auth.example.com"),
            input("password", "never-return-this"),
        ],
    )
    .unwrap()
    .id
}

fn register(s: &mut Engine) -> String {
    let request = check_create(
        s,
        "https://example.com",
        None,
        &b64(&[1; 32]),
        &b64(b"handle"),
        " alex ",
        &[],
    )
    .unwrap();
    create_passkey(s, &request, false, 1_798_000_000)
        .unwrap()
        .passkey
        .item
}

#[test]
fn registration_matches_only_one_login_in_the_destination_vault() {
    let mut s = loaded();
    let id = s.resolve(None).unwrap();
    s.create_vault("work").unwrap();
    let foreign = login(&mut s, Some("work"));
    let first = register(&mut s);
    let invalid = |s: &mut Engine, target| {
        set(
            s,
            None,
            &words(&first),
            vec![input(LINK, target)],
            None,
            &[],
        )
    };
    assert!(invalid(&mut s, &foreign).is_err());
    assert!(invalid(&mut s, &first).is_err());
    let parent = login(&mut s, None);
    let frames = s.vault(&id).frames().count();
    let unique = register(&mut s);
    assert_eq!(s.vault(&id).frames().count(), frames + 1);
    let another = login(&mut s, None);
    let ambiguous = register(&mut s);
    let key = |key_id: &str| find_live(s.vault(&id), &words(key_id)).unwrap();
    assert!(!key(&first).fields.contains_key(LINK));
    assert_eq!(key(&unique).fields[LINK].value.as_str(), parent);
    assert!(key(&unique).fields.contains_key("unconfirmed"));
    assert!(!key(&ambiguous).fields.contains_key(LINK));
    let (decisions, changed) = auto_link(&mut s, None, true).unwrap();
    assert!(!changed);
    assert_eq!(
        decisions
            .iter()
            .filter(|d| matches!(&d.decision,LinkDecision::Ambiguous(ids) if ids.len()==2))
            .count(),
        2
    );
    remove(&mut s, None, &words(&another)).unwrap();
    assert!(invalid(&mut s, &another).is_err());
}

#[test]
fn dry_run_and_repeated_apply_are_read_only_and_delete_is_atomic() {
    let mut s = loaded();
    let vault = s.resolve(None).unwrap();
    let a = register(&mut s);
    let b = register(&mut s);
    let parent = login(&mut s, None);
    let id = find_live(s.vault(&vault), &words(&parent)).unwrap().id;
    let frames = |s: &Engine| s.vault(&vault).frames().count();
    let before = frames(&s);
    assert!(!auto_link(&mut s, None, false).unwrap().1);
    assert_eq!(frames(&s), before);
    assert!(auto_link(&mut s, None, true).unwrap().1);
    assert!(!auto_link(&mut s, None, true).unwrap().1);
    set(
        &mut s,
        None,
        &words(&a),
        vec![input(LINK, &parent)],
        None,
        &[],
    )
    .unwrap();
    assert_eq!(frames(&s), before + 1);
    let group = list(&s, None, &[], &[], false).unwrap();
    assert_eq!(group.heads.len(), 1);
    assert!(group.heads[0].fields.is_empty());
    let keys = &group.children[&parent];
    assert_eq!(keys.len(), 2);
    assert!(keys.iter().all(|k| k.item.fields.is_empty()));
    assert!(remove_id(&mut s, vault, id, &words(&a)).is_err());
    assert!(remove_id(&mut s, vault, id, &[a.clone(), a.clone()]).is_err());
    assert_eq!(frames(&s), before + 1);
    remove_id(&mut s, vault, id, &[a.clone(), b.clone()]).unwrap();
    assert_eq!(frames(&s), before + 2);
    assert_eq!(count(&s), 0);
    for item in [&a, &b, &parent] {
        restore(&mut s, None, &words(item)).unwrap();
    }
    assert_eq!(
        list(&s, None, &[], &[], false).unwrap().children[&parent].len(),
        2
    );
    let before = frames(&s);
    remove(&mut s, None, &words(&parent)).unwrap();
    unset(&mut s, None, &words(&a), LINK).unwrap();
    assert_eq!(frames(&s), before + 1);
    restore(&mut s, None, &words(&parent)).unwrap();
    assert_eq!(list(&s, None, &[], &[], false).unwrap().heads.len(), 3);
}
