use super::*;
use crate::accounts::{AccountIndex, LINK, LoginMatch, linked_login, match_login};

fn text(value: &str) -> Field {
    Field::new(FieldType::Text, value)
}

#[test]
fn match_only_same_account_under_the_rp_in_one_vault() {
    let mut a = first();
    let (id, _) =
        a.v.create_item(&a.a, "login", None, login(" Sam ", "pw"))
            .unwrap();
    let mut item = a.v.item(&id).unwrap();
    for (rp, url, yes) in [
        ("example.com", "EXAMPLE.COM", true),
        ("example.com", "https://a.example.com.:8443/login", true),
        ("www.example.com", "example.com", false),
        ("a.example.com", "b.example.com", false),
        ("example.com", "evil-example.com", false),
        ("example.com", "example.com.evil.org", false),
        ("example.com", "*.example.com", false),
        ("github.io", "alice.github.io", false),
        ("alice.github.io", "bob.github.io", false),
        ("alice.github.io", "sub.alice.github.io", true),
        // The host is under the RP, but s3.amazonaws.com is a private suffix.
        ("amazonaws.com", "bucket.s3.amazonaws.com", false),
        ("co.uk", "shop.co.uk", false),
        ("127.0.0.1", "127.0.0.1", false),
        ("localhost", "localhost:3000", true),
        ("xn--bcher-kva.de", "bücher.de", true),
    ] {
        if rp == "amazonaws.com" {
            assert!(crate::site::valid_rp_id(rp).is_ok());
            assert!(crate::site::valid_domain(url));
        }
        item.fields
            .insert("url".into(), Field::new(FieldType::Url, url));
        let found = match_login(std::slice::from_ref(&item), rp, " sAM");
        assert_eq!(
            found,
            if yes {
                LoginMatch::Unique(id)
            } else {
                LoginMatch::None
            },
            "{rp} {url}"
        );
    }
    for (name, value) in [("url-2", "example.com"), ("url-3", "a.example.com")] {
        item.fields
            .insert(name.into(), Field::new(FieldType::Url, value));
    }
    let find = |items: &[crate::Item], username| match_login(items, "example.com", username);
    assert_eq!(find(std::slice::from_ref(&item), "other"), LoginMatch::None);
    let mut other = item.clone();
    other.id = ItemId::random();
    let mut ids = vec![id, other.id];
    ids.sort();
    assert_eq!(
        find(&[item.clone(), other.clone()], "sam"),
        LoginMatch::Ambiguous(ids)
    );
    other.deleted = true;
    assert_eq!(find(&[item.clone(), other], "sam"), LoginMatch::Unique(id));
    item.fields.insert("username".into(), text(" "));
    assert_eq!(find(&[item], "  "), LoginMatch::None);
}

fn key(a: &mut Peer, cred: &str) -> ItemId {
    a.v.create_item(
        &a.a,
        "passkey",
        None,
        [
            ("rp-id".into(), text("example.com")),
            ("credential-id".into(), text(cred)),
            ("user-handle".into(), text("abc")),
            (
                "private-key".into(),
                Field::new(FieldType::Secret, "private"),
            ),
        ],
    )
    .unwrap()
    .0
}

#[test]
fn unknown_field_round_trip_competing_links_and_restore() {
    let mut a = first();
    let (id, _) =
        a.v.create_item(&a.a, "login", None, login("me", "pw"))
            .unwrap();
    let (other, _) =
        a.v.create_item(&a.a, "login", None, login("another", "pw"))
            .unwrap();
    let first = key(&mut a, "one");
    let second = key(&mut a, "two");
    let mut b = pair(&mut a, 2);
    let link = |key, target: ItemId| DataOp::set(key, LINK, text(&target.to_string()));
    a.v.write(&a.a, vec![link(first, id)]).unwrap();
    b.v.write(&b.a, vec![link(second, id)]).unwrap();
    sync(&a, &mut b);
    sync(&b, &mut a);
    let children = |v: &Vault| {
        AccountIndex::new(&v.items())
            .children
            .get(&id)
            .map_or(0, Vec::len)
    };
    assert_eq!(children(&a.v), 2);
    // The unknown-field path used by a reader with no schema entry for LINK.
    let old = crate::Schema {
        kind: "passkey",
        fields: &[],
    };
    let stored = b.v.item(&first).unwrap();
    crate::item::check_field(&old, LINK, &stored.fields[LINK]).unwrap();
    for bad in [
        text("short"),
        text(&first.to_string()),
        text(&second.to_string()),
        text(&ItemId::random().to_string()),
        Field::new(FieldType::Secret, id.to_string()),
    ] {
        let mut items = a.v.items();
        items
            .iter_mut()
            .find(|i| i.id == first)
            .unwrap()
            .fields
            .insert(LINK.into(), bad);
        assert!(!AccountIndex::new(&items).parents.contains_key(&first));
    }
    b.v.write(
        &b.a,
        vec![
            DataOp::delete(id),
            DataOp::set(first, "sign-count", text("42")),
        ],
    )
    .unwrap();
    sync(&b, &mut a);
    assert_eq!(children(&a.v), 0);
    assert_eq!(linked_login(&a.v.item(&first).unwrap()), Some(id));
    a.v.write(&a.a, vec![DataOp::restore(id)]).unwrap();
    sync(&a, &mut b);
    assert_eq!(children(&b.v), 2);
    a.v.write(&a.a, vec![link(first, other)]).unwrap();
    b.v.write(&b.a, vec![DataOp::remove(first, LINK)]).unwrap();
    sync(&b, &mut a);
    sync(&a, &mut b);
    let mut frames: Vec<_> = a.v.frames().cloned().collect();
    frames.reverse();
    let reopened = Vault::open(a.a.keys(), frames).unwrap();
    assert_eq!(reopened.item(&first), b.v.item(&first));
    let item = reopened.item(&first).unwrap();
    assert_ne!(linked_login(&item), Some(id));
    assert_eq!(item.fields["sign-count"].value.as_str(), "42");
    assert_eq!(children(&reopened), 1);
}
