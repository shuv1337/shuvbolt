use super::*;
use deadbolt_core::{DataOp, ItemId, VaultId};
use deadbolt_proto::daemon::LoginRef;

const ORIGIN: &str = "https://auth.example.com";

async fn register(d: &Device, name: &str) -> String {
    let Body::PasskeyCreated(made) = d
        .browser(request(json!({
            "type": "passkey-create", "origin": ORIGIN, "rpId": "example.com",
            "challenge": "AAECAwQFBgcICQoLDA0ODw",
            "user": {"id": "dXNlcg", "name": name}, "userVerification": "preferred",
        })))
        .await
    else {
        panic!("registered");
    };
    made.passkey
}

#[tokio::test]
async fn only_supplied_live_same_vault_and_site_pairs_leave_the_worker() {
    let d = device(Files::memory()).device;
    create(&d).await;
    let Body::Save { login, .. } = d.browser(save(ORIGIN, "ada", "hunter22!x")).await else {
        panic!("saved");
    };
    let key = register(&d, "ada").await;
    let excluded = register(&d, "ada").await;
    let unlinked = register(&d, "bob").await;
    let parent: LoginRef = login.parse().unwrap();
    let wrong_vault = format!("{}:{}", "0".repeat(64), &key[65..]);
    let query = json!({
        "type": "menu-links", "origin": ORIGIN, "rpId": "example.com",
        "refs": [key, unlinked, wrong_vault, login, "bad", &key[65..]],
    });
    let pairs = ok(&d, query.clone()).await;
    assert_eq!(pairs, json!({(key.clone()): login}));
    assert!(pairs.get(&excluded).is_none(), "not in the allow list");

    let mut other = query.clone();
    other["rpId"] = json!("auth.example.com");
    assert_eq!(ok(&d, other).await, json!({}), "different valid RP");
    let mut foreign = query.clone();
    foreign["origin"] = json!("https://other.test");
    assert!(page(&d, foreign).await.is_err());

    let change_url = |url: &str| json!({"type":"item-set", "id":parent.item, "fields":[{"name":"url","kind":null,"value":url}]});
    ok(&d, change_url("https://other.test")).await;
    assert_eq!(ok(&d, query.clone()).await, json!({}));
    ok(&d, change_url(ORIGIN)).await;
    assert_eq!(ok(&d, query.clone()).await, pairs);

    // A remote tombstone leaves the reference on the key.
    let vault = VaultId::from_hex(&parent.vault).unwrap();
    let id = ItemId::from_hex(&parent.item).unwrap();
    d.session()
        .unwrap()
        .with(|s| {
            s.update(vault, |v, author| {
                Ok(v.write(author, vec![DataOp::delete(id)])?)
            })
        })
        .unwrap();
    assert_eq!(ok(&d, query.clone()).await, json!({}));
    ok(&d, json!({"type":"lock"})).await;
    assert!(page(&d, query).await.is_err());
}
