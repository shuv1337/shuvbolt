//! `deadbolt mobile export`: the vault, sealed to a phone's key, opens on
//! that phone with the viewer and nowhere else.

use deadbolt_core::v2::KemSecret;
use deadbolt_pack::{Blocks, MemBlocks};
use deadbolt_viewer::{PackViewer, open_export, phone_key_fingerprint, phone_key_text};

use super::*;

#[test]
fn an_export_opens_only_on_the_phone_it_was_sealed_to() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    new(
        &a,
        &[
            "login",
            "username=sam",
            "url=github.com",
            "password=hunter2",
            "otp=JBSWY3DPEHPK3PXP",
        ],
    );
    new(&a, &["note", "notes=not for the phone"]);

    let phone = KemSecret::from_bytes(&[7; 32]);
    let key = phone_key_text(&phone.public_key());
    let err = a.fail(&["mobile", "export", "--to", &key[..key.len() - 1]]);
    assert!(err.contains("phone key"), "{err}");

    let path = a.path("personal.dbmobile");
    let out = a.run(&[
        "mobile",
        "export",
        "--to",
        &key,
        "-o",
        path.to_str().unwrap(),
        "--json",
    ]);
    let reply: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(
        reply["fingerprint"],
        phone_key_fingerprint(&phone.public_key())
    );
    let err = a.fail(&[
        "mobile",
        "export",
        "--to",
        &key,
        "-o",
        path.to_str().unwrap(),
    ]);
    assert!(err.contains("exists"), "never replaces a file: {err}");

    let bytes = std::fs::read(&path).unwrap();
    assert!(open_export(&KemSecret::from_bytes(&[8; 32]), &bytes).is_err());
    let opened = open_export(&phone, &bytes).unwrap();
    assert_eq!(Some(opened.header.generation), reply["generation"].as_u64());
    assert_eq!(
        Some(opened.bundle.expires_unix),
        reply["expires_unix"].as_u64()
    );
    let blocks = MemBlocks::new();
    let name = format!("gen-{}.pack", opened.header.generation);
    blocks.create_new(&name, opened.pack).unwrap();
    let now = opened.bundle.expires_unix - 60;
    let viewer = PackViewer::open(&blocks, &opened.bundle, now).unwrap();
    let hits = viewer.list().unwrap();
    assert_eq!(hits.len(), 1, "logins and passkeys only: {hits:?}");
    assert_eq!(hits[0].username.as_deref(), Some("sam"));
    assert!(hits[0].has_totp);
    let secret = viewer.fill_secret(&hits[0].item_id).unwrap();
    assert_eq!(
        secret.password.as_deref().map(String::as_str),
        Some("hunter2")
    );
}

#[test]
fn mobile_pair_list_and_revoke_cli_flow() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    new(
        &a,
        &["login", "username=kyle", "url=example.com", "password=p1"],
    );

    let phone = KemSecret::from_bytes(&[7; 32]);
    let phone_key = phone_key_text(&phone.public_key());
    let fp = phone_key_fingerprint(&phone.public_key());
    // Same shared vector as auth.rs / DeadboltTests.swift (seed [0x42; 32]).
    let auth_key = "dbauth1efjprum3peosirjsilqv6lvlns3476t3njpngaexsyhangeb3mjeeim65m";
    let token = format!("shuvbolt-phone:v1:{phone_key}:{auth_key}");

    // Bad URL rejected client-side.
    let err = a.fail(&[
        "mobile",
        "pair",
        "--name",
        "Kyle's iPhone",
        "--phone",
        &token,
        "--url",
        "http://insecure.example.com",
    ]);
    assert!(err.contains("https://"), "{err}");

    // Pair without mobile_sync_bind configured: registers phone without writing cache.
    let out = a.run(&[
        "mobile",
        "pair",
        "--name",
        "Kyle's iPhone",
        "--phone",
        &token,
        "--url",
        "https://shuvdev.tail1234.ts.net/",
        "--json",
    ]);
    let paired: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(paired["phone"]["fingerprint"], fp);
    assert_eq!(paired["phone"]["name"], "Kyle's iPhone");
    assert_eq!(paired["sync_url"], "https://shuvdev.tail1234.ts.net");
    assert!(
        paired["sync_payload"]
            .as_str()
            .unwrap()
            .starts_with("shuvbolt-sync:v1:")
    );
    assert!(paired["phone"]["cached_generation"].is_null());

    // Enable mobile_sync_bind and mobile_sync_url in config.toml.
    let cfg_path = a.path("config/deadbolt/config.toml");
    std::fs::create_dir_all(cfg_path.parent().unwrap()).unwrap();
    std::fs::write(
        &cfg_path,
        "mobile_sync_bind = \"127.0.0.1:0\"\nmobile_sync_url = \"https://shuvdev.tail1234.ts.net\"\n",
    )
    .unwrap();

    // Mismatched --url authority is rejected before pairing.
    let mismatch_err = a.fail(&[
        "mobile",
        "pair",
        "--name",
        "Kyle's iPhone",
        "--phone",
        &token,
        "--url",
        "https://other.tail1234.ts.net",
    ]);
    assert!(
        mismatch_err.contains("does not match configured mobile_sync_url authority"),
        "{mismatch_err}"
    );

    // Re-pair without --url uses configured mobile_sync_url and seeds cache.
    let out2 = a.run(&[
        "mobile",
        "pair",
        "--name",
        "Kyle's iPhone",
        "--phone",
        &token,
        "--json",
    ]);
    let paired2: serde_json::Value = serde_json::from_str(out2.trim()).unwrap();
    assert_eq!(paired2["sync_url"], "https://shuvdev.tail1234.ts.net");
    assert!(paired2["phone"]["cached_generation"].as_u64().is_some());

    // List paired phones.
    let list_out = a.run(&["mobile", "list", "--json"]);
    let listed: serde_json::Value = serde_json::from_str(list_out.trim()).unwrap();
    assert_eq!(listed["phones"].as_array().unwrap().len(), 1);
    assert_eq!(listed["phones"][0]["fingerprint"], fp);

    // Lock daemon and revoke phone while locked.
    a.run(&["lock"]);
    let rev_out = a.run(&["mobile", "revoke", &fp, "--json"]);
    let revoked: serde_json::Value = serde_json::from_str(rev_out.trim()).unwrap();
    assert_eq!(revoked["fingerprint"], fp);
    assert_eq!(revoked["name"], "Kyle's iPhone");

    let after = a.run(&["mobile", "list", "--json"]);
    let listed_after: serde_json::Value = serde_json::from_str(after.trim()).unwrap();
    assert!(listed_after["phones"].as_array().unwrap().is_empty());
}
