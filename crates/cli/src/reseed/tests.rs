use super::*;
use deadbolt_core::v2::{DeviceKeys, RecoverySecret};
use deadbolt_core::{
    Author, DataOp, Field, FieldType, Hash, Item, ItemId, Source, VaultId, accounts, item,
    passkeys, recovery, schemas, webauthn,
};
use deadbolt_engine::ssh_keys;
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use p256::pkcs8::DecodePublicKey;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[cfg(unix)]
mod proof;

fn password() -> Zeroizing<String> {
    Zeroizing::new(webauthn::b64(&kdf::random::<32>().unwrap()))
}

fn attachment() -> Field {
    Field {
        kind: FieldType::File,
        value: item::file_value("binary.bin", &(0..=255).collect::<Vec<_>>()),
    }
}

struct Original {
    id: VaultId,
    items: Vec<Item>,
    public: VerifyingKey,
}

fn fixture(home: &Path, pass: &[u8]) -> Result<Original> {
    let mut store = Loaded::setup(home, pass, "old", Environment::load().kdf)?;
    let (id, mut kit) = store.create_vault_with_kit("sample")?;
    let login = ItemId::random();
    let ssh = ssh_keys::generate(ssh_keys::KeyKind::Ed25519, None)?;
    let mut registration = passkeys::check_create(
        "https://example.com",
        None,
        &password(),
        &password(),
        "user",
        &[],
    )?;
    registration.display_name = "Display".into();
    let made = passkeys::register(&registration, true, "2025-01-02")?;
    let public = VerifyingKey::from_public_key_der(&webauthn::unb64(&made.public_key)?)?;
    let mut key = made.create;
    if let DataOp::Create { fields, .. } = &mut key {
        fields.insert(
            accounts::LINK.into(),
            Field::new(FieldType::Text, login.to_string()),
        );
        fields.insert("sign-count".into(), Field::new(FieldType::Text, "41"));
    }
    let mut creates = vec![(ItemId::random(), key)];
    for schema in schemas() {
        let secret = || Field {
            kind: FieldType::Secret,
            value: password(),
        };
        let fields = match schema.kind {
            "passkey" => continue,
            "ssh" => vec![
                (
                    "private-key",
                    Field {
                        kind: FieldType::Secret,
                        value: ssh.private_key.clone(),
                    },
                ),
                (
                    "public-key",
                    Field::new(FieldType::Text, ssh.public_key.clone()),
                ),
                (
                    "fingerprint",
                    Field::new(FieldType::Text, ssh.fingerprint.clone()),
                ),
            ],
            "card" => vec![("number", Field::new(FieldType::Secret, "4111111111111111"))],
            "note" => vec![("notes", secret())],
            "api" => vec![("credential", secret())],
            "identity" => vec![("given-name", Field::new(FieldType::Text, "Example"))],
            "document" => vec![("file", attachment())],
            "login" => vec![
                ("password", secret()),
                ("username", Field::new(FieldType::Text, "user")),
                ("url", Field::new(FieldType::Url, "https://example.com/")),
                (
                    "otp",
                    Field::new(
                        FieldType::Otp,
                        data_encoding::BASE32_NOPAD.encode(&kdf::random::<20>()?),
                    ),
                ),
                ("extra", secret()),
                ("binary", attachment()),
            ],
            _ => vec![("custom", secret())],
        };
        let iid = if schema.kind == "login" {
            login
        } else {
            ItemId::random()
        };
        creates.push((
            iid,
            DataOp::create_with(
                schema.kind,
                (schema.kind != "note").then(|| schema.kind.into()),
                fields.into_iter().map(|(n, f)| (n.into(), f)),
                Some(Source {
                    id: iid.to_string(),
                    version: "1".into(),
                }),
                true,
                ["Work/team".into()],
            ),
        ));
    }
    store.update(id, |w, a| {
        w.create_items_as(a, creates)?;
        let at = w.item(&login).unwrap().password_entry;
        let (deleted, _) = w.create_item(a, "note", Some("deleted".into()), [])?;
        w.write(
            a,
            vec![
                DataOp::password_changed(login, Some("2025-01-02".into())),
                DataOp::ignore(login, "weak", at),
                DataOp::ignore(login, "old", Some(Hash::from_bytes([3; 32]))),
                DataOp::ignore(login, "missing", Some(Hash::ZERO)),
                DataOp::delete(deleted),
            ],
        )?;
        Ok(())
    })?;
    for _ in 0..2 {
        let other = Author::new(DeviceKeys::generate()?, 0);
        store.update(id, |w, a| {
            w.add(
                a,
                other.id(),
                other.keys().kem_public(),
                other.join_consent(&id, &a.id()),
            )?;
            w.remove(a, other.id())?;
            Ok(())
        })?;
        kit = store.rotate_recovery(id, &kit, &RecoverySecret::generate()?)?;
    }
    let vault = store.vault(&id);
    let ops = || vault.frames().filter_map(|f| f.member_body()?.op.as_ref());
    assert_eq!(
        ops()
            .filter(|op| matches!(op, MemberOp::Remove { .. }))
            .count(),
        2
    );
    assert_eq!(
        ops()
            .filter(|op| matches!(op, MemberOp::RotateRecovery { .. }))
            .count(),
        2
    );
    assert_eq!(vault.deleted().len(), 1);
    let items = vault.items();
    assert_eq!(items.len(), schemas().len());
    Ok(Original { id, items, public })
}

fn verify(home: &Path, pass: &[u8], original: &Original, recovery_path: &Path) -> Result<()> {
    let loaded = Loaded::open(home, pass)?;
    let id = loaded.resolve(Some("sample"))?;
    assert!(id != original.id);
    let vault = loaded.vault(&id);
    let words = Zeroizing::new(fs::read_to_string(recovery_path)?);
    assert_eq!(words.split_whitespace().count(), 24);
    assert!(Some(recovery::decode(&words)?.signing_key().device_id()) == vault.recovery_root());
    assert!(vault.deleted().is_empty());
    let items = vault.items();
    assert_eq!(items.len(), original.items.len());
    for (old, new) in original.items.iter().zip(&items) {
        let mut expected = old.clone();
        if let Some(previous) = old.password_entry {
            let replacement = new.password_entry.unwrap();
            assert!(previous != replacement);
            expected.password_entry = Some(replacement);
            for at in expected.ignored.values_mut() {
                if *at == previous {
                    *at = replacement;
                }
            }
        }
        assert!(&expected == new);
    }
    assert!(items.iter().any(|i| i.kind == "note" && i.name.is_none()));
    let key = items.iter().find(|i| i.kind == "passkey").unwrap();
    let login = items.iter().find(|i| i.kind == "login").unwrap();
    assert!(accounts::linked_login(key) == Some(login.id));
    assert!(passkeys::stored_sign_count(key) == Some(41));
    let signed = passkeys::sign(key, "https://example.com", "example.com", &password(), true)?;
    let mut data = webauthn::unb64(&signed.authenticator_data)?;
    assert!(data[33..37] == 42u32.to_be_bytes());
    data.extend_from_slice(&Sha256::digest(webauthn::unb64(&signed.client_data_json)?));
    let signature = Signature::from_der(&webauthn::unb64(&signed.signature)?)?;
    assert!(original.public.verify(&data, &signature).is_ok());
    let files: Vec<_> = items
        .iter()
        .flat_map(|i| i.fields.values())
        .filter(|f| f.kind == FieldType::File)
        .collect();
    assert_eq!(files.len(), 2);
    for file in files {
        let raw = item::file_parts(&file.value).1.unwrap();
        assert!(
            data_encoding::BASE64
                .decode(raw.as_bytes())?
                .into_iter()
                .eq(0..=255)
        );
    }
    drop(loaded);
    let blocks = deadbolt_pack::FsBlocks::open(home.join("v").join(id.to_string()))?;
    assert_eq!(
        deadbolt_pack::VaultReader::open(&blocks)?.members()?.len(),
        2
    );
    Ok(())
}

#[test]
fn all_live_items_survive_new_membership() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = |name: &str| dir.path().join(name);
    let password = password();
    let pass = password.as_bytes();
    let original = fixture(&path("old"), pass)?;
    let snapshot = export(&path("old"), &original.id.to_string(), pass)?;
    let bundle = path("bundle");
    let recovery = path("recovery");
    let sealed = seal(&snapshot, pass)?;
    publish(&bundle, &sealed)?;
    assert!(publish(&bundle, b"").is_err());
    let new = path("new");
    let restore = |pass: &[u8]| import(&bundle, &new, "new", Some(&recovery), true, pass);
    assert!(restore(b"").is_err());
    assert!(!new.exists() && !recovery.exists());
    fs::create_dir(&new)?;
    fs::write(new.join("store.redb"), [])?;
    assert!(restore(pass).is_err());
    fs::remove_file(new.join("store.redb"))?;
    assert!(fs::read(&bundle)? == sealed);
    #[cfg(unix)]
    let mut handle = File::open(&bundle)?;
    assert!(restore(pass)? == snapshot);
    assert!(!bundle.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for file in [handle.metadata()?, recovery.metadata()?] {
            assert_eq!(file.permissions().mode() & 0o777, 0o600);
        }
        let mut wiped = Vec::new();
        handle.read_to_end(&mut wiped)?;
        assert!(wiped == vec![0; sealed.len()]);
    }
    verify(&new, pass, &original, &recovery)?;
    publish(&bundle, &sealed)?;
    assert!(import(&bundle, &new, "new", None, true, pass).is_err());
    assert!(fs::read(&bundle)? == sealed);
    verify(&new, pass, &original, &recovery)
}

#[test]
fn lock_authentication_and_empty_vault() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let home = dir.path().join("old");
    let password = password();
    let pass = password.as_bytes();
    let mut store = Loaded::setup(&home, pass, "old", Environment::load().kdf)?;
    store.create_vault_with_kit("sample")?;
    drop(store);
    let lock = offline(&home)?;
    assert!(export(&home, "sample", pass).is_err());
    drop(lock);
    let snapshot = export(&home, "sample", pass)?;
    let bytes = seal(&snapshot, pass)?;
    assert!(bytes != seal(&snapshot, pass)?);
    for i in [
        MAGIC.len() - 1,
        MAGIC.len() + kdf::ENCODED_LEN,
        MAGIC.len() + kdf::ENCODED_LEN + 1,
        bytes.len() - 1,
    ] {
        let mut bad = bytes.clone();
        bad[i] ^= 1;
        assert!(open(&bad, pass).is_err());
        assert!(open(&bad[..i], pass).is_err());
    }
    let bundle = dir.path().join("bundle");
    publish(&bundle, &bytes)?;
    assert!(import(&bundle, &dir.path().join("empty"), "new", None, false, pass)? == snapshot);
    assert!(fs::read(bundle)? == bytes);
    Ok(())
}

#[test]
fn failed_parity_never_publishes_words_or_wipes_bundle() -> Result<()> {
    // A well-authenticated record that writes successfully, but claims a
    // password frame that a note without a password cannot have on reopen.
    let snapshot = Snapshot::decode(
        b"sample",
        br#"[{
        "id":[1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],
        "kind":"note","name":"sample","fields":{},"source":null,
        "favorite":false,"tags":[],"has_password_entry":true,
        "password_changed":null,"ignored":{}
    }]"#,
    )?;
    let dir = tempfile::tempdir()?;
    let pass = password();
    let bundle = dir.path().join("bundle");
    let kit = dir.path().join("kit");
    let home = dir.path().join("new");
    let bytes = seal(&snapshot, pass.as_bytes())?;
    publish(&bundle, &bytes)?;
    let error = import(&bundle, &home, "new", Some(&kit), true, pass.as_bytes())
        .err()
        .unwrap();
    assert!(error.to_string() == "live item verification failed");
    assert!(!kit.exists() && fs::read(bundle)? == bytes);
    Ok(())
}

#[test]
fn empty_device_name_fails_before_setup() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pass = password();
    let bundle = dir.path().join("bundle");
    let home = dir.path().join("new");
    let bytes = seal(&Snapshot::decode(b"sample", b"[]")?, pass.as_bytes())?;
    publish(&bundle, &bytes)?;
    for device in ["", " \t\n", "\u{1b}"] {
        let error = import(&bundle, &home, device, None, true, pass.as_bytes())
            .err()
            .unwrap();
        assert!(error.to_string() == "the device name cannot be empty");
        assert!(!home.exists() && fs::read(&bundle)? == bytes);
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn dangling_links_are_never_followed_or_replaced() -> Result<()> {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir()?;
    let path = |name: &str| dir.path().join(name);
    let dangling = path("dangling");
    let missing = path("missing");
    symlink(&missing, &dangling)?;
    let pass = password();
    let bytes = seal(&Snapshot::decode(b"sample", b"[]")?, pass.as_bytes())?;
    assert!(publish(&dangling, &bytes).is_err());
    let bundle = path("bundle");
    publish(&bundle, &bytes)?;
    let home = path("new");
    let restore = |input: &Path, target: &Path, kit, wipe| {
        import(input, target, "new", kit, wipe, pass.as_bytes())
    };
    assert!(restore(&bundle, &dangling, None, true).is_err());
    assert!(restore(&bundle, &home, Some(&dangling), true).is_err());
    assert!(!home.exists());
    for wipe in [false, true] {
        assert!(restore(&dangling, &home, None, wipe).is_err());
    }
    assert!(!home.exists() && !missing.exists());
    assert!(fs::read_link(dangling)? == missing);
    assert!(fs::read(bundle)? == bytes);
    Ok(())
}

#[cfg(unix)]
#[test]
fn wipe_does_not_unlink_a_replacement() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("bundle");
    let original = File::create_new(&path)?;
    fs::rename(&path, dir.path().join("moved"))?;
    fs::write(&path, b"replacement")?;
    assert!(unlink_wiped(&path, &original.metadata()?).is_err());
    assert!(fs::read(&path)? == b"replacement");
    Ok(())
}

#[cfg(windows)]
#[test]
fn published_bundle_and_recovery_keep_private_ntfs_attributes() -> Result<()> {
    use deadbolt_os::fs::{has_protected_private_dacl, is_not_content_indexed};
    let dir = tempfile::tempdir()?;
    let pass = password();
    let bundle = dir.path().join("bundle");
    let kit = dir.path().join("kit");
    let bytes = seal(&Snapshot::decode(b"sample", b"[]")?, pass.as_bytes())?;
    publish(&bundle, &bytes)?;
    import(
        &bundle,
        &dir.path().join("new"),
        "new",
        Some(&kit),
        false,
        pass.as_bytes(),
    )?;
    for path in [&bundle, &kit] {
        assert!(has_protected_private_dacl(path)?);
        assert!(is_not_content_indexed(path)?);
        assert!(publish(path, b"").is_err());
    }
    Ok(())
}
