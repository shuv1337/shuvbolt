use deadbolt_core::v2::KemSecret;
use deadbolt_pack::{Blocks, MemBlocks};

use super::{NOW, bundle_for, head, write_pack};
use crate::{
    PackViewer, ViewerError, open_export, parse_phone_key, phone_key_fingerprint, phone_key_text,
    seal_export,
};

fn phone() -> KemSecret {
    KemSecret::from_bytes(&[7; 32])
}

/// A pack of `items` items, its bundle, and the export sealed to `phone()`.
fn export(items: usize) -> (Vec<u8>, crate::ViewerKeyBundle, Vec<u8>) {
    let blocks = MemBlocks::new();
    let summary = write_pack(&blocks, items, 2);
    let pack = blocks.read_all("gen-2.pack").unwrap();
    let bundle = bundle_for(&summary);
    let sealed = seal_export(&bundle, &phone().public_key(), &pack).unwrap();
    (pack, bundle, sealed)
}

#[test]
fn a_phone_key_reads_back_and_refuses_a_typo() {
    let public = phone().public_key();
    let text = phone_key_text(&public);
    assert!(text.starts_with("dbphone1"));
    assert_eq!(text.len(), 8 + 56);
    assert_eq!(parse_phone_key(&text).unwrap(), public);
    // Case, spaces and dashes are the person's, not the key's.
    let spaced = format!(" {}-{} ", text[..20].to_uppercase(), &text[20..]);
    assert_eq!(parse_phone_key(&spaced).unwrap(), public);

    let mut typo = text.clone().into_bytes();
    typo[30] = if typo[30] == b'a' { b'b' } else { b'a' };
    let typo = String::from_utf8(typo).unwrap();
    assert!(matches!(
        parse_phone_key(&typo),
        Err(ViewerError::InvalidInput { .. })
    ));
    for bad in ["", "dbphone1", &text[8..], &text[..text.len() - 1]] {
        assert!(parse_phone_key(bad).is_err(), "{bad:?}");
    }
    let fingerprint = phone_key_fingerprint(&public);
    assert_eq!(fingerprint.len(), 9);
    assert_ne!(
        fingerprint,
        phone_key_fingerprint(&KemSecret::from_bytes(&[8; 32]).public_key())
    );
}

#[test]
fn the_phone_opens_the_pack_and_bundle_the_desktop_sealed() {
    let (pack, bundle, sealed) = export(20);
    let opened = open_export(&phone(), &sealed).unwrap();
    assert_eq!(opened.bundle, bundle);
    assert_eq!(opened.pack, &pack[..]);
    assert_eq!(opened.header.generation, 2);

    let blocks = MemBlocks::new();
    blocks.create_new("gen-2.pack", opened.pack).unwrap();
    let viewer = PackViewer::open(&blocks, &opened.bundle, NOW)
        .unwrap()
        .with_clock(|| NOW);
    let mut expected: Vec<_> = (0..20).map(head).collect();
    expected.sort_by_key(|hit| hit.title.to_lowercase());
    assert_eq!(viewer.list().unwrap(), expected);
}

#[test]
fn only_the_phone_it_was_sealed_to_opens_an_export() {
    let (_, _, sealed) = export(3);
    assert!(matches!(
        open_export(&KemSecret::from_bytes(&[8; 32]), &sealed),
        Err(ViewerError::WrongKey)
    ));
}

#[test]
fn an_altered_export_is_refused() {
    let (_, _, sealed) = export(3);
    // Every part: the prefix, the wrap, the nonce, the sealed bundle, and
    // the pack (whose hash the AAD carries).
    for at in [0, 5, 6, 90, 120, 200, sealed.len() - 1] {
        let mut bad = sealed.clone();
        bad[at] ^= 1;
        assert!(open_export(&phone(), &bad).is_err(), "byte {at}");
    }
    for len in [0, 10, 300] {
        assert!(
            open_export(&phone(), &sealed[..len]).is_err(),
            "{len} bytes"
        );
    }
}

#[test]
fn a_bundle_is_sealed_only_with_the_pack_it_opens() {
    let blocks = MemBlocks::new();
    let one = bundle_for(&write_pack(&blocks, 3, 1));
    write_pack(&blocks, 4, 2);
    let other = blocks.read_all("gen-2.pack").unwrap();
    assert!(matches!(
        seal_export(&one, &phone().public_key(), &other),
        Err(ViewerError::Corrupt { .. })
    ));
}

#[cfg(feature = "ffi")]
#[test]
fn failed_import_preserves_existing_pack_and_prune_removes_only_older_packs() {
    use crate::ffi::{ViewerHandle, import_export, prune_vault_packs};

    let tmp = tempfile::tempdir().unwrap();
    let vaults_dir = tmp.path().to_str().unwrap().to_owned();
    let secret = phone().to_bytes().to_vec();

    // 1. Initial import succeeds and writes gen-2-<8hex>.pack.
    let (pack1, bundle1, sealed1) = export(5);
    let imported1 =
        import_export(vaults_dir.clone(), sealed1.clone(), secret.clone(), NOW).unwrap();
    assert!(imported1.pack_file.starts_with("gen-2-"));
    assert!(imported1.pack_file.ends_with(".pack"));
    let vault_dir = tmp.path().join(&imported1.vault_id);
    assert_eq!(
        std::fs::read(vault_dir.join(&imported1.pack_file)).unwrap(),
        pack1
    );
    assert!(
        ViewerHandle::open(
            vault_dir.to_str().unwrap().to_owned(),
            imported1.bundle.clone(),
            NOW
        )
        .is_ok()
    );

    // Re-importing the exact same export reuses the file without error.
    let again = import_export(vaults_dir.clone(), sealed1.clone(), secret.clone(), NOW).unwrap();
    assert_eq!(again.pack_file, imported1.pack_file);

    // 2. Corrupt (valid header + sealed bundle, corrupted index record),
    //    expired, and wrong-key exports leave existing pack untouched.
    let mut corrupt_pack = pack1.clone();
    corrupt_pack[150] ^= 0xff;
    let sealed_corrupt = seal_export(&bundle1, &phone().public_key(), &corrupt_pack).unwrap();
    assert!(import_export(vaults_dir.clone(), sealed_corrupt, secret.clone(), NOW).is_err());

    assert!(matches!(
        import_export(
            vaults_dir.clone(),
            sealed1.clone(),
            secret.clone(),
            bundle1.expires_unix
        ),
        Err(ViewerError::Expired { .. })
    ));

    let wrong_secret = KemSecret::from_bytes(&[8; 32]).to_bytes().to_vec();
    assert!(matches!(
        import_export(vaults_dir.clone(), sealed1, wrong_secret, NOW),
        Err(ViewerError::WrongKey)
    ));

    let files_after_failures: Vec<String> = std::fs::read_dir(&vault_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(files_after_failures, vec![imported1.pack_file.clone()]);

    // 3. Importing a newer pack (same gen with different items, and gen 3) leaves
    //    older packs intact until prune_vault_packs is called.
    let mem = MemBlocks::new();
    let sum2 = write_pack(&mem, 8, 2);
    let pack2 = mem.read_all("gen-2.pack").unwrap();
    let sealed2 = seal_export(&bundle_for(&sum2), &phone().public_key(), &pack2).unwrap();
    let imported2 = import_export(vaults_dir.clone(), sealed2, secret.clone(), NOW).unwrap();
    assert_ne!(imported2.pack_file, imported1.pack_file);
    assert!(vault_dir.join(&imported1.pack_file).exists());
    assert!(vault_dir.join(&imported2.pack_file).exists());

    let sum3 = write_pack(&mem, 10, 3);
    let pack3 = mem.read_all("gen-3.pack").unwrap();
    let sealed3 = seal_export(&bundle_for(&sum3), &phone().public_key(), &pack3).unwrap();
    let imported3 = import_export(vaults_dir.clone(), sealed3, secret, NOW).unwrap();
    assert!(imported3.pack_file.starts_with("gen-3-"));
    assert!(vault_dir.join(&imported1.pack_file).exists());
    assert!(vault_dir.join(&imported2.pack_file).exists());
    assert!(vault_dir.join(&imported3.pack_file).exists());

    // Old and new bundles can both open their respective packs before pruning.
    assert_eq!(
        ViewerHandle::open(
            vault_dir.to_str().unwrap().to_owned(),
            imported1.bundle,
            NOW
        )
        .unwrap()
        .item_count(),
        5
    );
    assert_eq!(
        ViewerHandle::open(
            vault_dir.to_str().unwrap().to_owned(),
            imported3.bundle.clone(),
            NOW
        )
        .unwrap()
        .item_count(),
        10
    );

    // Invalid inputs and missing keep_pack_file are rejected without deleting anything.
    assert!(
        prune_vault_packs(
            vaults_dir.clone(),
            "../bad".into(),
            imported3.pack_file.clone()
        )
        .is_err()
    );
    assert!(
        prune_vault_packs(
            vaults_dir.clone(),
            imported3.vault_id.clone(),
            "../gen-3.pack".into()
        )
        .is_err()
    );
    assert!(matches!(
        prune_vault_packs(
            vaults_dir.clone(),
            imported3.vault_id.clone(),
            "gen-99.pack".into()
        ),
        Err(ViewerError::PackNotFound)
    ));
    assert!(vault_dir.join(&imported1.pack_file).exists());

    // Pruning keeps only imported3.pack_file.
    prune_vault_packs(vaults_dir, imported3.vault_id, imported3.pack_file.clone()).unwrap();
    let remaining: Vec<String> = std::fs::read_dir(&vault_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(remaining, vec![imported3.pack_file]);
    assert_eq!(
        ViewerHandle::open(
            vault_dir.to_str().unwrap().to_owned(),
            imported3.bundle,
            NOW
        )
        .unwrap()
        .item_count(),
        10
    );
}
