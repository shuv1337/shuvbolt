use p256::ecdsa::signature::Verifier;
use p256::pkcs8::EncodePrivateKey;
use serde_json::json;
use sha2::{Digest, Sha256};

use super::{Device, Host, unb64};

/// The browser host signs with the imported credential and the exported key.
#[test]
fn imported_bitwarden_passkey_signs_in() {
    let a = Device::new();
    a.run(&["init", "--device-name", "alpha"]);
    let key = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
    let der = key.to_pkcs8_der().unwrap();
    let key_value = data_encoding::BASE64URL_NOPAD.encode(der.as_bytes());
    let export = json!({
        "encrypted": false, "items": [{"type": 1, "name": "Example", "login": {
            "username": "kit", "password": "pw-777", "fido2Credentials": [{
                "credentialId": "00112233-4455-6677-8899-aabbccddeeff", "keyType": "public-key",
                "keyAlgorithm": "ECDSA", "keyCurve": "P-256", "keyValue": key_value,
                "rpId": "example.com", "userHandle": "a2l0", "userName": "kit", "counter": "0",
            }],
        }}],
    });
    let file = a.path("export.json");
    std::fs::write(&file, export.to_string()).unwrap();
    let output = a.run(&["import", file.to_str().unwrap()]);
    assert!(
        output.contains("imported 2 from Bitwarden (logins 1, cards 0, passkeys 1)"),
        "{output}"
    );
    assert!(!output.contains(&key_value), "{output}");

    let mut host = Host::start(&a);
    let origin = "https://example.com";
    let listed = host.ask(json!({
        "type": "passkey-list", "origin": origin, "rpId": "example.com",
    }));
    assert_eq!(listed["type"], "passkeys", "{listed}");
    assert_eq!(listed["passkeys"].as_array().unwrap().len(), 1);
    let passkey = &listed["passkeys"][0];
    assert_eq!(passkey["username"], "kit");
    assert_eq!(passkey["credentialId"], "ABEiM0RVZneImaq7zN3u_w");

    let challenge = "AAECAwQFBgcICQoLDA0ODw";
    let signed = host.ask(json!({
        "type": "passkey-get", "origin": origin, "rpId": "example.com",
        "ref": passkey["ref"], "challenge": challenge, "userVerification": "discouraged",
    }));
    assert_eq!(signed["type"], "passkey-assertion", "{signed}");
    assert_eq!(signed["credentialId"], passkey["credentialId"]);
    assert_eq!(signed["userHandle"], "a2l0");
    let client = unb64(signed["clientDataJSON"].as_str().unwrap());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&client).unwrap(),
        json!({"type": "webauthn.get", "challenge": challenge, "origin": origin, "crossOrigin": false})
    );
    let mut message = unb64(signed["authenticatorData"].as_str().unwrap());
    assert_eq!(&message[..32], Sha256::digest(b"example.com").as_slice());
    message.extend_from_slice(&Sha256::digest(&client));
    let signature =
        p256::ecdsa::Signature::from_der(&unb64(signed["signature"].as_str().unwrap())).unwrap();
    key.verifying_key().verify(&message, &signature).unwrap();
    host.close();

    let again = a.run(&["import", file.to_str().unwrap()]);
    assert!(again.contains("imported 0 from Bitwarden"), "{again}");
    assert!(again.contains("skipped 2 duplicates"), "{again}");
}
