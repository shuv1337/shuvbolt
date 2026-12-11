use super::*;

fn passkey(a: &Device, name: &str, credential: &str) -> String {
    new(
        a,
        &[
            "passkey",
            "--name",
            name,
            "rp-id=example.org",
            "username=Alex",
            &format!("credential-id={credential}"),
            "private-key=key-material",
            "user-handle=opaque-handle",
            "created=2026-01-11",
        ],
    )
}

#[test]
fn grouped_search_and_default_removal_keep_passkeys_standalone() {
    let a = Device::new();
    a.run(&["init"]);
    let login = new(
        &a,
        &[
            "login",
            "--name",
            "Mailbox",
            "url=auth.example.org",
            "username=alex",
            "password=private-password",
        ],
    );
    let first = passkey(&a, "Hardware one", "abcdefgh1-more");
    let second = passkey(&a, "Hardware two", "abcdefgh2-more");
    for args in [
        ["link", "Hardware one", "Mailbox", "--dry-run"],
        ["link", "--dry-run", "Hardware one", "Mailbox"],
    ] {
        let out = a.try_run(&args);
        assert_eq!(out.status.code(), Some(2), "expected a usage error");
        assert!(String::from_utf8_lossy(&out.stderr).contains("--dry-run"));
    }
    let dry = a.run(&["link", "--auto", "--dry-run"]);
    assert_eq!(dry.matches(&format!("would link to {login}")).count(), 2);
    assert_eq!(a.run(&["ls"]).lines().count(), 3);
    a.run(&["link", "--auto"]);
    assert_eq!(
        a.run(&["link", "--auto"]).matches("already linked").count(),
        2
    );
    let rows = a.run(&["ls", "Hardware"]);
    assert_eq!(rows.lines().count(), 1);
    assert!(rows.contains("Mailbox") && rows.contains("[passkey ×2]"));
    assert_eq!(a.run(&["items"]), rows);
    assert_eq!(a.run(&["ls", "--type", "passkey"]).lines().count(), 2);
    assert!(a.run(&["ls", &first]).contains("Hardware one"));
    a.run(&["set", &first, "--tag", "token"]);
    a.run(&["set", &login, "--favorite"]);
    assert!(a.run(&["ls", "--tag", "token"]).contains("Mailbox"));
    assert!(a.run(&["ls", "--tag", "token", "--favorites"]).is_empty());
    let shown = a.run(&["show", &login]);
    for (id, credential) in [(&first, "abcdefgh1"), (&second, "abcdefgh2")] {
        assert!(shown.contains(&format!(
            "passkey\t{id}\texample.org\t2026-01-11\t{credential}"
        )));
    }
    for secret in ["-more", "opaque-handle", "key-material", "private-password"] {
        assert!(!shown.contains(secret) && !rows.contains(secret) && !dry.contains(secret));
    }
    assert!(
        !a.run(&["show", &first, "--reveal"])
            .contains("key-material")
    );
    assert_eq!(
        a.run(&["get", &first, "-f", "credential-id"]).trim(),
        "abcdefgh1-more"
    );
    a.fail(&["get", "Hardware"]);
    for error in [
        a.fail(&["rm", "Hardware"]),
        a.fail(&["link", "Hardware", &login]),
        a.fail(&["unlink", "Hardware"]),
    ] {
        assert!(error.contains("matches 2 items"));
        for row in a.run(&["ls", "--type", "passkey"]).lines() {
            assert!(error.contains(row), "{error}");
        }
    }
    a.run(&["link", &first, &login]);
    a.fail(&["link", &first, &login, "--auto"]);
    a.run(&["unlink", &first]);
    assert!(a.run(&["unlink", &first]).is_empty());
    assert_eq!(a.run(&["ls"]).lines().count(), 2);
    a.run(&["link", &first, "Mailbox"]);
    let (status, _, preview) = piped_code(&a, &["rm", &login], "");
    assert_eq!(status, 0, "{preview}");
    assert!(preview.contains("abcdefgh1") && preview.contains("abcdefgh2"));
    assert!(preview.contains("Kept 2 passkeys as standalone"));
    assert_eq!(a.run(&["ls"]).lines().count(), 2);
    assert_eq!(a.run(&["ls", "--deleted"]).lines().count(), 1);
    a.run(&["restore", "Mailbox"]);
    assert_eq!(a.run(&["ls"]).lines().count(), 3);
}

#[test]
fn passkey_previews_cannot_inject_terminal_commands_or_fake_rows() {
    let a = Device::new();
    a.run(&["init"]);
    let login = new(&a, &["login", "--name", "Mailbox"]);
    let key = passkey(&a, "Foreign", "a\nb\tc");
    a.run(&["set", &key, "rp-id=site\u{1b}[2J\nfake"]);
    a.run(&["link", &key, &login]);
    let another = new(&a, &["login", "--name", "Other"]);
    assert!(a.fail(&["link", &key, &another]).contains("unlink"));
    let shown = a.run(&["show", &login]);
    let (status, _, preview) = piped_code(&a, &["rm", &login], "");
    assert_eq!(status, 0);
    for text in [shown, preview] {
        assert!(!text.contains('\u{1b}'));
        assert!(text.contains(r"site\u{1b}[2J\nfake"), "{text}");
        assert!(text.contains(r"a\nb\tc"), "{text}");
    }
}
