use super::*;
use crate::protocol::ErrorCode;
use crate::protocol::accounts::{Accounts, LinkDecision, LinkedPasskey};
use deadbolt_core::accounts::LINK;

async fn accounts(
    paths: &Paths,
    vault: Option<String>,
    query: &[String],
    tags: &[String],
    favorites: bool,
    stdin: bool,
) -> Result<Accounts> {
    let cmd = Command::AccountList {
        vault,
        query: query.to_vec(),
        tags: tags.to_vec(),
        favorites,
    };
    let Reply::Accounts(rows) = crate::request(paths, cmd, stdin).await? else {
        bail!("unexpected reply");
    };
    Ok(rows)
}

/// Return false to use the raw list for exact IDs and restricted callers.
pub(super) async fn grouped(
    paths: &Paths,
    vault: Option<String>,
    query: &[String],
    tags: &[String],
    favorites: bool,
    stdin: bool,
) -> Result<bool> {
    let rows = match accounts(paths, vault, query, tags, favorites, stdin).await {
        Err(e) if crate::client::code(&e) == Some(ErrorCode::Forbidden) => return Ok(false),
        result => result?,
    };
    if let [word] = query
        && word.len() >= 4
    {
        let id = word.to_ascii_lowercase();
        if rows
            .children
            .values()
            .flatten()
            .any(|k| k.item.id.starts_with(&id))
        {
            return Ok(false);
        }
    }
    for head in rows.heads {
        match rows.children.get(&head.id) {
            Some(keys) => println!("{}\t[passkey ×{}]", line(&head), keys.len()),
            None => println!("{}", line(&head)),
        }
    }
    Ok(true)
}

pub(super) async fn children(
    paths: &Paths,
    vault: Option<String>,
    id: &str,
    stdin: bool,
) -> Result<(String, Vec<LinkedPasskey>)> {
    let mut rows = accounts(paths, vault, &[id.into()], &[], false, stdin).await?;
    Ok((rows.vault, rows.children.remove(id).unwrap_or_default()))
}

pub(super) fn summary(key: &LinkedPasskey) -> String {
    format!(
        "passkey\t{}\t{}\t{}\t{}",
        key.item.short,
        key.rp_id,
        key.created.as_deref().unwrap_or("—"),
        key.credential_short
    )
}

/// Resolve operands independently, never through grouped search.
async fn resolve(
    paths: &Paths,
    vault: &Option<String>,
    query: Vec<String>,
    kind: Option<&str>,
    stdin: bool,
) -> Result<ItemInfo> {
    let cmd = Command::ItemList {
        vault: vault.clone(),
        query: query.clone(),
        kind: kind.map(str::to_owned),
        deleted: false,
        tags: vec![],
        favorites: false,
    };
    let mut items = crate::request(paths, cmd, stdin)
        .await?
        .items()?
        .into_iter();
    let label = query.join(" ");
    let first = items
        .next()
        .ok_or_else(|| anyhow!("no {} matches {label:?}", kind.unwrap_or("item")))?;
    if items.len() != 0 {
        bail!(
            "{label:?} matches {} items; add words or use the id",
            items.len() + 1
        );
    }
    Ok(first)
}

pub(super) async fn removal(
    paths: &Paths,
    mut vault: Option<String>,
    query: Vec<String>,
    stdin: bool,
) -> Result<Command> {
    let target = resolve(paths, &vault, query, None, stdin).await?;
    let mut delete_linked_passkeys = vec![];
    if target.kind == "login" {
        let (resolved, keys) = children(paths, vault, &target.id, stdin).await?;
        vault = Some(resolved);
        for key in &keys {
            eprintln!("{}", summary(key));
        }
        if !keys.is_empty()
            && prompt::interactive()
            && prompt::confirm(&format!("Also delete these {} passkeys?", keys.len()))?
        {
            delete_linked_passkeys = keys.into_iter().map(|k| k.item.id).collect();
        }
    }
    Ok(Command::ItemRemove {
        vault,
        query: vec![target.id],
        delete_linked_passkeys,
    })
}

pub(super) async fn link(
    paths: &Paths,
    vault: Option<String>,
    key: String,
    login: Option<String>,
    stdin: bool,
) -> Result<()> {
    let key = resolve(paths, &vault, vec![key], Some("passkey"), stdin).await?;
    let query = vec![key.id];
    let cmd = if let Some(login) = login {
        let vault = Some(
            accounts(paths, vault, &query, &[], false, stdin)
                .await?
                .vault,
        );
        let target = resolve(paths, &vault, vec![login], Some("login"), stdin).await?;
        Command::ItemSet {
            vault,
            query,
            fields: vec![FieldInput {
                name: LINK.into(),
                value: target.id,
                kind: None,
            }],
            name: None,
            unset: vec![],
            favorite: None,
            add_tags: vec![],
            remove_tags: vec![],
        }
    } else {
        Command::ItemUnset {
            vault,
            query,
            field: LINK.into(),
        }
    };
    println!("{}", item(paths, cmd, stdin).await?.short);
    Ok(())
}

pub(super) async fn auto_link(
    paths: &Paths,
    vault: Option<String>,
    dry_run: bool,
    stdin: bool,
) -> Result<()> {
    let cmd = Command::AutoLinkPasskeys {
        vault,
        apply: !dry_run,
    };
    let Reply::PasskeyLinks { decisions } = crate::request(paths, cmd, stdin).await? else {
        bail!("unexpected reply");
    };
    for row in decisions {
        let message = match row.decision {
            LinkDecision::Unique(id) if dry_run => format!("would link to {id}"),
            LinkDecision::Unique(id) => format!("linked to {id}"),
            LinkDecision::Ambiguous(ids) => format!("ambiguous: {}", ids.join(", ")),
            LinkDecision::Unmatched => "no match".into(),
            LinkDecision::AlreadyLinked => "already linked".into(),
            LinkDecision::Unresolved => "unresolved link; unlink to repair".into(),
        };
        println!("{}\t{message}", row.passkey);
    }
    Ok(())
}
