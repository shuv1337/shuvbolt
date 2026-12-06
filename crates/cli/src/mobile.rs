//! `shuvbolt mobile`: manual exports (`export`) and authenticated E2EE sync
//! over Tailscale (`pair`, `list`, `revoke`) for the iOS app (docs/ios.md).

use std::io::Write;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use data_encoding::BASE64;
use deadbolt_net::{QrStyle, render_qr};
use deadbolt_viewer::{parse_phone_key, phone_key_text};

use crate::config::{Config, validate_mobile_sync_url};
use crate::daemon::mobile_auth::{
    authority_from_https_url, encode_sync_payload, parse_auth_key, parse_phone_pairing_token,
};
use crate::paths::Paths;
use crate::protocol::{Command, Reply};
use crate::{client, prompt, request};

#[derive(Subcommand)]
pub enum MobileCommand {
    /// Write the vault for the iOS app, readable only by the phone whose key
    /// you give. Checkpoints the vault first. The phone's keys last 30 days.
    Export {
        /// The phone key the app shows (dbphone1…).
        #[arg(long = "to", value_name = "PHONE_KEY")]
        phone_key: String,
        /// Where to write it (default `<vault name>.dbmobile` here). Never
        /// replaces a file.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Print {path, vault, generation, expires_unix, fingerprint} as one JSON line.
        #[arg(long)]
        json: bool,
    },
    /// Pair an iPhone for authenticated E2EE sync over Tailscale Serve.
    Pair {
        /// Label for this phone (for example "iPhone").
        #[arg(long)]
        name: String,
        /// Combined phone pairing token (`shuvbolt-phone:v1:<dbphone1…>:<dbauth1…>`).
        #[arg(long, value_name = "TOKEN")]
        phone: Option<String>,
        /// Phone encryption key (`dbphone1…`), when not using `--phone`.
        #[arg(long = "to", value_name = "PHONE_KEY")]
        phone_key: Option<String>,
        /// Phone request-signing key (`dbauth1…`), when not using `--phone`.
        #[arg(long = "auth", value_name = "AUTH_KEY")]
        auth_key: Option<String>,
        /// HTTPS sync URL for this host (must match `mobile_sync_url` in config.toml if set).
        #[arg(long, value_name = "HTTPS_URL")]
        url: Option<String>,
        /// Print pairing details as one JSON line.
        #[arg(long)]
        json: bool,
    },
    /// List phones paired for mobile sync.
    List {
        /// Print paired phones and sync endpoint settings as one JSON line.
        #[arg(long)]
        json: bool,
    },
    /// Revoke a paired phone (or remove one vault from it when `--vault` is given).
    Revoke {
        /// Phone fingerprint, name, or `dbauth1…` key.
        phone: String,
        /// Print {fingerprint, name} as one JSON line.
        #[arg(long)]
        json: bool,
    },
}

pub async fn mobile(
    paths: &Paths,
    vault: Option<String>,
    command: MobileCommand,
    from_stdin: bool,
) -> Result<()> {
    match command {
        MobileCommand::Export {
            phone_key,
            output,
            json,
        } => export(paths, vault, phone_key, output, json, from_stdin).await,
        MobileCommand::Pair {
            name,
            phone,
            phone_key,
            auth_key,
            url,
            json,
        } => {
            pair(
                paths,
                vault,
                PairArgs {
                    name,
                    phone,
                    phone_key,
                    auth_key,
                    url,
                    json,
                },
                from_stdin,
            )
            .await
        }
        MobileCommand::List { json } => list(paths, vault, json, from_stdin).await,
        MobileCommand::Revoke { phone, json } => {
            revoke(paths, vault, phone, json, from_stdin).await
        }
    }
}

struct PairArgs {
    name: String,
    phone: Option<String>,
    phone_key: Option<String>,
    auth_key: Option<String>,
    url: Option<String>,
    json: bool,
}

async fn export(
    paths: &Paths,
    vault: Option<String>,
    phone_key: String,
    output: Option<PathBuf>,
    json: bool,
    from_stdin: bool,
) -> Result<()> {
    // A typo fails here, before the daemon checkpoints anything.
    parse_phone_key(&phone_key)?;
    client::ensure_running(paths).await?;
    let reply = request(
        paths,
        Command::MobileExport { vault, phone_key },
        from_stdin,
    )
    .await?;
    let Reply::MobileExport {
        vault,
        export,
        generation,
        expires_unix,
        fingerprint,
    } = reply
    else {
        bail!("unexpected reply");
    };
    let bytes = BASE64
        .decode(export.as_bytes())
        .context("reading the export")?;
    let path =
        output.unwrap_or_else(|| PathBuf::from(format!("{}.dbmobile", file_name(&vault.name))));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .with_context(|| format!("creating {}", path.display()))?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    if json {
        println!(
            "{}",
            serde_json::json!({
                "path": path,
                "vault": vault.id,
                "generation": generation,
                "expires_unix": expires_unix,
                "fingerprint": fingerprint,
            })
        );
    } else {
        println!(
            "wrote {} ({} pack {generation})",
            path.display(),
            vault.name
        );
        println!("sealed to the phone key {fingerprint}: check the app shows the same");
        eprintln!("Send it to the phone (AirDrop, or Files) and open it in Shuvbolt.");
    }
    Ok(())
}

async fn pair(
    paths: &Paths,
    vault: Option<String>,
    args: PairArgs,
    from_stdin: bool,
) -> Result<()> {
    let (phone_key, auth_key) = resolve_pair_keys(args.phone, args.phone_key, args.auth_key)?;
    let url_override = match args.url {
        Some(raw) => Some(validate_mobile_sync_url(&raw)?),
        None => None,
    };
    if let (Some(override_url), Some(configured_url)) = (
        url_override.as_deref(),
        Config::load(&paths.config)
            .ok()
            .and_then(|c| c.mobile_sync_url()),
    ) {
        ensure_matching_url_authority(override_url, &configured_url)?;
    }

    client::ensure_running(paths).await?;
    let reply = request(
        paths,
        Command::MobilePair {
            vault,
            name: args.name,
            phone_key,
            auth_key,
        },
        from_stdin,
    )
    .await?;
    let Reply::MobilePaired {
        phone,
        vault,
        sync_url,
    } = reply
    else {
        bail!("unexpected reply");
    };
    if let (Some(override_url), Some(configured_url)) =
        (url_override.as_deref(), sync_url.as_deref())
    {
        ensure_matching_url_authority(override_url, configured_url)?;
    }

    let effective_url = url_override.or(sync_url);
    let host_name = prompt::device_name(None);
    let sync_payload = match effective_url.as_deref() {
        Some(url) => Some(encode_sync_payload(&host_name, url)?),
        None => None,
    };

    if args.json {
        println!(
            "{}",
            serde_json::json!({
                "phone": phone,
                "vault": vault,
                "sync_url": effective_url,
                "sync_payload": sync_payload,
            })
        );
        return Ok(());
    }

    println!(
        "paired {} ({}) for {}",
        phone.name, phone.fingerprint, vault.name
    );
    if let Some(generation) = phone.cached_generation {
        println!("cached pack {generation} for offline/locked sync");
    }
    if let Some(payload) = sync_payload {
        if let Ok(qr) = render_qr(&payload, QrStyle::LightOnDark) {
            println!("\n{qr}");
        }
        println!("sync payload: {payload}");
        eprintln!("Scan the QR code or paste the sync payload in Shuvbolt on your iPhone.");
    } else {
        eprintln!(
            "Tip: set both `mobile_sync_bind` and `mobile_sync_url` in config.toml \
             and restart the daemon to enable sync and print a QR code for the iOS app."
        );
    }
    Ok(())
}

async fn list(paths: &Paths, vault: Option<String>, json: bool, from_stdin: bool) -> Result<()> {
    client::ensure_running(paths).await?;
    let reply = request(paths, Command::MobileList { vault }, from_stdin).await?;
    let Reply::MobilePhones {
        phones,
        bind,
        sync_url,
    } = reply
    else {
        bail!("unexpected reply");
    };
    if json {
        println!(
            "{}",
            serde_json::json!({
                "phones": phones,
                "bind": bind,
                "sync_url": sync_url,
            })
        );
        return Ok(());
    }
    if let Some(bind) = bind.as_deref() {
        println!("sync bind: {bind}");
    }
    if let Some(url) = sync_url.as_deref() {
        println!("sync url:  {url}");
    }
    if phones.is_empty() {
        println!("no paired phones");
        return Ok(());
    }
    for phone in phones {
        let cache = match phone.cached_generation {
            Some(generation) => format!("pack {generation}"),
            None => "uncached".to_owned(),
        };
        println!(
            "{}\t{}\t{} vault(s)\t{cache}",
            phone.fingerprint,
            phone.name,
            phone.vaults.len()
        );
    }
    Ok(())
}

async fn revoke(
    paths: &Paths,
    vault: Option<String>,
    phone: String,
    json: bool,
    from_stdin: bool,
) -> Result<()> {
    client::ensure_running(paths).await?;
    let reply = request(paths, Command::MobileRevoke { vault, phone }, from_stdin).await?;
    let Reply::MobileRevoked { fingerprint, name } = reply else {
        bail!("unexpected reply");
    };
    if json {
        println!(
            "{}",
            serde_json::json!({
                "fingerprint": fingerprint,
                "name": name,
            })
        );
    } else {
        println!("revoked {name} ({fingerprint})");
    }
    Ok(())
}

fn ensure_matching_url_authority(override_url: &str, configured_url: &str) -> Result<()> {
    let override_auth = authority_from_https_url(override_url)
        .with_context(|| format!("invalid --url `{override_url}`"))?;
    let configured_auth = authority_from_https_url(configured_url)
        .with_context(|| format!("invalid configured mobile_sync_url `{configured_url}`"))?;
    if override_auth != configured_auth {
        bail!(
            "--url authority `{override_auth}` does not match configured mobile_sync_url \
             authority `{configured_auth}`; update `mobile_sync_url` in config.toml or omit --url"
        );
    }
    Ok(())
}

fn resolve_pair_keys(
    token: Option<String>,
    phone_key: Option<String>,
    auth_key: Option<String>,
) -> Result<(String, String)> {
    match (token, phone_key, auth_key) {
        (Some(token), None, None) => parse_phone_pairing_token(&token),
        (None, Some(raw_phone), Some(raw_auth)) => {
            let phone = parse_phone_key(&raw_phone).context("reading --to phone key")?;
            let (_, auth) = parse_auth_key(&raw_auth).context("reading --auth key")?;
            Ok((phone_key_text(&phone), auth))
        }
        (Some(_), Some(_), _) | (Some(_), _, Some(_)) => {
            bail!("use either --phone or --to/--auth, not both")
        }
        _ => bail!("pass --phone shuvbolt-phone:v1:<dbphone1…>:<dbauth1…> or both --to and --auth"),
    }
}

/// A vault name as a file name: path separators and leading dots dropped.
fn file_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if matches!(c, '/' | '\\' | ':') || c.is_control() {
                '-'
            } else {
                c
            }
        })
        .collect();
    match cleaned.trim_start_matches('.').trim() {
        "" => "vault".to_owned(),
        name => name.to_owned(),
    }
}
