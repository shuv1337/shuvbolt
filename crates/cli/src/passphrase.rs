//! Setting and changing the passphrase for this device.

use crate::{
    client,
    paths::Paths,
    prompt,
    protocol::{Command, ErrorCode},
};
use anyhow::Result;

pub(super) async fn setup(
    paths: &Paths,
    device_name: Option<String>,
    from_stdin: bool,
) -> Result<()> {
    let passphrase = prompt::passphrase(from_stdin, true)?;
    let device_name = prompt::device_name(device_name);
    client::simple(
        paths,
        Command::Setup {
            passphrase: passphrase.into(),
            device_name,
        },
    )
    .await?;
    Ok(())
}

pub(super) async fn change(paths: &Paths, from_stdin: bool) -> Result<()> {
    if !from_stdin && prompt::interactive() {
        let status = client::ensure_running(paths).await?;
        if !status.initialized {
            return Err(deadbolt_engine::fail(
                ErrorCode::NotInitialized,
                "this device is not set up; run `shuvbolt init` or `shuvbolt join`",
            ));
        }
        if !status.unlocked {
            return Err(deadbolt_engine::fail(
                ErrorCode::Locked,
                "locked: run `shuvbolt unlock`",
            ));
        }
    }
    let (current, new_passphrase) = prompt::passphrase_change(from_stdin)?;
    if from_stdin {
        client::ensure_running(paths).await?;
    }
    // A locked store must refuse the change. An inline unlock would also
    // try to read another passphrase from the same input.
    client::simple(
        paths,
        Command::ChangePassphrase {
            current: current.into(),
            new_passphrase: new_passphrase.into(),
        },
    )
    .await?;
    println!("passphrase changed on this device");
    Ok(())
}
