# Shuvbolt

Shuvbolt is an alpha, local-first password manager in Rust, forked from
[anomalyco/deadbolt](https://github.com/anomalyco/deadbolt). Your devices sync
directly over [iroh](https://www.iroh.computer); a new device joins by pairing
from one you already have. See the [fork contract](FORK_CONTRACT.md) and
[upstream sync instructions](UPSTREAM_SYNC.md).

## Build and install

Shuvbolt has no hosted installer, release channel, or self-update. Clone
`shuv1337/shuvbolt`, check out `shuv/dev`, and use stable Rust. Before switching
an existing installation, see [the transition notes](FORK_CONTRACT.md#client-transition).

### Linux

```sh
cargo build --release --locked -p deadbolt-cli --bin shuvbolt
install -d ~/.local/bin
install -m 755 target/release/shuvbolt ~/.local/bin/
# Optional desktop app:
cargo build --release --locked -p deadbolt-app --bin shuvbolt-ui
install -m 755 target/release/shuvbolt-ui ~/.local/bin/
```

Run `shuvbolt app` to open the installed app; `shuvbolt desktop install`
registers it with the launcher.

### macOS

For the standalone CLI, install `deadbolt-enclave` from the **same build**
beside `shuvbolt`. The CLI verifies the helper against the pin built into it.

```sh
cargo build --release --locked -p deadbolt-cli --bin shuvbolt
install -d ~/.local/bin
install -m 755 target/release/shuvbolt target/release/deadbolt-enclave ~/.local/bin/
```

Or build `Shuvbolt.app` with `crates/app/scripts/bundle.sh` on macOS and use
`Shuvbolt.app/Contents/Helpers/shuvbolt`. Production Touch ID and AutoFill
require fork signing and provisioning.

### Windows

Build from a Visual Studio developer shell with Rust and the Windows SDK:

```powershell
cargo build --release --locked -p deadbolt-cli -p deadbolt-app
.\target\release\shuvbolt.exe app
```

The desktop executable is `shuvbolt-ui.exe`. Windows Hello uses the
`deadbolt-hello.exe` helper from that same build. The upstream installer,
Scoop, and WinGet manifests are not Shuvbolt distribution channels.

### First run

If you installed in `~/.local/bin`, put it on `PATH`.

Create a vault with `shuvbolt init` or choose **Create a vault** in the app.
To pair another device, run `shuvbolt devices add` or open **Devices › Add device**
on an enrolled device. Enter the code in **Join** or run `shuvbolt join <code>`
on the new device. A code works once, for five minutes.

To change the passphrase on this device, unlock it and run
`shuvbolt passphrase` (alias `passwd`). For automation, use
`shuvbolt passphrase --passphrase-stdin` with the current passphrase on the
first line and the new one on the second. On iOS, choose **Settings › Locking ›
Change passphrase…**. Biometric enrollment and other devices stay unchanged.

## Browser extension

Build with Bun, the `wasm32-unknown-unknown` Rust target, and the version of
`wasm-bindgen` pinned in `crates/ext-core/Cargo.toml`:

```sh
(cd extension && bun install --frozen-lockfile && bun run build)
```

In a supported Chromium-based browser, open `chrome://extensions`, turn on
**Developer mode**, and **Load unpacked** from `extension/dist`. The fork and
upstream share the same extension ID; use one per profile. Rebuild and reload
the unpacked extension after updating your checkout.
The browser is a separate Shuvbolt device with its own vault copy and passphrase.
Create or join a vault from its first-run screen.

## Secrets and Send

The secret URI scheme is still `deadbolt://`. Use `shuvbolt run`, `inject`, or
`read` with these references:

```sh
shuvbolt run --env GH_TOKEN=deadbolt://personal/GitHub/token -- gh api user
shuvbolt inject -i config.tpl -o config.json
```

`shuvbolt activity` lists resolves, never values. Lock the vault when away.
`shuvbolt send ./report.pdf` creates a one-time link. The existing
`https://deadbolt.pw/r` receiver remains the default; `shuvbolt receive` also
works without a vault or daemon.

## Reference

- [Vault design](docs/design.md) and [simulation](docs/simulation.md)
- [Desktop app](docs/app.md), [Autofill](docs/autofill.md), and [secrets](docs/secrets.md)
- [Send](docs/send.md) and [upstream release design](docs/releasing.md)

The reference docs describe upstream design and may show upstream commands.
Do not use upstream distribution channels to install or update Shuvbolt.
[Report fork issues here](https://github.com/shuv1337/shuvbolt/issues).
