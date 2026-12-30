# Private Shuvbolt iOS releases

Build from the repository root on `shuvbot` at a clean, reviewed `shuv/dev`
revision. This manual ad hoc channel at https://ota.shuv.app costs $0 in
NoMac time. Xcode Cloud and automated fork publishing stay disabled.

## Prepare signing and access

Use the installed `ios-ota-release`, Node, jq and authenticated `executor-v2`.
Keep all private inputs outside Git. Set `umask 077` before creating files.

- `~/.config/shuv-secrets/shuvbolt-devices.json` is a mode `0600` JSON array
  of unique, approved UDID strings. Register and enable each device first.
- `~/.config/shuv-secrets/ios-ota-r2.env` is a mode `0600` file containing
  `R2_ENDPOINT`, `R2_BUCKET`, `R2_REGION`, `R2_ACCESS_KEY_ID` and
  `R2_SECRET_ACCESS_KEY`. Pass its path only. Never source or print it.
- For ASC, set `ASC_KEY_ID`, `ASC_ISSUER_ID` and `ASC_PRIVATE_KEY_PATH`
  (path to a `0600` .p8 file). Set `CERTIFICATE_ID` to the ASC resource ID
  for the installed Apple Distribution certificate with its private key.
  Never log keys, capability tokens or token-bearing manifest URLs.

```bash
set -euo pipefail
umask 077
private="$HOME/.config/shuv-secrets"
devices="$private/shuvbolt-devices.json"
profiles="$private/shuvbolt-profiles.json"
export IOS_OTA_R2_ENV="$private/ios-ota-r2.env"
manifest=ios/ota-manifest.json
ios-ota-release validate "$manifest"
ios-ota-release preflight --slug shuvbolt --channel adhoc
asc=(--manifest "$manifest" --devices "$devices" --certificate-id "${CERTIFICATE_ID:?}")
ios-ota-release asc-ensure "${asc[@]}" --dry-run
```

Review the plan for team `7H54B326YZ` and all four explicit IDs. Confirm the
App Group, Keychain groups, AutoFill, complete data protection and push
capabilities from [the manifest](../ios/ota-manifest.json) are configured
on the corresponding IDs before issuing profiles. Controls has no custom
entitlements. Stop on drift. Never strip entitlements to make export pass.

**ASC write** — Only after approval, create missing IDs/profiles or reuse
matching ones. The command neither replaces profiles nor installs them.
Save the four bundle ID → profile name mappings and install the matching
profiles locally. If everything already exists, use `--dry-run` instead of
`--apply` below and confirm every action is `reuse`.

```bash
mapping=$(ios-ota-release asc-ensure "${asc[@]}" --apply |
  jq -e '.profiles | map({key: .identifier, value: .name}) | from_entries')
printf '%s\n' "$mapping" > "$profiles"
ios-ota-release export-options "$manifest" "$profiles" >/dev/null
```

## Archive locally

Run signing, archiving and export in the logged-in Aqua GUI session on
`shuvbot`. An unattached headless SSH session can leave `codesign` unable
to access the Apple Distribution private key in the login keychain.

The project uses automatic signing. Before archiving, verify the Apple
Development identity and matching local development profiles for all four
targets in Xcode, or configure manual signing per target. Export uses the
explicit ad hoc profiles and Apple Distribution certificate. Never pass
`-allowProvisioningUpdates`.

Use stable Rust with the `aarch64-apple-ios` target, Bun and XcodeGen. Set
`previous` to the highest published Shuvbolt ad hoc build (0 only for the
first release). Choose an unused higher integer for all targets. Hold one
lock through generation and archive. Keep Bun available for generation and
use the system PATH for Xcode and the release helper's OTA subprocesses.

```bash
previous=0  # first release only
build=4     # example
archive="$HOME/Library/Developer/Xcode/Archives/Shuvbolt-$build.xcarchive"
export DEVELOPER_DIR=/Applications/Xcode-27.1.0.app/Contents/Developer
"$HOME/.local/bin/shuvbot-build-lock" -- /bin/bash -eu -c '
  export PATH=/usr/bin:/bin:/usr/sbin:/sbin
  changes=$(git status --porcelain)
  [[ -z $changes ]] || { echo "Build requires a clean checkout" >&2; exit 1; }
  sha=$(git rev-parse --verify HEAD)
  PATH="$HOME/.bun/bin:$PATH" ios/scripts/build.sh --device
  /usr/bin/xcodebuild archive -project ios/Deadbolt.xcodeproj \
    -scheme Deadbolt -configuration Release -destination generic/platform=iOS \
    -archivePath "$1" CURRENT_PROJECT_VERSION="$2"
  echo "$sha" > "$1.git-sha"
' shuvbolt-archive "$archive" "$build"
```

## Verify and publish

```bash
sha=$(cat "$archive.git-sha")
release=(--devices "$devices" --previous-build "$previous" --git-sha "$sha"
         --archive "$archive" --profiles "$profiles")
ios/scripts/ota-release.sh "${release[@]}" --dry-run
```

Keep the recorded 40-digit commit SHA with the archive and any exported
IPA. Pass that SHA for an earlier build, even if the current checkout is
clean. The helper checks the SHA's format and trusts the supplied value.
Omit `--git-sha` only for a build of the current `HEAD`. The helper refuses
that fallback when `git status --porcelain` reports any changes.

The archive dry run checks signatures, device coverage, build numbers and
the export plan without exporting or uploading. A development-signed archive
can pass with development APNs. Distribution signing expands the Keychain
prefix to `7H54B326YZ.` and requires production APNs. The CLI verifies the
final signed IPA against all four entitlement sets before upload. For an
already exported IPA replace both `--archive` and `--profiles` with
`--ipa /absolute/path/Shuvbolt.ipa` and repeat the dry run.

**Live publish** — After release approval run `ios/scripts/ota-release.sh "${release[@]}"`.
The CLI locks archive export, uploads the immutable IPA to R2, publishes
the release, tests download and revokes its smoke link. Check the latest
build on https://ota.shuv.app before retrying any failure. A failed smoke
test can leave a published release or an uploaded object.
