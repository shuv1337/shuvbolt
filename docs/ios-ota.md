# Private Shuvbolt iOS releases

Run from the repository root on `shuvbot` at the clean, reviewed `shuv/dev`
revision used to build the artifact. The helper records `HEAD`. This manual
ad hoc channel at https://ota.shuv.app costs $0 in NoMac time. Xcode Cloud
and automated fork publishing stay disabled.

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

Use stable Rust with the `aarch64-apple-ios` target, Bun, XcodeGen and
locally installed signing assets for each target. Set `previous` to the
highest published Shuvbolt ad hoc build (0 only for the first release).
Choose an unused higher integer for all targets. Never pass
`-allowProvisioningUpdates`. The build script adds Rust and Homebrew tools for generation. Keep Xcode's archive and export
PATH system-only so it uses Apple's rsync.

```bash
previous=0  # first release only
build=4     # example
archive="$HOME/Library/Developer/Xcode/Archives/Shuvbolt-$build.xcarchive"
export DEVELOPER_DIR=/Applications/Xcode-27.1.0.app/Contents/Developer
lock="$HOME/.local/bin/shuvbot-build-lock"
"$lock" -- env PATH=/usr/bin:/bin:/usr/sbin:/sbin ios/scripts/build.sh --device
"$lock" -- env PATH=/usr/bin:/bin:/usr/sbin:/sbin /usr/bin/xcodebuild archive \
  -project ios/Deadbolt.xcodeproj -scheme Deadbolt -configuration Release \
  -destination 'generic/platform=iOS' -archivePath "$archive" CURRENT_PROJECT_VERSION="$build"
```

## Verify and publish

```bash
release=(--devices "$devices" --previous-build "$previous" --archive "$archive" --profiles "$profiles")
ios/scripts/ota-release.sh "${release[@]}" --dry-run
```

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
