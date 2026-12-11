//! Self-update is disabled in Shuvbolt. The debug-only fixture feature
//! exercises the retained upstream updater protocol against loopback servers.

mod extension;
mod install;
mod method;
mod notice;
mod protocol;
mod replace;
mod report;
mod service;
mod state;

pub use self::extension::extension_dir_ok;
pub(crate) use self::extension::{
    extension_version_in, registered_extension_dirs, registered_extension_version,
};
pub use self::install::{Checked, Etags, UpdateArgs, available, run};
pub use self::notice::notice;
pub(crate) use self::protocol::build_channel;

#[cfg(test)]
#[cfg(unix)]
use anyhow::Result;
#[cfg(test)]
#[cfg(unix)]
use std::collections::BTreeMap;
#[cfg(test)]
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(test)]
#[cfg(unix)]
use std::process::Command;
#[cfg(test)]
#[cfg(unix)]
use url::Url;

#[cfg(test)]
#[cfg(unix)]
use crate::protocol::UpdateInfo;

#[cfg(test)]
#[cfg(unix)]
use self::extension::{
    EXTENSION_LIMIT, EXTENSION_MARKER, MANIFEST_LIMIT, extension_version, manifest_version,
    unpack_extension,
};
#[cfg(test)]
#[cfg(unix)]
use self::install::{
    OUTPUT_LINES, npm_from_release, output_tail, platform_package, served_by_npm, static_for,
    upgrade_failure, user_link,
};
#[cfg(test)]
#[cfg(unix)]
use self::method::{
    CASKROOMS, Install, Manager, PACKAGE, PLATFORM_PACKAGES, classify, installed_with,
    lists_package, manager_order, package_of, upgrade_command,
};
#[cfg(test)]
#[cfg(unix)]
use self::notice::{NOTICE_EVERY, notice_due, notice_line};
#[cfg(test)]
#[cfg(unix)]
use self::protocol::{Decision, Reason, Running, Target, decide, rollout_bucket};
#[cfg(test)]
#[cfg(unix)]
use self::replace::{
    CODESIGN, check_app_zip, link_inside, pax_path, requirement, root_may_update, satisfies,
    signature_required, swap, unpack_cli, verify_cli_signatures,
};
#[cfg(test)]
#[cfg(unix)]
use self::service::{SERVICE, SERVICE_OVERRIDE, file_url, loopback_or};
#[cfg(test)]
#[cfg(unix)]
use self::state::{UpdateState, check_sequence};

/// No fork team is configured for automated replacement.
const APP_REQUIREMENT: &str = include_str!("../../app/update-requirement.txt");

#[cfg(test)]
#[cfg(unix)]
mod conformance_tests;
#[cfg(test)]
#[cfg(unix)]
mod tests;
