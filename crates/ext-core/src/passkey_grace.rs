use std::collections::BTreeMap;
use std::time::Duration;

use deadbolt_core::VaultId;
use deadbolt_proto::daemon::MAX_PASSKEY_VERIFY_GRACE_SECS;
use n0_future::time::Instant;

pub(crate) const SETTING: &str = "ext/passkey-verify-grace-secs";
const CLOCK_DIVERGENCE: Duration = Duration::from_secs(2);

pub(crate) fn valid_seconds(seconds: u64) -> bool {
    matches!(seconds, 0 | 60 | 300 | 900 | MAX_PASSKEY_VERIFY_GRACE_SECS)
}

pub(crate) type Sample = (Instant, Duration);

#[derive(Default)]
pub(crate) struct PasskeyGrace {
    proofs: BTreeMap<VaultId, (Sample, Duration)>,
    last: Option<Sample>,
}

impl PasskeyGrace {
    pub(crate) fn clear(&mut self) {
        *self = Self::default();
    }

    pub(crate) fn record(
        &mut self,
        vaults: impl IntoIterator<Item = VaultId>,
        seconds: u64,
        now: Sample,
    ) {
        if self.expire(seconds, now) && seconds != 0 {
            let window = Duration::from_secs(seconds);
            self.proofs
                .extend(vaults.into_iter().map(|id| (id, (now, window))));
        }
    }

    /// Compare elapsed times from each proof, not the previous check. Sleep
    /// that paused the monotonic clock or a wall-clock adjustment affects all vaults.
    pub(crate) fn expire(&mut self, seconds: u64, now: Sample) -> bool {
        if now.1.is_zero()
            || self
                .last
                .is_some_and(|last| now.0 < last.0 || now.1 < last.1)
        {
            self.clear();
            return false;
        }
        self.last = Some(now);
        let current = Duration::from_secs(seconds);
        let mut diverged = false;
        self.proofs.retain(|_, &mut (at, stored)| {
            let (Some(mono), Some(wall)) =
                (now.0.checked_duration_since(at.0), now.1.checked_sub(at.1))
            else {
                return false;
            };
            diverged |= mono.abs_diff(wall) >= CLOCK_DIVERGENCE;
            let window = stored.min(current);
            mono < window && wall < window
        });
        if diverged {
            self.proofs.clear();
        }
        true
    }

    pub(crate) fn contains(&self, vault: &VaultId) -> bool {
        self.proofs.contains_key(vault)
    }
}
