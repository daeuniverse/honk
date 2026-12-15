use super::AuthorizedSubscription;
use std::time::Duration;
use tokio::time::Instant;

const RETRY_BASE: Duration = Duration::from_secs(30);
const RETRY_MAX: Duration = Duration::from_secs(600);

pub(super) enum ProviderSchedule {
    Deferred,
    RefreshEligible(Option<Instant>),
}

pub(super) struct Provider {
    pub(super) authorized: AuthorizedSubscription,
    pub(super) schedule: ProviderSchedule,
    pub(super) failures: u32,
    pub(super) needs_first_fetch: bool,
}

impl Provider {
    pub(super) fn new(authorized: AuthorizedSubscription) -> Self {
        let mut provider = Self {
            authorized,
            schedule: ProviderSchedule::RefreshEligible(None),
            failures: 0,
            needs_first_fetch: true,
        };
        provider.reset_deadline(Instant::now());
        provider
    }

    #[cfg(feature = "native-api")]
    pub(super) fn due_on_resume(&mut self, now: Instant) -> bool {
        match self.schedule {
            ProviderSchedule::Deferred => false,
            ProviderSchedule::RefreshEligible(Some(due)) if due <= now => {
                self.reset_deadline(now);
                true
            }
            ProviderSchedule::RefreshEligible(_) => self.needs_first_fetch,
        }
    }

    pub(super) fn reset_deadline(&mut self, now: Instant) {
        match &mut self.schedule {
            ProviderSchedule::RefreshEligible(next) => {
                let interval = Duration::from_secs(self.authorized.subscription.update_interval);
                let delay = if self.failures == 0 {
                    interval
                } else {
                    RETRY_BASE
                        .saturating_mul(1u32 << (self.failures - 1).min(8))
                        .min(RETRY_MAX)
                        .min(interval)
                };
                *next = (!interval.is_zero())
                    .then(|| now.checked_add(delay))
                    .flatten();
            }
            ProviderSchedule::Deferred => {}
        }
    }

    pub(super) fn restart_deadline(&mut self, now: Instant) {
        if self.failures == 0 {
            self.reset_deadline(now);
        }
    }

    pub(super) fn finished(&mut self, now: Instant, error: Option<&str>) {
        if matches!(self.schedule, ProviderSchedule::Deferred) {
            return;
        }
        if error == Some("supervisor_stopped") {
            return;
        }
        self.needs_first_fetch = false;
        let retry = matches!(error, Some("fetch_failed" | "route_unavailable"));
        if retry || self.failures != 0 {
            self.failures = if retry {
                self.failures.saturating_add(1)
            } else {
                0
            };
            self.reset_deadline(now);
        }
    }
}
