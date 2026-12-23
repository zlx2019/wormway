//! The storage of what consumers use: it lives in the database of the control plane.

use std::collections::HashMap;
use std::time::{Duration, SystemTime};

use wormway_accounts::{UsageStore, Used};
use wormway_control::{Store, UsageRecord};
use wormway_core::config::Name;
use wormway_runtime::{BoxError, BoxFuture};

/// How long usage is known by the hour, and after that by the day: longer than any period of a
/// quota.
const HOURS_KEPT: Duration = Duration::from_secs(35 * 24 * 60 * 60);
/// How often the days that are over for that long are summed up.
const SUM_UP_EVERY: Duration = Duration::from_secs(24 * 60 * 60);

/// Keeps what consumers use in the database.
pub struct UsageDatabase(pub Store);

impl UsageStore for UsageDatabase {
    /// Adds to the rows of the hour.
    fn save<'a>(
        &'a self,
        hour: SystemTime,
        used: &'a [Used],
    ) -> BoxFuture<'a, Result<(), BoxError>> {
        let record = |used: &Used| UsageRecord {
            consumer: used
                .consumer
                .as_ref()
                .map(Name::to_string)
                .unwrap_or_default(),
            listener: used.listener.to_string(),
            upload: used.up,
            download: used.down,
            connections: used.connections,
        };
        Box::pin(async move {
            let records: Vec<_> = used.iter().map(record).collect();
            Ok(self.0.save_usage(hour, &records).await?)
        })
    }

    /// Adds the rows up. Only valid names are ever saved, so a name that does not parse cannot
    /// come up.
    fn used_since(&self, since: SystemTime) -> BoxFuture<'_, Result<HashMap<Name, u64>, BoxError>> {
        Box::pin(async move {
            let used = self.0.quota_usage(since).await?.into_iter();
            Ok(used
                .filter_map(|(name, bytes)| Some((name.parse().ok()?, bytes)))
                .collect())
        })
    }

    /// Notes what the rows add up to now.
    fn reset_quota<'a>(
        &'a self,
        consumer: &'a Name,
        since: SystemTime,
    ) -> BoxFuture<'a, Result<(), BoxError>> {
        Box::pin(async move { Ok(self.0.reset_quota(consumer.as_str(), since).await?) })
    }
}

/// Sums up the usage of the days in `store` that are long over, now and once a day.
pub async fn sum_up(store: Store) {
    let mut days = tokio::time::interval(SUM_UP_EVERY);
    loop {
        days.tick().await;
        let before = SystemTime::now() - HOURS_KEPT;
        if let Err(error) = store.sum_up_usage(before).await {
            let error = anyhow::Error::from(error);
            tracing::warn!("{error:#}, trying again tomorrow");
        }
    }
}
