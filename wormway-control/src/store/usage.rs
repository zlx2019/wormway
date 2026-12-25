//! What consumers have used, by the hour.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use super::{Store, StoreError};

/// What rounds a time up to whole seconds, which the database has, when the rest is cut off.
const ALMOST_A_SECOND: Duration = Duration::from_nanos(999_999_999);

/// What was used on a listener by a consumer, or by clients that nobody knows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UsageRecord {
    /// The consumer; empty for clients that nobody knows.
    pub consumer: String,
    /// The listener.
    pub listener: String,
    /// The bytes from the clients.
    pub upload: u64,
    /// The bytes to them.
    pub download: u64,
    /// The connections, or the requests over HTTP.
    pub connections: u64,
}

/// What usage is added up by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsageGroup {
    /// The hour.
    Hour,
    /// The day.
    Day,
    /// The month.
    Month,
    /// The consumer.
    Consumer,
    /// The listener.
    Listener,
}

impl UsageGroup {
    /// Returns what the query calls it.
    fn as_str(self) -> &'static str {
        match self {
            Self::Hour => "hour",
            Self::Day => "day",
            Self::Month => "month",
            Self::Consumer => "consumer",
            Self::Listener => "listener",
        }
    }
}

/// Which usage to add up, and how.
#[derive(Clone, Debug)]
pub struct UsageQuery {
    /// The first moment, which is inside.
    pub since: SystemTime,
    /// The last moment, which is outside.
    pub until: SystemTime,
    /// What it is added up by.
    pub group: UsageGroup,
    /// The seconds that the days and months start before those in UTC.
    pub offset: i64,
    /// Only that of this consumer, or of clients that nobody knows if it is empty.
    pub consumer: Option<String>,
    /// Only that on this listener.
    pub listener: Option<String>,
}

/// Usage added up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageSum {
    /// When the hour, the day or the month started; 1970 unless it is added up by one of them.
    pub time: SystemTime,
    /// Of whom and where; empty where it is added up by something else.
    pub used: UsageRecord,
}

impl Store {
    /// Adds what was `used` to that of the hour that started at `hour`.
    pub async fn save_usage(
        &self,
        hour: SystemTime,
        used: &[UsageRecord],
    ) -> Result<(), StoreError> {
        let failed = "cannot save the usage";
        let used = serde_json::to_string(used).map_err(|e| StoreError::new(failed, e))?;
        // One statement for all, so that either all of it is saved or nothing.
        sqlx::query(
            "INSERT INTO usage (hour, consumer, listener, upload, download, connections) \
             SELECT ?1, value ->> 'consumer', value ->> 'listener', value ->> 'upload', \
                    value ->> 'download', value ->> 'connections' \
             FROM json_each(?2) WHERE true \
             ON CONFLICT DO UPDATE SET upload = upload + excluded.upload, \
                 download = download + excluded.download, \
                 connections = connections + excluded.connections",
        )
        .bind(seconds(hour))
        .bind(used)
        .execute(&self.pool)
        .await
        .map(|_| ())
        .map_err(|e| StoreError::new(failed, e))
    }

    /// Returns the bytes both ways that count towards the quota of each consumer in the period
    /// that started at `since`.
    pub async fn quota_usage(&self, since: SystemTime) -> Result<Vec<(String, u64)>, StoreError> {
        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT consumer, SUM(upload + download) - COALESCE((SELECT used FROM quota_resets \
                 WHERE quota_resets.consumer = usage.consumer AND since = ?1), 0) \
             FROM usage WHERE hour >= ?1 AND consumer != '' GROUP BY consumer",
        )
        .bind(seconds(since))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| StoreError::new("cannot read what counts towards the quotas", e))?;
        Ok(rows
            .into_iter()
            .map(|(name, used)| (name, count(used)))
            .collect())
    }

    /// Has what `consumer` has used until now in the period that started at `since` no longer
    /// count towards its quota.
    pub async fn reset_quota(&self, consumer: &str, since: SystemTime) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT OR REPLACE INTO quota_resets (consumer, since, used) \
             SELECT ?1, ?2, COALESCE(SUM(upload + download), 0) FROM usage \
             WHERE hour >= ?2 AND consumer = ?1",
        )
        .bind(consumer)
        .bind(seconds(since))
        .execute(&self.pool)
        .await
        .map(|_| ())
        .map_err(|e| StoreError::new("cannot reset the quota", e))
    }

    /// Sums up the hours of each day that was over at `before`. The sum of a day stands at its
    /// noon.
    pub async fn sum_up_usage(&self, before: SystemTime) -> Result<(), StoreError> {
        let failed = |e| StoreError::new("cannot sum up the usage of past days", e);
        let mut both = self.pool.begin().await.map_err(failed)?;
        for statement in [
            "INSERT INTO usage (hour, consumer, listener, upload, download, connections) \
             SELECT hour / 86400 * 86400 + 43200 AS noon, consumer, listener, \
                    SUM(upload), SUM(download), SUM(connections) \
             FROM usage WHERE hour < ?1 / 86400 * 86400 AND hour % 86400 != 43200 \
             GROUP BY noon, consumer, listener \
             ON CONFLICT DO UPDATE SET upload = upload + excluded.upload, \
                 download = download + excluded.download, \
                 connections = connections + excluded.connections",
            "DELETE FROM usage WHERE hour < ?1 / 86400 * 86400 AND hour % 86400 != 43200",
        ] {
            sqlx::query(statement)
                .bind(seconds(before))
                .execute(&mut *both)
                .await
                .map_err(failed)?;
        }
        both.commit().await.map_err(failed)
    }

    /// Adds up usage as `query` says, in the order of what it is added up by.
    pub async fn usage(&self, query: &UsageQuery) -> Result<Vec<UsageSum>, StoreError> {
        let rows: Vec<(i64, String, String, i64, i64, i64)> = sqlx::query_as(
            "SELECT CASE ?1 WHEN 'hour' THEN hour \
                 WHEN 'day' THEN unixepoch(hour + ?2, 'unixepoch', 'start of day') - ?2 \
                 WHEN 'month' THEN unixepoch(hour + ?2, 'unixepoch', 'start of month') - ?2 \
                 ELSE 0 END AS time, \
                 CASE ?1 WHEN 'consumer' THEN consumer ELSE '' END AS whom, \
                 CASE ?1 WHEN 'listener' THEN listener ELSE '' END AS place, \
                 SUM(upload), SUM(download), SUM(connections) \
             FROM usage WHERE hour >= ?3 AND hour < ?4 \
                 AND (?5 IS NULL OR consumer = ?5) AND (?6 IS NULL OR listener = ?6) \
             GROUP BY time, whom, place ORDER BY time, whom, place",
        )
        .bind(query.group.as_str())
        .bind(query.offset)
        .bind(seconds(query.since))
        // What is used in the first second of an hour counts for that hour already.
        .bind(seconds(query.until + ALMOST_A_SECOND))
        .bind(&query.consumer)
        .bind(&query.listener)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| StoreError::new("cannot read the usage", e))?;
        let sums = rows.into_iter().map(|row| {
            let (time, consumer, listener, upload, download, connections) = row;
            UsageSum {
                time: UNIX_EPOCH + Duration::from_secs(count(time)),
                used: UsageRecord {
                    consumer,
                    listener,
                    upload: count(upload),
                    download: count(download),
                    connections: count(connections),
                },
            }
        });
        Ok(sums.collect())
    }
}

/// Returns `time` as the database has it: in seconds since 1970.
fn seconds(time: SystemTime) -> i64 {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
}

/// Returns a number of the database that is never below zero.
fn count(number: i64) -> u64 {
    number.try_into().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Midnight in UTC on December 1, 2026.
    const DECEMBER: u64 = 1_796_083_200;
    /// Seconds of an hour.
    const HOUR: u64 = 60 * 60;
    /// Seconds of a day.
    const DAY: u64 = 24 * HOUR;

    /// Returns the moment `seconds` after the start of December 2026.
    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(DECEMBER + seconds)
    }

    /// What `consumer` has used on `listener`.
    fn record(consumer: &str, listener: &str, numbers: [u64; 3]) -> UsageRecord {
        let [upload, download, connections] = numbers;
        UsageRecord {
            consumer: consumer.to_owned(),
            listener: listener.to_owned(),
            upload,
            download,
            connections,
        }
    }

    /// Opens a new database in `dir`.
    async fn open(dir: &tempfile::TempDir) -> Store {
        Store::open(&dir.path().join("wormway.db")).await.unwrap()
    }

    /// Asks for everything of December by `group`.
    fn all_by(group: UsageGroup) -> UsageQuery {
        UsageQuery {
            since: at(0),
            until: at(31 * DAY),
            group,
            offset: 0,
            consumer: None,
            listener: None,
        }
    }

    /// Returns what `query` finds, with the times in hours since the start of December.
    async fn find(store: &Store, query: &UsageQuery) -> Vec<(u64, UsageRecord)> {
        let sums = store.usage(query).await.unwrap().into_iter();
        let hours = |time: SystemTime| match time.duration_since(at(0)) {
            Ok(since) => since.as_secs() / HOUR,
            Err(_) => 0,
        };
        sums.map(|sum| (hours(sum.time), sum.used)).collect()
    }

    /// Usage adds up within an hour, and is found by the hour, the day, the consumer and the
    /// listener, for some time, some consumer and some listener.
    #[tokio::test]
    async fn adds_up_usage() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir).await;
        store.save_usage(at(0), &[]).await.unwrap();
        let alice = record("alice", "web", [1, 2, 3]);
        let nobody = record("", "web", [10, 0, 1]);
        for hour in [0, 0, 23, 24] {
            let used = [alice.clone(), nobody.clone()];
            store.save_usage(at(hour * HOUR), &used).await.unwrap();
        }
        let bob = record("bob", "it's \"odd\"", [0, 7, 1]);
        store.save_usage(at(DAY), &[bob]).await.unwrap();

        let by_hour = find(&store, &all_by(UsageGroup::Hour)).await;
        let expected = [
            (0, record("", "", [22, 4, 8])),
            (23, record("", "", [11, 2, 4])),
            (24, record("", "", [11, 9, 5])),
        ];
        assert_eq!(by_hour, expected);
        let by_day = find(&store, &all_by(UsageGroup::Day)).await;
        let expected = [
            (0, record("", "", [33, 6, 12])),
            (24, record("", "", [11, 9, 5])),
        ];
        assert_eq!(by_day, expected);
        let by_consumer = find(&store, &all_by(UsageGroup::Consumer)).await;
        let expected = [
            (0, record("", "", [40, 0, 4])),
            (0, record("alice", "", [4, 8, 12])),
            (0, record("bob", "", [0, 7, 1])),
        ];
        assert_eq!(by_consumer, expected);
        let by_listener = find(&store, &all_by(UsageGroup::Listener)).await;
        let expected = [
            (0, record("", "it's \"odd\"", [0, 7, 1])),
            (0, record("", "web", [44, 8, 16])),
        ];
        assert_eq!(by_listener, expected);

        let some = UsageQuery {
            until: at(24 * HOUR),
            consumer: Some("alice".to_owned()),
            listener: Some("web".to_owned()),
            ..all_by(UsageGroup::Month)
        };
        let expected = [(0, record("", "", [3, 6, 9]))];
        assert_eq!(find(&store, &some).await, expected);
        let later = UsageQuery {
            until: some.until + Duration::from_millis(1),
            ..some
        };
        let expected = [(0, record("", "", [4, 8, 12]))];
        assert_eq!(find(&store, &later).await, expected);
        let nobody = UsageQuery {
            since: at(1),
            consumer: Some(String::new()),
            ..all_by(UsageGroup::Consumer)
        };
        let expected = [(0, record("", "", [20, 0, 2]))];
        assert_eq!(find(&store, &nobody).await, expected);
        let elsewhere = UsageQuery {
            listener: Some("other".to_owned()),
            ..all_by(UsageGroup::Hour)
        };
        assert!(find(&store, &elsewhere).await.is_empty());
    }

    /// Days and months can start before or after those in UTC.
    #[tokio::test]
    async fn starts_days_elsewhere() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir).await;
        for hour in [15, 16, 40] {
            let used = [record("", "web", [1, 0, 0])];
            store.save_usage(at(hour * HOUR), &used).await.unwrap();
        }
        // In UTC+8 the second of December starts at 16:00 of the first.
        let mut query = UsageQuery {
            offset: 8 * 3600,
            ..all_by(UsageGroup::Day)
        };
        let days = store.usage(&query).await.unwrap();
        let days: Vec<_> = days.iter().map(|day| (day.time, day.used.upload)).collect();
        let midnight = at(16 * HOUR);
        let day = Duration::from_secs(DAY);
        assert_eq!(
            days,
            [(midnight - day, 1), (midnight, 1), (midnight + day, 1)]
        );
        query.group = UsageGroup::Month;
        let months = store.usage(&query).await.unwrap();
        assert_eq!(months.len(), 1);
        assert_eq!(months[0].time, at(0) - Duration::from_secs(8 * HOUR));
    }

    /// What counts towards a quota is what was used since the start of its period and since the
    /// last reset in it.
    #[tokio::test]
    async fn counts_towards_quotas() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir).await;
        let save = async |hour: u64, bytes: u64| {
            let used = ["alice", "bob", ""].map(|name| record(name, "web", [bytes, bytes, 0]));
            store.save_usage(at(hour * HOUR), &used).await.unwrap();
        };
        let used = async |since: u64| {
            let mut used = store.quota_usage(at(since)).await.unwrap();
            used.sort();
            used
        };
        let both = |alice, bob| vec![("alice".to_owned(), alice), ("bob".to_owned(), bob)];
        save(0, 1).await;
        save(24, 10).await;
        assert_eq!(used(0).await, both(22, 22));
        assert_eq!(used(DAY).await, both(20, 20));
        assert_eq!(used(2 * DAY).await, []);

        store.reset_quota("alice", at(0)).await.unwrap();
        store.reset_quota("carol", at(0)).await.unwrap();
        save(24, 100).await;
        assert_eq!(used(0).await, both(200, 222));
        assert_eq!(used(DAY).await, both(220, 220), "another period");
        store.reset_quota("alice", at(0)).await.unwrap();
        assert_eq!(used(0).await, both(0, 222));
        store.reset_quota("alice", at(DAY)).await.unwrap();
        assert_eq!(used(DAY).await, both(0, 220));
        save(47, 5).await;
        assert_eq!(used(DAY).await, both(10, 230));
    }

    /// The hours of days that are long past become one, which counts as before; summing up again
    /// changes nothing.
    #[tokio::test]
    async fn sums_up_past_days() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir).await;
        for hour in [0, 11, 12, 23, 24, 47, 48, 60] {
            let used = ["alice", ""].map(|name| record(name, "web", [1 << (hour / 6), 1, 1]));
            store.save_usage(at(hour * HOUR), &used).await.unwrap();
        }
        let by_day = find(&store, &all_by(UsageGroup::Day)).await;
        let by_consumer = find(&store, &all_by(UsageGroup::Consumer)).await;
        let counted = store.quota_usage(at(DAY)).await.unwrap();
        for _ in 0..2 {
            // The third day is not over yet.
            store.sum_up_usage(at(2 * DAY + 5)).await.unwrap();
            let hours = find(&store, &all_by(UsageGroup::Hour)).await;
            let hours: Vec<_> = hours.iter().map(|(hour, _)| *hour).collect();
            assert_eq!(hours, [12, 36, 48, 60]);
            assert_eq!(find(&store, &all_by(UsageGroup::Day)).await, by_day);
            assert_eq!(
                find(&store, &all_by(UsageGroup::Consumer)).await,
                by_consumer
            );
            assert_eq!(store.quota_usage(at(DAY)).await.unwrap(), counted);
        }
    }
}
