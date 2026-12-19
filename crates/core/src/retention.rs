//! Retention policies (Phase 17): keep-last / keep-daily /
//! keep-weekly / keep-monthly (grandfather-father-son), with a
//! dry-run prune plan. The planning function is pure: it takes
//! snapshot metadata and a policy and returns which snapshots to
//! keep (and why) and which to prune. Deletion lives in the local
//! and remote stores, always behind an explicit `--apply`.
//!
//! Safety rules, enforced here so every caller inherits them:
//!
//! - Planning is **per device** (device id, falling back to device
//!   name): one device's snapshots never cause another's to prune.
//! - The newest snapshot of each device is **always** kept, even
//!   with an all-zero policy.
//! - An all-zero policy prunes nothing except... nothing: with no
//!   keep counts configured the plan keeps everything (the newest
//!   rule is then redundant). Pruning only happens when the user
//!   configured at least one keep count. Note the config default
//!   `keep_snapshots` (30 server / 90 personal) feeds `keep_last`,
//!   so a default config does prune beyond that many.
//!
//! Buckets are UTC calendar days / ISO-8601 weeks / calendar
//! months derived from `created_unix`.

use crate::Snapshot;
use std::collections::BTreeMap;

/// How many snapshots to keep per device under each rule.
/// `0` disables that rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RetentionPolicy {
    /// Keep the N newest snapshots.
    pub keep_last: u32,
    /// Keep the newest snapshot of each of the last N days that
    /// have snapshots.
    pub keep_daily: u32,
    /// Keep the newest snapshot of each of the last N ISO weeks
    /// that have snapshots.
    pub keep_weekly: u32,
    /// Keep the newest snapshot of each of the last N calendar
    /// months that have snapshots.
    pub keep_monthly: u32,
}

impl RetentionPolicy {
    pub fn is_disabled(&self) -> bool {
        self.keep_last == 0
            && self.keep_daily == 0
            && self.keep_weekly == 0
            && self.keep_monthly == 0
    }

    pub fn describe(&self) -> String {
        format!(
            "keep-last={} keep-daily={} keep-weekly={} keep-monthly={}",
            self.keep_last, self.keep_daily, self.keep_weekly, self.keep_monthly
        )
    }
}

/// One snapshot's fate in a retention plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionDecision {
    pub snapshot_id: String,
    pub device: String,
    pub created_unix: u64,
    pub keep: bool,
    /// Why it is kept (`newest`, `keep-last`, `daily 2026-12-18`,
    /// ...) or `prune` when it is not.
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetentionPlan {
    pub decisions: Vec<RetentionDecision>,
}

impl RetentionPlan {
    pub fn keep_ids(&self) -> Vec<&str> {
        self.decisions.iter().filter(|d| d.keep).map(|d| d.snapshot_id.as_str()).collect()
    }
    pub fn prune_ids(&self) -> Vec<&str> {
        self.decisions.iter().filter(|d| !d.keep).map(|d| d.snapshot_id.as_str()).collect()
    }
}

/// Plan retention for a set of snapshots (any devices, any order).
/// Decisions come back newest-first per device, devices in name
/// order, so dry-run output is stable.
pub fn plan_retention(snapshots: &[Snapshot], policy: &RetentionPolicy) -> RetentionPlan {
    let mut by_device: BTreeMap<String, Vec<&Snapshot>> = BTreeMap::new();
    for snapshot in snapshots {
        let device = snapshot
            .device_id
            .clone()
            .unwrap_or_else(|| snapshot.device_name.clone());
        by_device.entry(device).or_default().push(snapshot);
    }

    let mut decisions = Vec::new();
    for (device, mut snaps) in by_device {
        // Newest first; id breaks same-second ties deterministically
        // (ids embed creation time + nanos, so this is chronological).
        snaps.sort_by(|a, b| b.order_key().cmp(&a.order_key()));
        let mut reasons: BTreeMap<String, String> = BTreeMap::new();
        let mark = |id: &str, reason: String, reasons: &mut BTreeMap<String, String>| {
            reasons.entry(id.to_string()).or_insert(reason);
        };

        if policy.is_disabled() {
            for snap in &snaps {
                mark(&snap.id, "retention disabled".into(), &mut reasons);
            }
        } else {
            if let Some(newest) = snaps.first() {
                mark(&newest.id, "newest (always kept)".into(), &mut reasons);
            }
            for snap in snaps.iter().take(policy.keep_last as usize) {
                mark(&snap.id, "keep-last".into(), &mut reasons);
            }
            mark_buckets(&snaps, policy.keep_daily, day_key, "daily", &mut reasons);
            mark_buckets(&snaps, policy.keep_weekly, week_key, "weekly", &mut reasons);
            mark_buckets(&snaps, policy.keep_monthly, month_key, "monthly", &mut reasons);
        }

        for snap in snaps {
            let (keep, reason) = match reasons.get(snap.id.as_str()) {
                Some(reason) => (true, reason.clone()),
                None => (false, "prune".to_string()),
            };
            decisions.push(RetentionDecision {
                snapshot_id: snap.id.clone(),
                device: device.clone(),
                created_unix: snap.created_unix,
                keep,
                reason,
            });
        }
    }
    RetentionPlan { decisions }
}

/// Keep the newest snapshot in each of the first `count` buckets
/// (snaps are newest-first, so the first snapshot seen per bucket
/// is that bucket's newest).
fn mark_buckets(
    snaps: &[&Snapshot],
    count: u32,
    key: fn(u64) -> String,
    label: &str,
    reasons: &mut BTreeMap<String, String>,
) {
    if count == 0 {
        return;
    }
    let mut seen: Vec<String> = Vec::new();
    for snap in snaps {
        let bucket = key(snap.created_unix);
        if !seen.contains(&bucket) {
            if seen.len() >= count as usize {
                break;
            }
            seen.push(bucket.clone());
            reasons
                .entry(snap.id.clone())
                .or_insert_with(|| format!("{label} {bucket}"));
        }
    }
}

/// Civil (year, month, day) for a unix timestamp, UTC.
/// Howard Hinnant's civil-from-days algorithm.
pub fn civil_from_unix(unix_secs: u64) -> (i64, u32, u32) {
    let days = (unix_secs / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Days since 1970-01-01 for a civil date (inverse of the above).
pub fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn day_key(unix_secs: u64) -> String {
    let (y, m, d) = civil_from_unix(unix_secs);
    format!("{y:04}-{m:02}-{d:02}")
}

fn month_key(unix_secs: u64) -> String {
    let (y, m, _) = civil_from_unix(unix_secs);
    format!("{y:04}-{m:02}")
}

/// ISO-8601 week key `YYYY-Www` (weeks start Monday; week 1 holds
/// the year's first Thursday).
fn week_key(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    // 1970-01-01 was a Thursday. Weekday Mon=0..Sun=6:
    let weekday = (days + 3).rem_euclid(7);
    // Thursday of this week determines the ISO year.
    let thursday = days + (3 - weekday);
    let (iso_year, _, _) = civil_from_unix((thursday.max(0) as u64) * 86_400);
    let jan1 = days_from_civil(iso_year, 1, 1);
    let week = (thursday - jan1) / 7 + 1;
    format!("{iso_year:04}-W{week:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Profile, Snapshot};

    fn snap(id: &str, created: u64, device: &str) -> Snapshot {
        Snapshot {
            id: id.into(),
            created_unix: created,
            profile: Profile::Personal,
            device_name: device.into(),
            device_id: None,
            parent_id: None,
            encrypted: false,
            key_generation: None,
            files: Vec::new(),
        }
    }

    /// Unix time for a UTC date at noon.
    fn at(year: i64, month: u32, day: u32) -> u64 {
        (days_from_civil(year, month, day) as u64) * 86_400 + 43_200
    }

    #[test]
    fn civil_roundtrip_and_known_dates() {
        assert_eq!(civil_from_unix(0), (1970, 1, 1));
        assert_eq!(civil_from_unix(at(2026, 12, 18)), (2026, 12, 18));
        assert_eq!(civil_from_unix(at(2024, 2, 29)), (2024, 2, 29));
        assert_eq!(day_key(at(2026, 1, 5)), "2026-01-05");
        assert_eq!(month_key(at(2026, 1, 5)), "2026-01");
        // 2026-12-18 is a Friday in ISO week 51.
        assert_eq!(week_key(at(2026, 12, 18)), "2026-W51");
        // 2023-01-01 (Sunday) belongs to ISO 2022-W52.
        assert_eq!(week_key(at(2023, 1, 1)), "2022-W52");
        // 2024-12-30 (Monday) belongs to ISO 2025-W01.
        assert_eq!(week_key(at(2024, 12, 30)), "2025-W01");
    }

    #[test]
    fn keep_last_and_newest_always_kept() {
        let snaps: Vec<Snapshot> = (0..5)
            .map(|i| snap(&format!("snap-{i}"), at(2026, 12, 10 + i), "pc"))
            .collect();
        let plan = plan_retention(&snaps, &RetentionPolicy { keep_last: 2, ..Default::default() });
        assert_eq!(plan.keep_ids(), vec!["snap-4", "snap-3"]);
        assert_eq!(plan.prune_ids().len(), 3);

        // Even keep_last=0 with another rule on keeps the newest.
        let plan = plan_retention(
            &snaps,
            &RetentionPolicy { keep_daily: 1, ..Default::default() },
        );
        assert!(plan.keep_ids().contains(&"snap-4"));
    }

    #[test]
    fn disabled_policy_prunes_nothing() {
        let snaps = vec![snap("a", at(2020, 1, 1), "pc"), snap("b", at(2026, 1, 1), "pc")];
        let plan = plan_retention(&snaps, &RetentionPolicy::default());
        assert_eq!(plan.keep_ids().len(), 2);
        assert!(plan.prune_ids().is_empty());
    }

    #[test]
    fn gfs_daily_weekly_monthly() {
        // One snapshot per day for 40 days ending 2026-12-18, plus
        // an extra same-day snapshot on the last day.
        let mut snaps: Vec<Snapshot> = (0..40)
            .map(|i| {
                let created = at(2026, 12, 18) - (39 - i) as u64 * 86_400;
                snap(&format!("snap-{i:02}"), created, "pc")
            })
            .collect();
        snaps.push(snap("snap-extra", at(2026, 12, 18) + 3600, "pc"));
        let policy = RetentionPolicy {
            keep_last: 1,
            keep_daily: 3,
            keep_weekly: 2,
            keep_monthly: 2,
        };
        let plan = plan_retention(&snaps, &policy);
        let keep = plan.keep_ids();
        assert!(keep.contains(&"snap-extra"), "newest: {keep:?}");
        // Daily: Dec 18 (extra), 17, 16.
        assert!(keep.contains(&"snap-38") && keep.contains(&"snap-37"), "{keep:?}");
        // Monthly: newest of December and of November.
        let november_newest = plan
            .decisions
            .iter()
            .find(|d| d.reason.starts_with("monthly 2026-11"))
            .expect("a November monthly keeper");
        assert!(november_newest.keep);
        // Oldest snapshots are pruned.
        assert!(plan.prune_ids().contains(&"snap-00"));
        assert!(keep.len() < 10, "GFS keeps a handful, got {}", keep.len());
    }

    #[test]
    fn retention_is_per_device() {
        let mut snaps: Vec<Snapshot> = (0..4)
            .map(|i| snap(&format!("pc-{i}"), at(2026, 12, 10 + i), "pc"))
            .collect();
        snaps.push(snap("phone-0", at(2026, 11, 1), "phone"));
        let plan = plan_retention(&snaps, &RetentionPolicy { keep_last: 1, ..Default::default() });
        assert!(plan.keep_ids().contains(&"phone-0"), "phone's only snapshot kept");
        assert!(plan.keep_ids().contains(&"pc-3"));
        assert_eq!(plan.prune_ids().len(), 3);
    }
}
