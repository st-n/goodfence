//! A private Windows writer owns a destination for one rename through close.
//! Only active attempts and waiters occupy the table. Retries queue at the tail.
use crate::sys::budget::WriteBudget;
#[cfg(all(test, windows))]
use crate::sys::publication_trace as trace;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

// Legacy spends 2 + 4 + 8 + 16 + 19 * 32 ms across 23 backoffs.
// Every destination carries the same finite progress credit across retries.
pub(super) const ALLOWANCE: Duration = Duration::from_millis(638);
pub(super) const ALLOWANCE_MAX: Duration = ALLOWANCE.saturating_mul(4);
const PROGRESS_EXTRA: Duration = ALLOWANCE.saturating_mul(3);
pub(super) const RESERVE: Duration = Duration::from_millis(50);
const MAX_BACKOFFS: u32 = 95;

pub(super) struct Schedule {
    left: Duration,
    cutoff: Option<Instant>,
    max_backoffs: u32,
}

impl Schedule {
    pub(super) fn new(budget: WriteBudget, now: Instant) -> Self {
        let (left, cutoff, max_backoffs) = match budget {
            WriteBudget::Legacy => (ALLOWANCE, None, 23),
            WriteBudget::Patient => (ALLOWANCE_MAX, None, MAX_BACKOFFS),
            WriteBudget::Until(deadline) => {
                // An unrepresentable cutoff is already exhausted.
                let end = deadline.checked_sub(RESERVE).unwrap_or(now);
                (
                    ALLOWANCE_MAX.min(end.saturating_duration_since(now)),
                    Some(end),
                    MAX_BACKOFFS,
                )
            }
        };
        Self {
            left,
            cutoff,
            max_backoffs,
        }
    }

    fn clamp(&mut self, now: Instant) {
        if let Some(end) = self.cutoff {
            self.left = self.left.min(end.saturating_duration_since(now));
        }
    }

    pub(super) fn backoff(&mut self, attempt: u32, now: Instant) -> Option<Duration> {
        self.clamp(now);
        if attempt >= self.max_backoffs || self.left.is_zero() {
            return None;
        }
        let delay = Duration::from_millis(2 << attempt.min(4)).min(self.left);
        self.left -= delay;
        Some(delay)
    }
}

#[derive(PartialEq)]
struct Key(u128, u128, String);

// Equal keys address the same destination. Each writer has its own Arc identity.
pub(super) struct Destination {
    key: Arc<Key>,
    extra: Duration,
}
pub(super) struct Turn(Arc<Key>);

#[derive(Clone, Copy)]
struct Wait {
    #[cfg(all(test, windows))]
    progress: u32,
    gap: Duration,
    until: Instant,
    limit: Instant,
}

impl Wait {
    fn new(start: Instant, left: Duration, extra: Duration, cutoff: Option<Instant>) -> Self {
        let cap = |time: Instant| cutoff.map_or(time, |end| end.min(time));
        let until = cap(start + left);
        Self {
            #[cfg(all(test, windows))]
            progress: 0,
            gap: left,
            until,
            limit: cap(until + extra),
        }
    }

    // A descheduled head may expire without waking to remove itself.
    fn wake(self, head: Option<Wait>) -> Instant {
        head.map_or(self.until, |w| w.until.min(self.until))
    }

    fn advance(&mut self, now: Instant) {
        if now < self.until {
            #[cfg(all(test, windows))]
            {
                self.progress += 1;
            }
            self.until = (now + self.gap).min(self.limit);
        }
    }

    #[cfg(all(test, windows))]
    fn observe(self, now: Instant, event: &'static str, head: Option<&Entry>) {
        // Nonzero head identifies a ticket. Low bit 1 means queued, 0 held.
        let key = head.map_or(0, |e| {
            u64::from(e.ticket) * 2 + u64::from(e.waiting.is_some())
        });
        trace::locked(
            now,
            event,
            [
                key,
                trace::ns(self.until.saturating_duration_since(now)),
                trace::ns(self.limit - self.until),
                u64::from(self.progress),
            ],
        );
    }

    // The cutoff may discard credit. Rejoining never restores it.
    fn remaining(self, now: Instant) -> (Duration, Duration) {
        (self.until - now, self.limit - self.until)
    }
}

struct Entry {
    #[cfg(all(test, windows))]
    ticket: u32,
    key: Arc<Key>,
    // A granted turn never expires. Its writer may still own the published handle.
    waiting: Option<Wait>,
}

static TURNS: Mutex<Vec<Entry>> = Mutex::new(Vec::new());
static CHANGED: Condvar = Condvar::new();

fn first<'a>(entries: &'a mut [Entry], key: &Key, now: Instant) -> Option<&'a mut Entry> {
    entries
        .iter_mut()
        .find(|e| *e.key == *key && e.waiting.is_none_or(|w| now < w.until))
}

impl Destination {
    pub(super) fn new(volume: u128, directory: u128, name: &str) -> Self {
        Self {
            key: Arc::new(Key(volume, directory, name.to_ascii_lowercase())),
            extra: PROGRESS_EXTRA,
        }
    }

    pub(super) fn enter(&mut self, schedule: &mut Schedule) -> Option<Turn> {
        // One live turn per writer through the end of Drop. Reusing its
        // identity would let a cancelled wait remove the holder's entry.
        Arc::get_mut(&mut self.key)?;
        // Declare the turn first so unwind releases the mutex before Turn::drop.
        let turn = Turn(self.key.clone());
        let mut entries = TURNS.lock().unwrap_or_else(|e| e.into_inner());
        let start = Instant::now();
        let busy = first(&mut entries, &self.key, start).is_some();
        entries.push(Entry {
            #[cfg(all(test, windows))]
            ticket: trace::locked(
                start,
                if busy { "queue" } else { "take" },
                [trace::ns(schedule.left), trace::ns(self.extra), 0, 0],
            ),
            key: self.key.clone(),
            waiting: busy.then(|| Wait::new(start, schedule.left, self.extra, schedule.cutoff)),
        });
        if !busy {
            // An exact-fit final backoff still buys an immediate last attempt.
            schedule.clamp(start);
            return Some(turn);
        }
        #[cfg(all(test, windows))]
        if let Some(waiting) = super::tests::WAITING.take() {
            let _ = waiting.send(());
        }
        loop {
            let now = Instant::now();
            let wait = entries
                .iter()
                .find(|e| Arc::ptr_eq(&e.key, &self.key))?
                .waiting?;
            if now >= wait.until {
                #[cfg(all(test, windows))]
                wait.observe(
                    now,
                    "expire",
                    first(&mut entries, &self.key, now).as_deref(),
                );
                return None;
            }
            let head = first(&mut entries, &self.key, now)?;
            if Arc::ptr_eq(&head.key, &self.key) {
                #[cfg(all(test, windows))]
                wait.observe(now, "grant", Some(head));
                head.waiting = None;
                (schedule.left, self.extra) = wait.remaining(now);
                schedule.clamp(now);
                return Some(turn);
            }
            let wake = wait.wake(head.waiting);
            #[cfg(all(test, windows))]
            wait.observe(now, "wait", Some(head));
            // Queue scans can consume part of the caller's remaining time.
            let timeout = match schedule.cutoff {
                Some(_) => wake.saturating_duration_since(Instant::now()),
                None => wake - now,
            };
            (entries, _) = CHANGED
                .wait_timeout(entries, timeout)
                .unwrap_or_else(|e| e.into_inner());
        }
    }
}

fn release(entries: &mut Vec<Entry>, key: &Arc<Key>, now: Instant) {
    let Some(index) = entries.iter().position(|e| Arc::ptr_eq(&e.key, key)) else {
        return;
    };
    #[cfg(all(test, windows))]
    {
        let tag = if entries[index].waiting.is_some() {
            "cancel"
        } else if std::thread::panicking() {
            "unwind"
        } else {
            "release"
        };
        trace::locked(now, tag, [u64::from(entries[index].ticket), 0, 0, 0]);
    }
    let holder = entries.remove(index).waiting.is_none();
    if holder && !std::thread::panicking() {
        // A failed attempt also vacates its place. It can only retry behind us.
        for next in &mut entries[index..] {
            if next.key == *key
                && let Some(wait) = &mut next.waiting
            {
                wait.advance(now);
            }
        }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut entries = TURNS.lock().unwrap_or_else(|e| e.into_inner());
        release(&mut entries, &self.0, Instant::now());
        drop(entries);
        CHANGED.notify_all();
        #[cfg(all(test, windows))]
        trace::mark("notified", 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_waiter_expires_during_a_900ms_close() {
        let dest = Destination::new(14, 1, "held");
        let start = Instant::now();
        let schedule = Schedule::new(WriteBudget::Legacy, start);
        let mut wait = Wait::new(start, schedule.left, dest.extra, schedule.cutoff);
        let release = start + Duration::from_millis(900);
        wait.advance(release);
        assert_eq!(wait.until - start, Duration::from_millis(638));
        assert!(release >= wait.until);
    }

    #[test]
    fn patient_keeps_a_full_gap_after_a_900ms_close() {
        let start = Instant::now();
        let dest = Destination::new(14, 2, "patient");
        let schedule = Schedule::new(WriteBudget::Patient, start);
        let mut wait = Wait::new(start, schedule.left, dest.extra, schedule.cutoff);
        let release = start + Duration::from_millis(900);
        // 2,552 + 1,914 = 4,466. The release moves until to 900 + 2,552
        // = 3,452, leaving the full gap and 4,466 - 3,452 = 1,014 credit.
        assert_eq!(wait.limit - start, Duration::from_millis(4_466));
        assert!(release < wait.until);
        wait.advance(release);
        assert_eq!(wait.until - start, Duration::from_millis(3_452));
        assert_eq!(
            wait.remaining(release),
            (Duration::from_millis(2_552), Duration::from_millis(1_014))
        );
    }

    #[test]
    fn deadline_clips_both_balances_after_a_900ms_close() {
        let start = Instant::now();
        let dest = Destination::new(14, 3, "deadline");
        let deadline = start + Duration::from_millis(2_602);
        let schedule = Schedule::new(WriteBudget::Until(deadline), start);
        let mut wait = Wait::new(start, schedule.left, dest.extra, schedule.cutoff);
        let release = start + Duration::from_millis(900);
        // 2,602 - 50 = 2,552 caps both 4,466 and 3,452. At grant,
        // 2,552 - 900 = 1,652 remains, with no progress credit.
        assert_eq!(wait.limit - start, Duration::from_millis(2_552));
        assert!(release < wait.until);
        wait.advance(release);
        assert_eq!(
            wait.remaining(release),
            (Duration::from_millis(1_652), Duration::ZERO)
        );
    }

    #[test]
    fn patient_spends_the_last_partial_backoff_before_one_final_attempt() {
        let mut now = Instant::now();
        let mut schedule = Schedule::new(WriteBudget::Patient, now);
        assert_eq!(schedule.max_backoffs, 95);
        // 30 + 78 * 32 = 2,526. Only 26 ms remains for backoff 83.
        for attempt in 0..82 {
            now += schedule.backoff(attempt, now).unwrap();
        }
        assert_eq!(schedule.backoff(82, now), Some(Duration::from_millis(26)));
        assert!(schedule.backoff(83, now).is_none());
        let mut dest = Destination::new(14, 4, "final");
        assert!(dest.enter(&mut schedule).is_some());
    }

    #[test]
    fn retry_ladder_crosses_900ms_only_with_the_longer_allowance() {
        let start = Instant::now();
        for (budget, expected_attempts, elapsed_ms) in [
            (WriteBudget::Legacy, 24, 638),
            (WriteBudget::Patient, 33, 926),
        ] {
            let mut schedule = Schedule::new(budget, start);
            let mut now = start;
            let mut attempts = 1;
            while now - start < Duration::from_millis(900) {
                let Some(delay) = schedule.backoff(attempts - 1, now) else {
                    break;
                };
                now += delay;
                attempts += 1;
            }
            assert_eq!(attempts, expected_attempts);
            assert_eq!(now - start, Duration::from_millis(elapsed_ms));
        }
    }

    #[test]
    fn deadline_accounts_for_time_spent_in_rename_before_sleep() {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(150);
        let mut schedule = Schedule::new(WriteBudget::Until(deadline), start);
        assert_eq!(schedule.left, Duration::from_millis(100));
        assert_eq!(
            schedule.backoff(0, start + Duration::from_millis(99)),
            Some(Duration::from_millis(1))
        );
        assert_eq!(
            schedule.backoff(1, start + Duration::from_millis(100)),
            None
        );
        let mut expired = Schedule::new(WriteBudget::Until(deadline), start);
        assert_eq!(expired.backoff(0, deadline), None);
    }

    #[test]
    fn exhausted_deadline_still_allows_an_uncontended_attempt() {
        let now = Instant::now();
        let mut schedule = Schedule::new(WriteBudget::Until(now), now);
        let mut dest = Destination::new(14, 5, "expired");
        assert!(dest.enter(&mut schedule).is_some());
        assert!(schedule.backoff(0, now).is_none());
    }

    #[test]
    fn randomized_releases_and_retries_never_schedule_past_the_reserve() {
        let start = Instant::now();
        let mut seed = 0x7265_6e61_6d65_u64;
        let mut sample = |bound| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            Duration::from_micros((seed >> 16) % bound)
        };
        for _ in 0..2048 {
            let cutoff = start + sample(5_000_000);
            let deadline = cutoff + Duration::from_millis(50);
            let mut schedule = Schedule::new(WriteBudget::Until(deadline), start);
            assert_eq!(schedule.max_backoffs, 95);
            let mut extra = Destination::new(14, 6, "random").extra;
            let mut now = start;
            for attempt in 0..96 {
                now += sample(10_000);
                let mut wait = Wait::new(now, schedule.left, extra, schedule.cutoff);
                assert!(wait.until <= wait.limit && wait.limit <= cutoff);
                for _ in 0..3 {
                    let head = Wait::new(now, sample(1_000_000), Duration::ZERO, None);
                    let wake = wait.wake(Some(head));
                    assert!(wake <= cutoff && wake <= head.until);
                    assert!(wait.wake(None) <= cutoff);
                    now += sample(120_000);
                    wait.advance(now);
                    assert!(wait.until <= cutoff);
                }
                if now >= wait.until {
                    break;
                }
                (schedule.left, extra) = wait.remaining(now);
                assert!(now + schedule.left + extra <= cutoff);
                // Rename and close also consume wall time before the next sleep.
                now += sample(90_000);
                let Some(delay) = schedule.backoff(attempt, now) else {
                    assert!(now >= cutoff || attempt >= 95);
                    break;
                };
                assert!(!delay.is_zero() && now + delay <= cutoff);
                now += delay;
            }
        }
    }

    #[test]
    fn stalled_holder_expires_waiter_at_exact_budget_without_progress_credit() {
        let start = Instant::now();
        let dest = Destination::new(14, 7, "stall");
        for (budget, ms) in [
            (WriteBudget::Legacy, 638),
            (WriteBudget::Patient, 2_552),
            (WriteBudget::Until(start + Duration::from_millis(750)), 700),
        ] {
            let schedule = Schedule::new(budget, start);
            let expiry = start + Duration::from_millis(ms);
            let wait = Wait::new(start, schedule.left, dest.extra, schedule.cutoff);
            assert_eq!(wait.wake(None), expiry);
            let mut entries = [Entry {
                #[cfg(windows)]
                ticket: 0,
                key: dest.key.clone(),
                waiting: Some(wait),
            }];
            assert!(first(&mut entries, &dest.key, expiry - Duration::from_nanos(1)).is_some());
            assert!(first(&mut entries, &dest.key, expiry).is_none());
        }
    }

    fn legacy(left: Duration) -> Schedule {
        Schedule {
            left,
            ..Schedule::new(WriteBudget::Legacy, Instant::now())
        }
    }

    #[test]
    fn retry_budget_allows_the_last_uncontended_attempt() {
        let mut dest = Destination::new(1, 2, "retry");
        let mut schedule = legacy(ALLOWANCE);
        for attempt in 0..23 {
            let delay = schedule.backoff(attempt, Instant::now()).unwrap();
            assert_eq!(delay.as_millis(), 2 << attempt.min(4));
        }
        assert!(schedule.left.is_zero());
        let held = dest.enter(&mut schedule).unwrap();
        let mut peer = Destination::new(1, 2, "RETRY");
        assert!(peer.enter(&mut schedule).is_none());
        assert!(schedule.backoff(23, Instant::now()).is_none());
        drop(held);
        assert!(peer.enter(&mut schedule).is_some());
        let mut tail = legacy(Duration::from_millis(1));
        assert_eq!(
            tail.backoff(5, Instant::now()),
            Some(Duration::from_millis(1))
        );
        assert_eq!(tail.backoff(6, Instant::now()), None);
    }

    #[test]
    fn a_parked_expired_head_cannot_block_the_next_waiter() {
        let now = Instant::now();
        let key = || Arc::new(Key(3, 4, "pending".into()));
        let entry = |waiting_until: Option<Instant>| Entry {
            #[cfg(windows)]
            ticket: 0,
            key: key(),
            waiting: waiting_until
                .map(|until| Wait::new(until, Duration::ZERO, Duration::ZERO, None)),
        };
        let mut entries = [entry(None), entry(Some(now)), entry(Some(now + ALLOWANCE))];
        let active = entries[0].key.clone();
        let next = entries[2].key.clone();
        assert!(Arc::ptr_eq(
            &first(&mut entries, &next, now).unwrap().key,
            &active
        ));
        assert!(Arc::ptr_eq(
            &first(&mut entries[1..], &next, now).unwrap().key,
            &next
        ));
    }

    #[test]
    fn a_live_turn_cannot_be_registered_twice() {
        let mut writer = Destination::new(7, 8, "nested");
        let mut peer = Destination::new(7, 8, "NESTED");
        let mut schedule = legacy(ALLOWANCE);
        let mut immediate = legacy(Duration::ZERO);
        let held = writer.enter(&mut schedule).unwrap();
        assert!(writer.enter(&mut immediate).is_none());
        assert!(peer.enter(&mut immediate).is_none());
        assert!(writer.enter(&mut schedule).is_none());
        assert_eq!(schedule.left, ALLOWANCE);
        drop(held);
        assert!(writer.enter(&mut immediate).is_some());
        assert!(peer.enter(&mut immediate).is_some());
    }

    #[test]
    fn turn_releases_on_unwind_without_blocking_another_directory() {
        let mut dest = Destination::new(5, 6, "release");
        let mut schedule = legacy(Duration::ZERO);
        let mut holder = Destination::new(5, 6, "release");
        let mut sibling = Destination::new(5, 7, "release");
        let held = holder.enter(&mut schedule).unwrap();
        assert!(sibling.enter(&mut schedule).is_some());
        let failed = std::panic::catch_unwind(move || {
            let _held = held;
            panic!("interrupted writer");
        });
        assert!(failed.is_err());
        assert!(dest.enter(&mut schedule).is_some());
    }
    // Synthetic instants cover expiry boundaries without depending on OS timing.
    #[test]
    fn fifteen_active_predecessors_may_make_progress_past_one_allowance() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut wait = Wait::new(start, ALLOWANCE, ALLOWANCE, None);
        for writer in 1..=15 {
            let now = at(64 * writer);
            assert!(now < wait.until);
            wait.advance(now);
        }
        assert_eq!(wait.until, start + 2 * ALLOWANCE);
        let (left, extra) = wait.remaining(at(962));
        assert_eq!(left, Duration::from_millis(314));
        assert_eq!(extra, Duration::ZERO);

        // Rejoining after a failed attempt cannot mint another extension.
        let mut retry_left = legacy(left);
        let pause = retry_left.backoff(0, Instant::now()).unwrap();
        let mut retry = Wait::new(at(962) + pause, retry_left.left, extra, None);
        retry.advance(at(1_100));
        assert_eq!(retry.until, wait.until);
    }

    #[test]
    fn credits_only_follow_live_same_key_turns() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let key = || Arc::new(Key(11, 2, "progress".into()));
        let queued = |key, t| Entry {
            #[cfg(windows)]
            ticket: 0,
            key,
            waiting: Some(Wait::new(t, ALLOWANCE, ALLOWANCE, None)),
        };
        let active = key();
        let other = Arc::new(Key(11, 9, "progress".into()));
        let cancelled = key();
        let mut entries = vec![
            Entry {
                #[cfg(windows)]
                ticket: 0,
                key: active.clone(),
                waiting: None,
            },
            queued(key(), start),
            queued(key(), at(200)),
            queued(other, at(200)),
            queued(cancelled.clone(), at(200)),
        ];
        release(&mut entries, &cancelled, at(500));
        // At the release boundary the first waiter has already expired.
        release(&mut entries, &active, at(638));
        let [expired, live, sibling] = &entries[..] else {
            panic!("wrong turns retired")
        };
        assert_eq!(expired.waiting.unwrap().until, at(638));
        assert_eq!(sibling.waiting.unwrap().until, at(838));
        let current = live.waiting.unwrap();
        assert_eq!(current.until, at(1_276));
        assert_eq!(
            current.remaining(at(640)),
            (Duration::from_millis(636), Duration::from_millis(200))
        );
        // A parked waiter must not be revived by a release after its deadline.
        let mut expired = expired.waiting.unwrap();
        expired.advance(at(639));
        assert_eq!(expired.until, at(638));
    }

    #[test]
    fn destination_progress_cap_tolerates_slow_advancing_queue_without_loosening_stall() {
        let dest = Destination::new(13, 4, "slow-queue");
        assert_eq!(dest.extra, 3 * ALLOWANCE);
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        // Without any advancing turn, the initial stall deadline stays 1 * ALLOWANCE.
        let stalled = Wait::new(start, ALLOWANCE, dest.extra, None);
        assert_eq!(stalled.until, start + ALLOWANCE);
        // With 15 predecessors taking 150 ms each (2,250 ms total), progress keeps advancing up to 4 * ALLOWANCE.
        let mut advancing = Wait::new(start, ALLOWANCE, dest.extra, None);
        for writer in 1..=15 {
            let now = at(150 * writer);
            assert!(now < advancing.until);
            advancing.advance(now);
        }
        assert_eq!(advancing.until, start + 4 * ALLOWANCE);
    }
}
