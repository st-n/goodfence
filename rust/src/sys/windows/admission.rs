//! A private Windows writer owns a destination for one rename through close.
//! Only active attempts and waiters occupy the table. Retries queue at the tail.
use crate::sys::budget::WriteBudget;
#[cfg(all(test, windows))]
use crate::sys::publication_trace as trace;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

// Legacy spends 2 + 4 + 8 + 16 + 19 * 32 ms across 23 backoffs.
// Every write carries one finite progress credit across retries. Patient's ends at its lifetime cutoff.
pub(super) const ALLOWANCE: Duration = Duration::from_millis(638);
pub(super) const ALLOWANCE_MAX: Duration = ALLOWANCE.saturating_mul(4);
const PATIENT_LIFETIME: Duration = ALLOWANCE_MAX.saturating_mul(16);
const PROGRESS_EXTRA: Duration = ALLOWANCE.saturating_mul(3);
pub(super) const RESERVE: Duration = Duration::from_millis(50);
const MAX_BACKOFFS: u32 = 95;

pub(super) struct Schedule {
    left: Duration,
    extra: Duration,
    cutoff: Option<Instant>,
    max_backoffs: u32,
}

impl Schedule {
    pub(super) fn new(budget: WriteBudget, now: Instant) -> Self {
        let (left, extra, cutoff, max_backoffs) = match budget {
            WriteBudget::Legacy => (ALLOWANCE, PROGRESS_EXTRA, None, 23),
            WriteBudget::Patient => (
                ALLOWANCE_MAX,
                PATIENT_LIFETIME,
                now.checked_add(PATIENT_LIFETIME),
                MAX_BACKOFFS,
            ),
            WriteBudget::Until(deadline) => {
                // An unrepresentable cutoff is already exhausted.
                let end = deadline.checked_sub(RESERVE).unwrap_or(now);
                (
                    ALLOWANCE_MAX.min(end.saturating_duration_since(now)),
                    PROGRESS_EXTRA,
                    Some(end),
                    MAX_BACKOFFS,
                )
            }
        };
        Self {
            left,
            extra,
            cutoff,
            max_backoffs,
        }
    }

    fn wait(&self, start: Instant) -> Wait {
        Wait::new(start, self.left, self.extra, self.cutoff)
    }

    fn settle(&mut self, wait: Wait, now: Instant) {
        (self.left, self.extra) = wait.remaining(now);
        self.clamp(now);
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
        let add = |t: Instant, d| match (t.checked_add(d), cutoff) {
            (Some(s), Some(e)) => s.min(e),
            (Some(s), None) => s,
            (None, Some(e)) => e,
            (None, None) => t,
        };
        let until = add(start, left);
        Self {
            #[cfg(all(test, windows))]
            progress: 0,
            gap: left,
            until,
            limit: add(until, extra),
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
            self.until = now
                .checked_add(self.gap)
                .map_or(self.limit, |t| t.min(self.limit));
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
                [trace::ns(schedule.left), trace::ns(schedule.extra), 0, 0],
            ),
            key: self.key.clone(),
            waiting: busy.then(|| schedule.wait(start)),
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
                schedule.settle(wait, now);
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
        let start = Instant::now();
        let schedule = Schedule::new(WriteBudget::Legacy, start);
        let mut wait = schedule.wait(start);
        let release = start + Duration::from_millis(900);
        wait.advance(release);
        assert_eq!(wait.until - start, Duration::from_millis(638));
        assert!(release >= wait.until);
    }

    #[test]
    fn patient_keeps_a_full_gap_after_a_900ms_close() {
        let start = Instant::now();
        let mut wait = Schedule::new(WriteBudget::Patient, start).wait(start);
        let release = start + Duration::from_millis(900);
        assert_eq!(wait.limit - start, Duration::from_millis(40_832));
        assert!(release < wait.until);
        wait.advance(release);
        assert_eq!(wait.until - start, Duration::from_millis(3_452));
        assert_eq!(
            wait.remaining(release),
            (Duration::from_millis(2_552), Duration::from_millis(37_380))
        );
    }

    #[test]
    fn patient_retries_share_one_lifetime_cutoff() {
        let start = Instant::now();
        let cutoff = start + Duration::from_millis(40_832);
        let run = |depth: fn(u32) -> u32, succeed_on: Option<u32>| {
            let mut now = start;
            let mut schedule = Schedule::new(WriteBudget::Patient, start);
            for attempt in 0..=95 {
                let ahead = depth(attempt);
                if ahead == 0 {
                    schedule.clamp(now);
                } else {
                    let mut wait = schedule.wait(now);
                    assert_eq!(wait.limit, cutoff, "attempt {attempt}");
                    for _ in 0..ahead {
                        now += Duration::from_millis(900);
                        if now >= wait.until {
                            return Err((attempt, wait.until));
                        }
                        wait.advance(now);
                    }
                    schedule.settle(wait, now);
                }
                if Some(attempt) == succeed_on {
                    return Ok(now - start);
                }
                now += schedule.backoff(attempt, now).unwrap();
            }
            panic!("retry ladder exhausted before expiry")
        };
        let initially_free = |attempt| if attempt == 0 { 0 } else { 15 };
        let changing = |attempt: u32| [0, 15, 3, 15, 1, 7][attempt as usize % 6];
        assert_eq!(run(|_| 15, None), Err((3, cutoff)));
        assert_eq!(run(initially_free, None), Err((4, cutoff)));
        assert_eq!(run(changing, None), Err((7, cutoff)));
        assert_eq!(
            run(initially_free, Some(1)),
            Ok(Duration::from_millis(13_502))
        );
    }

    #[test]
    fn patient_backoff_cannot_spend_time_past_the_lifetime() {
        let start = Instant::now();
        let mut schedule = Schedule::new(WriteBudget::Patient, start);
        let end = start + Duration::from_millis(40_832);
        let last = Duration::from_millis(1);
        assert_eq!(schedule.backoff(0, end - last), Some(last));
        assert_eq!(schedule.backoff(1, end), None);
    }

    #[test]
    fn unrepresentable_waits_fall_back_to_the_cutoff_or_start() {
        let start = Instant::now();
        let end = start + ALLOWANCE;
        let unbounded = Wait::new(start, Duration::MAX, Duration::MAX, None);
        assert_eq!((unbounded.until, unbounded.limit), (start, start));
        let mut bounded = Wait::new(start, Duration::MAX, Duration::MAX, Some(end));
        assert_eq!((bounded.until, bounded.limit), (end, end));
        bounded.advance(start);
        assert_eq!(bounded.until, end);
    }

    #[test]
    fn deadline_clips_both_balances_after_a_900ms_close() {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(2_602);
        let mut schedule = Schedule::new(WriteBudget::Until(deadline), start);
        let mut wait = schedule.wait(start);
        let release = start + Duration::from_millis(900);
        // 2,602 - 50 = 2,552 caps both 4,466 and 3,452. At grant,
        // 2,552 - 900 = 1,652 remains, with no progress credit.
        assert_eq!(wait.limit - start, Duration::from_millis(2_552));
        assert!(release < wait.until);
        wait.advance(release);
        schedule.settle(wait, release);
        assert_eq!(
            (schedule.left, schedule.extra),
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
            let mut now = start;
            for attempt in 0..96 {
                now += sample(10_000);
                let mut wait = schedule.wait(now);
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
                schedule.settle(wait, now);
                assert!(now + schedule.left + schedule.extra <= cutoff);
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
            let wait = schedule.wait(start);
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

    // Writers rejoin at the tail immediately after close. An optional round of
    // sharing violations makes each writer retry its first write in FIFO order.
    fn virtual_soak(
        budget: WriteBudget,
        writers: usize,
        turns: usize,
        retry_first: bool,
        mut hold_ms: impl FnMut(usize) -> u64,
    ) -> Vec<Duration> {
        let mut now = Instant::now();
        let key = || Destination::new(14, 8, "shared").key;
        let entry = |key, waiting| Entry {
            #[cfg(windows)]
            ticket: 0,
            key,
            waiting,
        };
        let parked = legacy(Duration::ZERO).wait(now);
        let mut entries = vec![
            entry(Destination::new(14, 9, "shared").key, None),
            entry(key(), Some(parked)),
        ];
        let enqueue = |entries: &mut Vec<Entry>, key: &Arc<Key>, schedule: &Schedule, now| {
            let busy = first(entries, key, now).is_some();
            entries.push(entry(key.clone(), busy.then(|| schedule.wait(now))));
        };
        let mut queue = Vec::with_capacity(writers);
        for _ in 0..writers {
            let key = key();
            let schedule = Schedule::new(budget, now);
            enqueue(&mut entries, &key, &schedule, now);
            queue.push((key, now, schedule));
        }
        let mut expired = Vec::new();
        let rounds = turns + usize::from(retry_first);
        for round in 0..rounds {
            let retry = retry_first && round == 0;
            for (writer, (key, start, schedule)) in queue.iter_mut().enumerate() {
                // The two parked entries stay in front even when a writer expires.
                assert!(Arc::ptr_eq(&entries[2].key, key));
                if let Some(wait) = entries[2].waiting
                    && now >= wait.until
                {
                    expired.push(wait.until - *start);
                } else {
                    let head = first(&mut entries, key, now).unwrap();
                    assert!(Arc::ptr_eq(&head.key, key));
                    if let Some(wait) = head.waiting.take() {
                        schedule.settle(wait, now);
                    }
                    if !retry {
                        now += Duration::from_millis(hold_ms(writer));
                    }
                }
                release(&mut entries, key, now);
                if round + 1 < rounds {
                    if retry {
                        now += schedule.backoff(0, now).unwrap();
                    } else {
                        *start = now;
                        *schedule = Schedule::new(budget, now);
                    }
                    enqueue(&mut entries, key, schedule, now);
                }
            }
        }
        assert_eq!(entries.len(), 2);
        assert!(first(&mut entries, &key(), now).is_none());
        expired
    }

    fn splitmix64(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    #[test]
    fn patient_virtual_soak_expires_only_on_stall() {
        use WriteBudget::{Legacy, Patient};
        for seed in 0..64 {
            let mut state = seed;
            let expired = virtual_soak(Patient, 16, 1_000, false, |_| {
                if splitmix64(&mut state).is_multiple_of(20) {
                    480 + splitmix64(&mut state) % 421
                } else {
                    0
                }
            });
            assert!(expired.is_empty(), "SplitMix64 seed {seed}: {expired:?}");
        }
        for seed in [17_u64, 41, 73] {
            let mut states: [u64; 16] = std::array::from_fn(|writer| seed * 16 + writer as u64);
            let expired = virtual_soak(Patient, 16, 1_000, false, |writer| {
                let rng = &mut states[writer];
                *rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
                if (*rng >> 32).is_multiple_of(20) {
                    480 + (*rng & 0xffff) % 421
                } else {
                    0
                }
            });
            assert!(expired.is_empty(), "LCG seed {seed}: {expired:?}");
        }
        assert!(virtual_soak(Patient, 16, 50, false, |_| 900).is_empty());
        assert!(virtual_soak(Patient, 16, 50, true, |_| 900).is_empty());
        assert!(!virtual_soak(Legacy, 16, 50, false, |_| 900).is_empty());
        assert_eq!(
            virtual_soak(Patient, 2, 1, false, |_| 2_552),
            [Duration::from_millis(2_552)]
        );
        let deep = virtual_soak(Patient, 64, 5, false, |_| 900);
        assert!(!deep.is_empty());
        assert!(
            deep.iter()
                .all(|&elapsed| elapsed == Duration::from_millis(40_832))
        );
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

    // Releases extend a deadline in the table while its writer is blocked in enter.
    // Only a stall of some 30 s can fail correct code. A missed grant or wake takes as long.
    #[test]
    fn a_blocked_writer_outlasts_its_first_deadline_and_keeps_its_balance() {
        let pause = Duration::from_millis(50);
        let patience = Duration::from_secs(30);
        let dest = || Destination::new(14, 10, "blocked");
        let blocked = move |mut schedule: Schedule| {
            let granted = dest().enter(&mut schedule).is_some();
            (granted, schedule.left, Instant::now())
        };
        let held = dest().enter(&mut legacy(ALLOWANCE)).unwrap();
        let key = held.0.clone();
        let extend = |by| {
            let mut entries = TURNS.lock().unwrap_or_else(|e| e.into_inner());
            let waits = entries.iter_mut().filter(|e| e.key == key);
            // An expired entry stays here until its writer cancels it.
            let mut live = waits.filter_map(|e| e.waiting.as_mut());
            let wait = live.find(|w| Instant::now().checked_duration_since(w.until).is_none())?;
            wait.gap += by;
            wait.until += by;
            Some(wait.until)
        };
        let (start, mut until) = (Instant::now(), None);
        let peer = std::thread::spawn(move || blocked(legacy(pause)));
        while !peer.is_finished() {
            until = until.or_else(|| extend(pause));
            // Wake it between the two deadlines. It must go back to waiting.
            CHANGED.notify_all();
            std::thread::sleep(Duration::from_millis(1));
        }
        let (granted, _, now) = peer.join().unwrap();
        let waited = now.checked_duration_since(until.unwrap_or(start + pause));
        assert!(!granted && waited.is_some(), "refused early");
        drop(held);

        // With no extension, a missed grant or wake runs into the deadline.
        // With one, the grant must hand over the extended balance.
        for extra in [Duration::ZERO, patience] {
            let held = dest().enter(&mut legacy(ALLOWANCE)).unwrap();
            let peer = std::thread::spawn(move || blocked(Schedule { extra, ..legacy(patience) }));
            let mut until = None;
            while until.is_none() && !peer.is_finished() {
                std::thread::yield_now();
                until = extend(extra);
            }
            drop(held);
            let (granted, left, now) = peer.join().unwrap();
            assert!(granted, "not granted on release");
            assert!(left > Duration::from_secs(1), "woken only by the timeout");
            assert!(left >= until.unwrap() - now, "the extension was lost");
        }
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
        let start = Instant::now();
        let schedule = Schedule::new(WriteBudget::Legacy, start);
        assert_eq!(schedule.extra, 3 * ALLOWANCE);
        let deadline = Schedule::new(WriteBudget::Until(start + ALLOWANCE), start);
        assert_eq!(deadline.extra, 3 * ALLOWANCE);
        let at = |ms| start + Duration::from_millis(ms);
        // Without any advancing turn, the initial stall deadline stays 1 * ALLOWANCE.
        let stalled = schedule.wait(start);
        assert_eq!(stalled.until, start + ALLOWANCE);
        // With 15 predecessors taking 150 ms each (2,250 ms total), progress keeps advancing up to 4 * ALLOWANCE.
        let mut advancing = schedule.wait(start);
        for writer in 1..=15 {
            let now = at(150 * writer);
            assert!(now < advancing.until);
            advancing.advance(now);
        }
        assert_eq!(advancing.until, start + 4 * ALLOWANCE);
    }
}
