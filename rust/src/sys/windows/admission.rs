//! A private Windows writer owns a destination for one rename through close.
//! Only active attempts and waiters occupy the table. Retries queue at the tail.
#[cfg(test)]
use crate::sys::publication_trace as trace;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

// 23 backoffs between 24 attempts. A stalled queue and retry sleeps share this
// allowance. Completed turns can offset up to three additional allowances per
// write so 16-writer bursts survive NTFS/Defender spikes without loosening the
// single-allowance stall deadline.
pub(super) const ALLOWANCE: Duration = Duration::from_millis(2 + 4 + 8 + 16 + 19 * 32);
const PROGRESS_EXTRA: Duration = Duration::from_millis(3 * (2 + 4 + 8 + 16 + 19 * 32));

pub(super) fn backoff(attempt: u32, left: &mut Duration) -> Option<Duration> {
    if attempt >= 23 || left.is_zero() {
        return None;
    }
    let delay = Duration::from_millis(2 << attempt.min(4)).min(*left);
    *left -= delay;
    Some(delay)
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
    #[cfg(test)]
    progress: u32,
    gap: Duration,
    until: Instant,
    limit: Instant,
}

impl Wait {
    fn new(start: Instant, left: Duration, extra: Duration) -> Self {
        let until = start + left;
        Self {
            #[cfg(test)]
            progress: 0,
            gap: left,
            until,
            limit: until + extra,
        }
    }

    fn advance(&mut self, now: Instant) {
        if now < self.until {
            #[cfg(test)]
            {
                self.progress += 1;
            }
            self.until = (now + self.gap).min(self.limit);
        }
    }

    #[cfg(test)]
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

    // The two balances always sum to the old total minus time spent queued.
    fn remaining(self, now: Instant) -> (Duration, Duration) {
        (self.until - now, self.limit - self.until)
    }
}

struct Entry {
    #[cfg(test)]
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

    pub(super) fn enter(&mut self, left: &mut Duration) -> Option<Turn> {
        // One live turn per writer through the end of Drop. Reusing its
        // identity would let a cancelled wait remove the holder's entry.
        Arc::get_mut(&mut self.key)?;
        // Declare the turn first so unwind releases the mutex before Turn::drop.
        let turn = Turn(self.key.clone());
        let mut entries = TURNS.lock().unwrap_or_else(|e| e.into_inner());
        let start = Instant::now();
        let busy = first(&mut entries, &self.key, start).is_some();
        entries.push(Entry {
            #[cfg(test)]
            ticket: trace::locked(
                start,
                if busy { "queue" } else { "take" },
                [trace::ns(*left), trace::ns(self.extra), 0, 0],
            ),
            key: self.key.clone(),
            waiting: busy.then(|| Wait::new(start, *left, self.extra)),
        });
        if !busy {
            // An exact-fit final backoff still buys an immediate last attempt.
            return Some(turn);
        }
        #[cfg(test)]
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
                #[cfg(test)]
                wait.observe(
                    now,
                    "expire",
                    first(&mut entries, &self.key, now).as_deref(),
                );
                return None;
            }
            let head = first(&mut entries, &self.key, now)?;
            if Arc::ptr_eq(&head.key, &self.key) {
                #[cfg(test)]
                wait.observe(now, "grant", Some(head));
                head.waiting = None;
                (*left, self.extra) = wait.remaining(now);
                return Some(turn);
            }
            // A descheduled head can expire without waking to remove itself.
            let wake = head.waiting.map_or(wait.until, |w| w.until.min(wait.until));
            #[cfg(test)]
            wait.observe(now, "wait", Some(head));
            (entries, _) = CHANGED
                .wait_timeout(entries, wake - now)
                .unwrap_or_else(|e| e.into_inner());
        }
    }
}

fn release(entries: &mut Vec<Entry>, key: &Arc<Key>, now: Instant) {
    let Some(index) = entries.iter().position(|e| Arc::ptr_eq(&e.key, key)) else {
        return;
    };
    #[cfg(test)]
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
        #[cfg(test)]
        trace::mark("notified", 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_budget_allows_the_last_uncontended_attempt() {
        let mut dest = Destination::new(1, 2, "retry");
        let mut left = ALLOWANCE;
        for attempt in 0..23 {
            let delay = backoff(attempt, &mut left).unwrap();
            assert_eq!(delay.as_millis(), 2 << attempt.min(4));
        }
        assert!(left.is_zero());
        let held = dest.enter(&mut left).unwrap();
        let mut peer = Destination::new(1, 2, "RETRY");
        assert!(peer.enter(&mut left).is_none());
        assert!(backoff(23, &mut left).is_none());
        drop(held);
        assert!(peer.enter(&mut left).is_some());
        let mut tail = Duration::from_millis(1);
        assert_eq!(backoff(5, &mut tail), Some(Duration::from_millis(1)));
        assert_eq!(backoff(6, &mut tail), None);
    }

    #[test]
    fn a_parked_expired_head_cannot_block_the_next_waiter() {
        let now = Instant::now();
        let key = || Arc::new(Key(3, 4, "pending".into()));
        let entry = |waiting_until: Option<Instant>| Entry {
            ticket: 0,
            key: key(),
            waiting: waiting_until.map(|until| Wait::new(until, Duration::ZERO, Duration::ZERO)),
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
        let mut left = ALLOWANCE;
        let mut immediate = Duration::ZERO;
        let held = writer.enter(&mut left).unwrap();
        assert!(writer.enter(&mut immediate).is_none());
        assert!(peer.enter(&mut immediate).is_none());
        assert!(writer.enter(&mut left).is_none());
        assert_eq!(left, ALLOWANCE);
        drop(held);
        assert!(writer.enter(&mut immediate).is_some());
        assert!(peer.enter(&mut immediate).is_some());
    }

    #[test]
    fn turn_releases_on_unwind_without_blocking_another_directory() {
        let mut dest = Destination::new(5, 6, "release");
        let mut left = Duration::ZERO;
        let mut holder = Destination::new(5, 6, "release");
        let mut sibling = Destination::new(5, 7, "release");
        let held = holder.enter(&mut left).unwrap();
        assert!(sibling.enter(&mut left).is_some());
        let failed = std::panic::catch_unwind(move || {
            let _held = held;
            panic!("interrupted writer");
        });
        assert!(failed.is_err());
        assert!(dest.enter(&mut left).is_some());
    }
    // Synthetic instants cover expiry boundaries without depending on OS timing.
    #[test]
    fn fifteen_active_predecessors_may_make_progress_past_one_allowance() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut wait = Wait::new(start, ALLOWANCE, ALLOWANCE);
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
        let mut retry_left = left;
        let pause = backoff(0, &mut retry_left).unwrap();
        let mut retry = Wait::new(at(962) + pause, retry_left, extra);
        retry.advance(at(1_100));
        assert_eq!(retry.until, wait.until);
    }

    #[test]
    fn credits_only_follow_live_same_key_turns() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let key = || Arc::new(Key(11, 2, "progress".into()));
        let queued = |key, t| Entry {
            ticket: 0,
            key,
            waiting: Some(Wait::new(t, ALLOWANCE, ALLOWANCE)),
        };
        let active = key();
        let other = Arc::new(Key(11, 9, "progress".into()));
        let cancelled = key();
        let mut entries = vec![
            Entry {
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
        let stalled = Wait::new(start, ALLOWANCE, dest.extra);
        assert_eq!(stalled.until, start + ALLOWANCE);
        // With 15 predecessors taking 150 ms each (2,250 ms total), progress keeps advancing up to 4 * ALLOWANCE.
        let mut advancing = Wait::new(start, ALLOWANCE, dest.extra);
        for writer in 1..=15 {
            let now = at(150 * writer);
            assert!(now < advancing.until);
            advancing.advance(now);
        }
        assert_eq!(advancing.until, start + 4 * ALLOWANCE);
    }
}
