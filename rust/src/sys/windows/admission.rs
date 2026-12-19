//! In-process private writers take turns only for a single rename through close.
//! The table contains only active attempts and waiters, never sleeping retries.
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

// 23 backoffs between 24 attempts. Queue time and retry sleeps share this allowance.
pub(super) const ALLOWANCE: Duration = Duration::from_millis(2 + 4 + 8 + 16 + 19 * 32);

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
pub(super) struct Destination(Arc<Key>);
pub(super) struct Turn(Arc<Key>);

struct Entry {
    key: Arc<Key>,
    // A granted turn never expires. Its writer may still own the published handle.
    waiting_until: Option<Instant>,
}

static TURNS: Mutex<Vec<Entry>> = Mutex::new(Vec::new());
static CHANGED: Condvar = Condvar::new();

fn first<'a>(entries: &'a mut [Entry], key: &Key, now: Instant) -> Option<&'a mut Entry> {
    entries
        .iter_mut()
        .find(|e| *e.key == *key && e.waiting_until.is_none_or(|until| now < until))
}

impl Destination {
    pub(super) fn new(volume: u128, directory: u128, name: &str) -> Self {
        Self(Arc::new(Key(volume, directory, name.to_ascii_lowercase())))
    }

    pub(super) fn enter(&mut self, left: &mut Duration) -> Option<Turn> {
        // Declare the turn first so unwind releases the mutex before Turn::drop.
        let turn = Turn(self.0.clone());
        let mut entries = TURNS.lock().unwrap_or_else(|e| e.into_inner());
        let start = Instant::now();
        let busy = first(&mut entries, &self.0, start).is_some();
        let deadline = start + *left;
        entries.push(Entry {
            key: self.0.clone(),
            waiting_until: busy.then_some(deadline),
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
            if now >= deadline {
                return None;
            }
            let head = first(&mut entries, &self.0, now)?;
            if Arc::ptr_eq(&head.key, &self.0) {
                head.waiting_until = None;
                *left = deadline - now;
                return Some(turn);
            }
            // An expired waiter may be descheduled. Proceed without its cooperation.
            let wake = head.waiting_until.unwrap_or(deadline).min(deadline);
            (entries, _) = CHANGED
                .wait_timeout(entries, wake - now)
                .unwrap_or_else(|e| e.into_inner());
        }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut entries = TURNS.lock().unwrap_or_else(|e| e.into_inner());
        entries.retain(|e| !Arc::ptr_eq(&e.key, &self.0));
        drop(entries);
        CHANGED.notify_all();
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
        let entry = |waiting_until| Entry {
            key: key(),
            waiting_until,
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
}
