//! The 16-writer test owns this bounded flight recorder. Queue snapshots
//! append to the caller's preallocated buffer under the existing table lock.
//! Only the parent can print, after it has joined every started worker.
#![forbid(unsafe_code)]

use std::{
    cell::RefCell,
    collections::VecDeque,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

const CAP: usize = 512;
type Event = (u64, u32, &'static str, [u64; 4]);

pub(crate) struct Capture {
    start: Instant,
    sequence: AtomicU32,
    slots: [OnceLock<Rows>; 16],
}
#[derive(Default)]
struct Rows {
    events: VecDeque<Event>,
    dropped: usize,
}
struct Log {
    run: Arc<Capture>,
    rows: Rows,
    // When the active write reached the queue. The ring may drop that event.
    entered: Option<u64>,
}
thread_local! {
    static LOG: RefCell<Option<Log>> = const { RefCell::new(None) };
}

impl Capture {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            start: Instant::now(),
            sequence: AtomicU32::new(0),
            slots: Default::default(),
        })
    }

    pub(crate) fn begin(self: &Arc<Self>, writer: usize) -> Worker {
        let rows = Rows {
            events: VecDeque::with_capacity(CAP),
            dropped: 0,
        };
        LOG.set(Some(Log {
            run: self.clone(),
            rows,
            entered: None,
        }));
        Worker(writer)
    }

    fn emit(&self, started: usize, failed: u16) {
        eprintln!(
            "GFQ1 start {started} {failed} {}",
            self.sequence.load(Ordering::Relaxed)
        );
        for (writer, slot) in self.slots.iter().enumerate() {
            let Some(rows) = slot.get() else {
                eprintln!("GFQ1 missing {writer}");
                continue;
            };
            eprintln!(
                "GFQ1 writer {writer} {} {}",
                rows.events.len(),
                rows.dropped
            );
            for (index, (ns, seq, tag, [a, b, c, d])) in rows.events.iter().enumerate() {
                let index = rows.dropped + index;
                eprintln!("GFQ1 {writer} {index} {ns} {seq} {tag} {a} {b} {c} {d}");
            }
        }
        eprintln!("GFQ1 end");
    }
}

pub(crate) struct Worker(usize);
impl Drop for Worker {
    fn drop(&mut self) {
        if let Some(log) = LOG.take() {
            let _ = log.run.slots[self.0].set(log.rows);
        }
    }
}

pub(crate) fn ns(d: Duration) -> u64 {
    d.as_nanos().try_into().unwrap_or(u64::MAX)
}

// Sequence 0 is outside the queue mutex. Durations are integer nanoseconds.
fn record(at: Option<Instant>, tag: &'static str, data: [u64; 4]) -> u32 {
    LOG.with_borrow_mut(|log| {
        let Some(log) = log else { return 0 };
        let seq = if at.is_some() {
            log.run.sequence.fetch_add(1, Ordering::Relaxed) + 1
        } else {
            0
        };
        // Each writer stops on its first unexpected error. Keep that terminal status and
        // error together even on overflow. Any drop invalidates queue replay.
        if log.rows.events.len() == CAP {
            log.rows.events.pop_front();
            log.rows.dropped += 1;
        }
        let elapsed = at
            .unwrap_or_else(Instant::now)
            .checked_duration_since(log.run.start)
            .map_or(u64::MAX, ns);
        match tag {
            "creating" => log.entered = None,
            "queue" | "take" => _ = log.entered.get_or_insert(elapsed),
            _ => {}
        }
        log.rows
            .events
            .push_back((elapsed, seq, tag, data));
        seq
    })
}

pub(crate) fn locked(at: Instant, tag: &'static str, data: [u64; 4]) -> u32 {
    record(Some(at), tag, data)
}

pub(crate) fn mark(tag: &'static str, value: u64) {
    record(None, tag, [value, 0, 0, 0]);
}

/// Time from the active write reaching the queue to its expiry there, once.
/// Creating and flushing the temporary do not count. None if the refused
/// attempt still had time left before its own deadline.
pub(crate) fn waited() -> Option<Duration> {
    LOG.with_borrow_mut(|log| {
        let log = log.as_mut()?;
        let entered = log.entered.take()?;
        let (expired, _, _, [_, left, ..]) = log.rows.events.iter().rfind(|e| e.2 == "expire")?;
        let waited = expired.checked_sub(entered)?;
        (*left == 0).then(|| Duration::from_nanos(waited))
    })
}

pub(crate) struct OnFailure<'a>(&'a Capture, usize, u16);

impl Capture {
    pub(crate) fn on_failure(&self, started: usize, failed: u16) -> OnFailure<'_> {
        OnFailure(self, started, failed)
    }
}
impl Drop for OnFailure<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.emit(self.1, self.2);
        }
    }
}
