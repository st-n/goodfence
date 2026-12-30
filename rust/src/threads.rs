//! How many threads a command takes, and from which amount of work on.

use rayon::{ThreadPool, ThreadPoolBuilder};
use std::sync::OnceLock;

/// From so many files on, further threads save more time than it takes to start them.
const MANY_FILES: usize = 256;
const FEW: usize = 2;

const MOST: usize = 8;

/// What `--workers` says. The first command of a process decides.
static ASKED: OnceLock<usize> = OnceLock::new();

/// Half of the processors, so that other work goes on, and never more than `MOST`: each file in work needs memory.
fn usual(processors: usize) -> usize {
    (processors / 2).clamp(FEW, MOST)
}

/// As many threads as `--workers` says, or what is `right` for the processors. To count them reads several files of the
/// system, so only a step that needs many threads does it.
fn asked_or(right: fn(usize) -> usize) -> usize {
    ASKED.get().copied().unwrap_or_else(|| right(std::thread::available_parallelism().map_or(1, usize::from)))
}

fn start(count: usize) -> Result<ThreadPool, String> {
    ThreadPoolBuilder::new().num_threads(count).build().map_err(|e| e.to_string())
}

/// The threads that a command starts with: as many as it was asked for, else only a few.
pub(crate) fn first(asked: Option<usize>) -> Result<ThreadPool, String> {
    if let Some(asked) = asked {
        let _ = ASKED.set(asked);
    }
    start(asked.unwrap_or(FEW))
}

/// The threads for a short step that nothing else runs beside: one for each processor, up to `MOST`.
pub(crate) fn short_step() -> Result<ThreadPool, String> {
    start(asked_or(|processors| processors.min(MOST)))
}

/// How many threads a step with so many files takes, if `first` are there already.
fn wanted(files: usize, first: usize, all: impl FnOnce() -> usize) -> usize {
    if files < MANY_FILES { first } else { all().max(first) }
}

/// The threads for a step that reads so many files. If the system gives no more, those that are there do the work.
pub(crate) fn for_files(files: usize, first: &ThreadPool) -> &ThreadPool {
    static ALL: OnceLock<Option<ThreadPool>> = OnceLock::new();
    let there = first.current_num_threads();
    let count = wanted(files, there, || asked_or(usual));
    if count > there { ALL.get_or_init(|| start(count).ok()).as_ref().unwrap_or(first) } else { first }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_check_takes_half_of_the_processors_but_at_least_two_and_at_most_eight() {
        assert_eq!([1, 2, 3, 4, 7, 16, 17, 256].map(usual), [2, 2, 2, 2, 3, 8, 8, 8]);
    }

    #[test]
    fn a_step_with_few_files_starts_no_threads_and_does_not_count_the_processors() {
        assert_eq!(wanted(255, 2, || panic!("counted")), 2);
        assert_eq!([2, 3, 8].map(|all| wanted(256, 2, || all)), [2, 3, 8]);
        assert_eq!(wanted(256, 16, || 8), 16);
    }
}
