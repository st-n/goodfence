//! What a check of a normal small change costs, counted and not timed: the most memory it holds at a time, and how often it
//! asks for some. Both numbers are the same on a busy computer. A new check may cost something; then whoever adds it raises
//! the limit here and says what for.

#[path = "support/git_place.rs"]
mod support;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use support::{Place, place};

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static CALLS: AtomicUsize = AtomicUsize::new(0);

struct Counting;

fn count(new: usize, old: usize) {
    CALLS.fetch_add(1, Relaxed);
    let live = LIVE.fetch_add(new, Relaxed) + new;
    PEAK.fetch_max(live, Relaxed);
    LIVE.fetch_sub(old, Relaxed);
}

// SAFETY: each call goes on to the allocator of the system unchanged, and counting asks for no memory.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size(), 0);
        // SAFETY: the caller keeps the contract of `alloc`.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Relaxed);
        // SAFETY: the block is one of the system, with this layout.
        unsafe { System.dealloc(block, layout) }
    }
    unsafe fn realloc(&self, block: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        count(size, layout.size());
        // SAFETY: the block is one of the system, with this layout.
        unsafe { System.realloc(block, layout, size) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// The name of the variable with the arguments of the check that this process is to count.
const COUNTED: &str = "GF_COUNTED_CHECK";

/// No test of its own: the others start it as a process, so that nothing else is in the numbers.
#[test]
fn counted_check() {
    let Ok(words) = std::env::var(COUNTED) else { return };
    let argv: Vec<String> = words.split(' ').map(str::to_owned).collect();
    let calls = CALLS.load(Relaxed);
    PEAK.store(LIVE.load(Relaxed), Relaxed);
    let code = goodfence_native::check::dispatch(&argv).unwrap();
    eprintln!("counted {code} {} {}", PEAK.load(Relaxed), CALLS.load(Relaxed) - calls);
}

struct Project {
    place: Place,
    bytes: usize,
}

/// Another shape for each number, so that no function is a copy of another one.
fn expression(number: usize) -> String {
    let mut bits = number.wrapping_mul(0x9e37_79b9) ^ (number >> 3);
    let mut next = |count: usize| {
        bits = bits.wrapping_mul(1_103_515_245).wrapping_add(12_345) & 0x7fff_ffff;
        (bits >> 12) % count
    };
    (0..6).fold("a".to_owned(), |so_far, _| match next(5) {
        0 => format!("call({so_far}, 7)"),
        1 => format!("({so_far} - 3)"),
        2 => format!("{so_far} * a.field"),
        3 => format!("table[{so_far}]"),
        _ => format!("other.call(\"text\", {so_far})"),
    })
}

/// 160 files with functions and 160 with tests, in Rust and Python, a long header of C++, and a branch with a small change.
fn project() -> Project {
    let place = place();
    let mut bytes = 0;
    let mut write = |path: &str, text: String| {
        bytes += text.len();
        place.write(path, &text);
    };
    let config = support::CONFIG.to_owned() + "languages = [\"cpp\", \"python\", \"rust\"]\n";
    write(".goodfence/config.toml", config);
    write("Cargo.toml", "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n".into());
    write("src/lib.rs", (0..80).map(|i| format!("pub mod m{i};\n")).collect());
    for i in 0..80 {
        let body = |kind: usize, k: usize, end: &str| -> String {
            (0..12).map(|n| format!("    v{n} = {}{end}\n", expression(((kind * 80 + i) * 8 + k) * 12 + n))).collect()
        };
        let code = |k| format!("pub fn work_{k}(a: u64) -> u64 {{\n{}    v0 + v11\n}}\n", body(0, k, ";"));
        write(&format!("src/m{i}.rs"), (0..8).map(code).collect());
        let test = |k| format!("#[test]\nfn it_works_{k}() {{\n{}    assert_eq!(v0, v11);\n}}\n", body(1, k, ";"));
        write(&format!("tests/t{i}.rs"), (0..8).map(test).collect());
        let code = |k| format!("def work_{k}(a):\n{}    return v0 + v11\n", body(2, k, ""));
        write(&format!("pkg/m{i}.py"), (0..8).map(code).collect());
        let test = |k| format!("def test_{k}(a):\n{}    assert v0 == v11\n", body(3, k, ""));
        write(&format!("tests/test_m{i}.py"), (0..8).map(test).collect());
    }
    let values = (0..20_000).map(|n| format!("extern int value_{n};\n")).collect::<String>();
    write("include/values.h", format!("#pragma GCC diagnostic ignored \"-Wshadow\"\n{values}"));
    place.commit("many files");
    place.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    place.write("src/m7.rs", "pub fn small() -> u64 {\n    7\n}\n");
    place.write("tests/test_m7.py", "def test_small():\n    assert small() == 7\n");
    place.commit("small change");
    Project { place, bytes }
}

impl Project {
    /// The most bytes at a time for each 100 bytes of source, and the requests for memory for each 10,000.
    fn cost(&self, options: &str) -> [usize; 2] {
        let itself = std::env::current_exe().unwrap();
        let mut command = self.place.command(itself.to_str().unwrap(), "repo", &["--exact", "counted_check", "--nocapture"]);
        let out = command.env(COUNTED, format!("check --workers 1{options}")).output().unwrap();
        let said = String::from_utf8(out.stderr).unwrap();
        let line = said.lines().find_map(|line| line.strip_prefix("counted ")).unwrap_or_else(|| panic!("{said}"));
        let numbers: Vec<usize> = line.split(' ').map(|number| number.parse().unwrap()).collect();
        assert_eq!(numbers[0], 0, "{}", String::from_utf8_lossy(&out.stdout));
        [numbers[1] * 100 / self.bytes, numbers[2] * 10_000 / self.bytes]
    }

    /// Without a cache, as CI checks, and with a cache that an earlier check has filled.
    fn costs(&self) -> [(&'static str, [usize; 2]); 3] {
        self.cost("");
        [" --no-cache", " --ci --target origin/main", ""].map(|options| (options, self.cost(options)))
    }
}

/// Each limit is a fifth above what the check needed when it was set.
#[track_caller]
fn assert_below(which: usize, limits: [usize; 3]) {
    for ((options, cost), limit) in project().costs().into_iter().zip(limits) {
        eprintln!("check{options}: {} of {limit}", cost[which]);
        assert!(cost[which] <= limit, "check{options}: {} instead of at most {limit}", cost[which]);
    }
}

#[test]
fn a_small_change_needs_no_more_memory_than_a_fixed_part_of_the_source() {
    assert_below(0, [810, 815, 865]);
}

#[test]
fn a_small_change_makes_no_more_work_than_a_fixed_part_of_the_source() {
    assert_below(1, [8_900, 8_900, 670]);
}
