//! The number of threads changes how long a check takes and nothing else.

#[path = "support/git_place.rs"]
mod support;

use support::{Place, place};

/// The exit code and every byte, which have to be the same with any number of threads.
fn answer(repo: &Place) -> (i32, String) {
    let ask = |threads: &str| repo.run("repo", &["check", "--no-cache", "--workers", threads]);
    let one = ask("1");
    for threads in ["2", "8", "16"].repeat(5) {
        assert_eq!(ask(threads), one, "{threads} threads");
    }
    one
}

#[test]
fn any_number_of_threads_gives_the_same_bytes() {
    let repo = place();
    for i in 0..200 {
        repo.write(&format!("d{}/m{i}.py", i % 9), &format!("import m{}\nx = {i}\n", (i + 1) % 200));
        repo.write(&format!("cs/C{i}.cs"), &format!("namespace N{};\nclass C{i} {{ }}\n", i % 7));
    }
    repo.commit("many files");
    repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    for i in (0..200).step_by(3) {
        repo.write(&format!("d{}/m{i}.py", i % 9), &"x = 1\n".repeat(1300 + i));
    }
    let (code, said) = answer(&repo);
    assert_eq!(code, 0, "{said}");
    assert!(said.contains("67 warnings"), "{said}");
    // The first object of each batch is read before the last one of the batch in front, if both have a thread.
    let tree = repo.git(&["ls-tree", "-r", "origin/main"]);
    let mut blobs: Vec<&str> = tree.lines().map(|line| &line[12..52]).collect();
    blobs.sort_unstable();
    blobs.dedup();
    let damaged: Vec<_> = [31, 32, 64, 96].map(|at| blobs[at]).into();
    for id in &damaged {
        let path = repo.root.join("repo/.git/objects").join(&id[..2]).join(&id[2..]);
        std::fs::remove_file(&path).unwrap();
        std::fs::write(path, "no object").unwrap();
    }
    let (code, said) = answer(&repo);
    assert_eq!(code, 2, "{said}");
    assert!(said.contains(damaged[0]), "{said}");
}
