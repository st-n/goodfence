#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! `goodfence unity-import` as an agent runs it: without a terminal.

#[path = "support/repo.rs"]
mod support;

use std::fs;
use support::{Repo, text};

#[test]
fn only_a_person_at_a_terminal_can_write() {
    const POLICY: &str = "languages = [\"csharp\"]\n";
    let repo = Repo::new();
    repo.write(".goodfence/config.toml", POLICY);
    repo.write("Assets/Game.asmdef", "{\"name\": \"Game\"}");
    repo.publish("game");
    let import = |flags: &[&str]| {
        let out = repo.goodfence(&[&["unity-import"], flags].concat());
        (out.status.code(), text(&out.stdout), text(&out.stderr))
    };
    let (code, tables, counts) = import(&[]);
    assert!(code == Some(0) && tables.starts_with("[layers.csharp]\nunity = true\n\n[[layers.forbid]]\n"), "{tables}");
    assert!(tables.ends_with("reason = \"Runtime code cannot depend on test code.\"\n") && counts.contains("assemblies=1"), "{counts}");
    let (code, shown, reason) = import(&["--write"]);
    assert_eq!((code, shown.as_str()), (Some(2), ""));
    assert!(reason.contains("`goodfence unity-import --write` needs a person at a terminal"), "{reason}");
    assert_eq!(fs::read_to_string(repo.root.join(".goodfence/config.toml")).unwrap(), POLICY);

    let (code, shown, reason) = import(&["--verify"]);
    assert_eq!((code, shown.as_str()), (Some(1), ""));
    assert!(reason.contains("review Unity disabled"), "{reason}");
    repo.write(".goodfence/config.toml", &(POLICY.to_owned() + &tables));
    repo.publish("policy");
    assert_eq!(import(&["--verify"]).0, Some(0));
}
