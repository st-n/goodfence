//! Minimal loose objects exercise the native store, including parent traversal.
//! All policy content is stored in blobs. There are no worktree policy files.
use super::*;
use flate2::{Compression, write::ZlibEncoder};
use gix_hash::{Kind::Sha1, ObjectId as Id};
use gix_object::Kind;

struct Repo {
    temp: Fixture,
}

impl Repo {
    fn new() -> Self {
        let temp = Fixture::new();
        let admin = temp.0.join(".git");
        fs::create_dir_all(admin.join("objects/pack")).unwrap();
        fs::create_dir_all(admin.join("refs/heads")).unwrap();
        fs::write(admin.join("config"), "[core]\nrepositoryformatversion=0\n").unwrap();
        fs::write(admin.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        let mut index = b"DIRC\0\0\0\x02\0\0\0\0".to_vec();
        let mut digest = gix_hash::hasher(Sha1);
        digest.update(&index);
        index.extend(digest.try_finalize().unwrap().as_slice());
        fs::write(admin.join("index"), index).unwrap();
        Self { temp }
    }

    fn object(&self, kind: Kind, bytes: &[u8]) -> Id {
        let id = gix_object::compute_hash(Sha1, kind, bytes).unwrap();
        let hex = id.to_string();
        let dir = self.temp.0.join(".git/objects").join(&hex[..2]);
        fs::create_dir_all(&dir).unwrap();
        let mut out = ZlibEncoder::new(Vec::new(), Compression::fast());
        write!(out, "{kind} {}\0", bytes.len()).unwrap();
        out.write_all(bytes).unwrap();
        fs::write(dir.join(&hex[2..]), out.finish().unwrap()).unwrap();
        id
    }

    fn tree(&self, rows: &[(&str, Id)]) -> Id {
        let mut bytes = vec![];
        for (entry, id) in rows {
            bytes.extend(entry.bytes());
            bytes.push(0);
            bytes.extend(id.as_slice());
        }
        self.object(Kind::Tree, &bytes)
    }

    fn commit(&self, parents: &[Id], rows: &[(&str, Id)]) -> Id {
        let baseline = self.object(Kind::Blob, b"schema=1\ndetector='goodfence/2'\n");
        let policy = self.tree(&[("100644 baseline.toml", baseline)]);
        let mut entries = vec![("40000 .goodfence", policy)];
        entries.extend(rows);
        let mut text = format!("tree {}\n", self.tree(&entries));
        for parent in parents {
            text.push_str(&format!("parent {parent}\n"));
        }
        let who = "Fixture <fixture@example.invalid> 1700000000 +0000";
        text.push_str(&format!("author {who}\ncommitter {who}\n\nfixture\n"));
        self.object(Kind::Commit, text.as_bytes())
    }

    fn args(&self, target: Id, head: Id) -> CheckArgs {
        fs::write(self.temp.0.join(".git/refs/heads/main"), format!("{head}\n")).unwrap();
        CheckArgs {
            root: self.temp.0.clone(),
            target: Some(target.to_string()),
            as_of: Some(DAY.into()),
            ci: true,
            json: true,
            no_cache: true,
            workers: None,
        }
    }
}

#[test]
fn diverged_merges_target_and_head_and_preserves_fast_forward() {
    let r = Repo::new();
    let old = r.object(Kind::Blob, b"original");
    let left = r.object(Kind::Blob, b"target");
    let right = r.object(Kind::Blob, b"candidate");
    let a = "100644 a.txt";
    let b = "100644 b.txt";
    let root = r.commit(&[], &[]);
    let base = r.commit(&[root], &[(a, old), (b, old)]);
    let target = r.commit(&[base], &[(a, left), (b, old)]);
    let head = r.commit(&[base], &[(a, old), (b, right)]);
    let args = r.args(target, head);
    let merged = load(&args).unwrap();
    let records = &merged.candidate.records;
    assert_eq!(records["a.txt"], merged.base.records["a.txt"]);
    assert_eq!(records["b.txt"].1, *blake3::hash(b"candidate").as_bytes());
    assert_ne!(records["a.txt"], merged.head_records.unwrap()["a.txt"]);
    assert!(check(&args).unwrap().outcome.ok);

    let ff = r.args(base, head);
    assert_eq!(
        load(&ff).unwrap().candidate.records["a.txt"].1,
        *blake3::hash(b"original").as_bytes()
    );
    assert!(check(&ff).unwrap().outcome.ok);
    let behind = load(&r.args(target, base)).unwrap();
    assert_eq!(behind.candidate.records, behind.base.records);
}

#[test]
fn diverged_content_mode_deletion_and_directory_conflicts_refuse() {
    let r = Repo::new();
    let old = r.object(Kind::Blob, b"original");
    let a = "100644 a";
    let base = r.commit(&[], &[(a, old)]);
    let target = r.commit(&[base], &[(a, r.object(Kind::Blob, b"left"))]);
    for head in [
        r.commit(&[base], &[(a, r.object(Kind::Blob, b"right"))]),
        r.commit(&[base], &[("100755 a", old)]),
        r.commit(&[base], &[]),
    ] {
        let err = check(&r.args(target, head)).unwrap_err();
        assert!(err.message.contains("merge conflict at a"), "{err}");
    }
    let empty = r.commit(&[], &[]);
    let dir = r.tree(&[("100644 nested", old)]);
    let head = r.commit(&[empty], &[("40000 a", dir)]);
    let err = check(&r.args(r.commit(&[empty], &[(a, old)]), head)).unwrap_err();
    assert_eq!(err.code, "goodfence-path-collision");
}

#[test]
fn criss_cross_unrelated_missing_and_shallow_history_refuse() {
    let r = Repo::new();
    let root = r.commit(&[], &[]);
    let a = r.commit(&[root], &[]);
    let b = r.commit(&[root], &[("100644 b", r.object(Kind::Blob, b"b"))]);
    let first = r.commit(&[a, b], &[]);
    let second = r.commit(&[b, a], &[]);
    assert!(
        check(&r.args(first, second))
            .unwrap_err()
            .message
            .contains("ambiguous")
    );
    let unrelated = r.commit(&[], &[("100644 c", r.object(Kind::Blob, b"c"))]);
    assert!(
        check(&r.args(first, unrelated))
            .unwrap_err()
            .message
            .contains("no common")
    );
    let missing = r.commit(&[Id::from_hex(&[b'a'; 40]).unwrap()], &[]);
    assert!(check(&r.args(first, missing)).is_err());
    fs::write(r.temp.0.join(".git/shallow"), format!("{root}\n")).unwrap();
    assert!(check(&r.args(root, a)).is_err());
}

#[test]
fn identical_changes_and_one_sided_deletions_merge() {
    let r = Repo::new();
    let old = r.object(Kind::Blob, b"old");
    let new = r.object(Kind::Blob, b"shared change");
    let a = "100644 a";
    let b = "100644 b";
    let c = "100644 c";
    let base = r.commit(&[], &[(a, old), (b, old), (c, old)]);
    let target = r.commit(&[base], &[(a, new), (c, old)]);
    let head = r.commit(&[base], &[(a, new), (b, old)]);
    let merged = load(&r.args(target, head)).unwrap();
    assert_eq!(merged.candidate.records.len(), 2);
    assert_eq!(merged.candidate.records["a"], merged.base.records["a"]);
    assert!(!merged.candidate.records.contains_key("b"));
    assert!(!merged.candidate.records.contains_key("c"));
}
