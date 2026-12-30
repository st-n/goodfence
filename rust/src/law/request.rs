//! The request that CI judges, with its comments, as the workflow writes it to a file for `check --ci --approvals FILE`.
use super::approval::Comment;
use crate::{graph::invalid, types::FenceResult};
use serde::Deserialize;
use std::{fs::File, io::Read, path::Path};

/// GitHub allows 65,536 characters in one comment.
const MAX_BYTES: u64 = 16 << 20;

/// The workflow leaves nothing out. Which comments count is decided here.
#[derive(Clone, Debug)]
pub struct Request {
    /// The number of the repository at GitHub. A new name does not change it.
    pub repository: u64,
    /// The branch that it goes to.
    pub target: String,
    /// When somebody last opened it again, in seconds since 1970.
    pub reopened: Option<i64>,
    pub comments: Vec<Comment>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Written {
    repository: u64,
    target: String,
    #[serde(deserialize_with = "Option::deserialize")]
    reopened: Option<String>,
    comments: Vec<WrittenComment>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WrittenComment {
    author: String,
    body: String,
    edited: bool,
    created: String,
}

/// Seconds since 1970 of the one form that GitHub writes: `2026-12-23T21:57:03Z`.
fn seconds(text: &str) -> Option<i64> {
    let form = b"0000-00-00T00:00:00Z";
    let is_form = text.len() == form.len() && text.bytes().zip(form).all(|(is, &like)| if like == b'0' { is.is_ascii_digit() } else { is == like });
    let part = |from: usize, to: usize| text.get(from..to)?.parse::<i64>().ok();
    let (year, month, day) = (part(0, 4).filter(|_| is_form)?, part(5, 7)?, part(8, 10)?);
    let (hour, minute, second) = (part(11, 13)?, part(14, 16)?, part(17, 19)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    // The year begins in March, so that the leap day is its last one.
    let (year, month) = if month > 2 { (year, month - 3) } else { (year - 1, month + 9) };
    let days = 365 * year + year.div_euclid(4) - year.div_euclid(100) + year.div_euclid(400) + (153 * month + 2) / 5 + day - 1;
    Some((days - 719_468) * 86_400 + hour * 3_600 + minute * 60 + second)
}

impl Request {
    pub fn read(path: &Path) -> FenceResult<Self> {
        let refuse = |what: &str| invalid(format!("`--approvals`: {} {what}", path.display()));
        let mut raw = Vec::new();
        let file = File::open(path).map_err(|_| refuse("cannot be opened"))?;
        file.take(MAX_BYTES + 1).read_to_end(&mut raw).map_err(|_| refuse("cannot be read"))?;
        if raw.len() as u64 > MAX_BYTES {
            return Err(refuse("is too large"));
        }
        // The comments are text of strangers, so the message repeats nothing of them.
        let written: Written = serde_json::from_slice(&raw)
            .map_err(|e| refuse(&format!("is not what the workflow writes (line {}, column {})", e.line(), e.column())))?;
        if written.target.is_empty() || written.comments.iter().any(|c| c.author.is_empty()) {
            return Err(refuse("has an empty name"));
        }
        let time = |text: &str| seconds(text).ok_or_else(|| refuse("has a time that is not like 2026-12-23T21:57:03Z"));
        let comment = |c: WrittenComment| Ok(Comment { created: time(&c.created)?, author: c.author, body: c.body, edited: c.edited });
        Ok(Self {
            repository: written.repository,
            target: written.target,
            reopened: written.reopened.as_deref().map(time).transpose()?,
            comments: written.comments.into_iter().map(comment).collect::<FenceResult<_>>()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn read(text: &str) -> Result<Request, String> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("goodfence-request-{}-{n}.json", std::process::id()));
        std::fs::write(&path, text).unwrap();
        let read = Request::read(&path).map_err(|e| e.message);
        std::fs::remove_file(&path).unwrap();
        read
    }

    const COMMENT: &str = r#"{"author": "ada", "body": "yes\n", "edited": false, "created": "2026-12-23T21:57:03Z"}"#;

    fn request(reopened: &str, comments: &str) -> String {
        format!(r#"{{"repository": 7, "target": "main", "reopened": {reopened}, "comments": [{comments}]}}"#)
    }

    #[test]
    fn times_are_seconds_since_1970() {
        for (text, expected) in [
            ("1970-01-01T00:00:00Z", Some(0)),
            ("2000-02-29T23:59:59Z", Some(951_868_799)),
            ("2000-03-01T00:00:00Z", Some(951_868_800)),
            ("2026-12-23T21:57:03Z", Some(1_798_063_023)),
            ("2026-13-23T21:57:03Z", None),
            ("2026-12-23T24:57:03Z", None),
            ("2026-12-23 21:57:03Z", None),
        ] {
            assert_eq!(seconds(text), expected, "{text}");
        }
    }

    #[test]
    fn a_request_is_read_whole() {
        let found = read(&request(r#""2026-12-23T22:00:00Z""#, COMMENT)).unwrap();
        assert_eq!((found.repository, found.target.as_str(), found.reopened), (7, "main", Some(1_798_063_200)));
        let [comment] = &found.comments[..] else { panic!("{found:?}") };
        assert_eq!((comment.author.as_str(), comment.body.as_str(), comment.edited, comment.created), ("ada", "yes\n", false, 1_798_063_023));
        assert!(read(&request("null", "")).unwrap().comments.is_empty());
    }

    #[test]
    fn what_the_workflow_does_not_write_is_refused_without_repeating_it() {
        for (text, why) in [
            (request("null", &COMMENT.replace(r#""edited": false, "#, "")), "is not what the workflow writes"),
            (request("null", &COMMENT.replace(r#""edited": false"#, r#""edited": false, "edited": true"#)), "is not what the workflow writes"),
            (request("null", &COMMENT.replace("author", "by")), "is not what the workflow writes"),
            (request("null", COMMENT).replace(r#""reopened": null, "#, ""), "is not what the workflow writes"),
            (request("null", &COMMENT.replace("ada", "")), "has an empty name"),
            (request("null", &COMMENT.replace("03Z", "03+01:00")), "has a time"),
            (request(r#""yesterday""#, COMMENT), "has a time"),
            (request("null", COMMENT) + "x", "is not what the workflow writes"),
            (String::new(), "is not what the workflow writes"),
        ] {
            let refusal = read(&text).unwrap_err();
            assert!(refusal.starts_with("`--approvals`: ") && refusal.contains(why), "{text}: {refusal}");
            assert!(!refusal.contains("yes"), "{refusal}");
        }
        assert!(Request::read(Path::new("/nonexistent/request.json")).is_err());
    }
}
