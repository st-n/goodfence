#![forbid(unsafe_code)]
//! Canonical remote identity for target-branch push protection (N-PP1, Carbon F5).

use crate::{custody::paths::fold_key, git::admin::Config};
use std::{
    borrow::Cow,
    io::ErrorKind,
    path::{Component, Path, PathBuf},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RemoteKey {
    Net {
        host: String,
        port: Option<u16>,
        path: String,
    },
    Local {
        path: String,
        id: Option<(u64, u64)>,
        real: PathBuf,
        /// The folder that Git opens, if no link leads there.
        plain: Option<PathBuf>,
    },
}

impl RemoteKey {
    pub(crate) fn matches(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Net { host: h1, port: p1, path: a1 },
                Self::Net { host: h2, port: p2, path: a2 },
            ) => h1 == h2 && p1 == p2 && a1 == a2,
            (
                Self::Local { path: p1, id: i1, .. },
                Self::Local { path: p2, id: i2, .. },
            ) => p1 == p2 || (i1.is_some() && i1 == i2),
            _ => false,
        }
    }

    /// Whether these are two folders on this computer, each with a `branch` of its own. Addresses on a network never prove
    /// that: one server can have many.
    pub(crate) fn is_another(&self, other: &Self, branch: &str) -> bool {
        matches!((self.own_branch(branch), other.own_branch(branch)), (Some(a), Some(b)) if a != b)
    }

    /// The folder that Git opens for this path, if it stores the branch itself. Only the plainest form is a proof: no link,
    /// no `.git` file, no linked checkout and no damaged folder, which Git passes over.
    fn own_branch(&self, branch: &str) -> Option<(u128, u128)> {
        let Self::Local { plain: Some(plain), .. } = self else { return None };
        let folder = std::fs::canonicalize(plain).ok()?;
        let heads = folder.join("refs").join("heads");
        if folder.join("commondir").exists() || std::fs::canonicalize(&heads).ok()? != heads || !is_opened(&folder) || !keeps_its_branches(&folder) {
            return None;
        }
        // Git keeps a branch in a file of its own, in one file with others, or in tables.
        let mut places = vec![folder.join("packed-refs"), folder.join("reftable")];
        places.extend(branch.split('/').scan(heads, |at, part| {
            at.push(part);
            Some(at.clone())
        }));
        if let Ok(tables) = std::fs::read_dir(&places[1]) {
            places.extend(tables.map(|table| table.map(|table| table.path())).collect::<Result<Vec<_>, _>>().ok()?);
        }
        let is_own = |place: &PathBuf| match place.symlink_metadata() {
            Ok(found) => !found.is_symlink(),
            Err(err) => matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory),
        };
        if !places.iter().all(is_own) {
            return None;
        }
        let id = crate::sys::SafeDirHandle::open_root(&folder).and_then(|dir| dir.dir_identity()).ok()?;
        Some((id.volume_id, id.file_id))
    }
}

/// Whether the settings leave the branches in this folder: `extensions.refStorage` can also name another place.
fn keeps_its_branches(folder: &Path) -> bool {
    let Ok(raw) = std::fs::read(folder.join("config")) else { return false };
    // Like Git here, this follows no `include`.
    let Ok(file) = gix_config::File::from_bytes_no_includes(&raw, gix_config::file::Metadata::api(), Default::default()) else { return false };
    let mut extensions = file.sections().filter(|s| s.header().name().eq_ignore_ascii_case(b"extensions"));
    extensions.all(|s| s.body().values("refStorage").iter().all(|value| matches!(&value[..], b"files" | b"reftable")))
}

/// Whether Git surely opens this folder. It goes on to the next name if one of these is damaged.
fn is_opened(folder: &Path) -> bool {
    let head = folder.join("HEAD");
    if head.symlink_metadata().is_ok_and(|head| head.is_symlink()) {
        return false;
    }
    let Ok(head) = std::fs::read_to_string(head) else { return false };
    let head = head.trim_end_matches('\n');
    let is_id = matches!(head.len(), 40 | 64) && head.bytes().all(|b| b.is_ascii_hexdigit());
    // With the dot, a file or a folder that may not be entered does not count.
    (is_id || head.starts_with("ref: refs/")) && ["objects", "refs"].iter().all(|part| folder.join(part).join(".").exists())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_owned())
}

fn collapse_slashes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_slash = false;
    for ch in s.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
            }
            prev_slash = true;
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    out
}

fn strip_trailing_slash_dot(mut s: &str, preserve_root: bool) -> &str {
    loop {
        if preserve_root && s == "/" {
            break;
        }
        if let Some(rest) = s.strip_suffix("/.") {
            s = if rest.is_empty() && preserve_root { "/" } else { rest };
        } else if s.len() > usize::from(preserve_root) && s.ends_with('/') {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    if !preserve_root && s == "." {
        return "";
    }
    s
}

fn normalize_path_tail(s: &str, preserve_root: bool) -> String {
    let collapsed = collapse_slashes(s);
    let trimmed = strip_trailing_slash_dot(&collapsed, preserve_root);
    let trimmed = if !preserve_root {
        trimmed.trim_start_matches('/')
    } else {
        trimmed
    };
    let trimmed = strip_trailing_slash_dot(trimmed, preserve_root);
    let stripped = if trimmed != ".git"
        && trimmed != "/.git"
        && let Some(stem) = trimmed.strip_suffix(".git")
    {
        strip_trailing_slash_dot(stem, preserve_root)
    } else {
        trimmed
    };
    stripped.to_owned()
}

fn normalize_host(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    if lower == "ssh.github.com" {
        "github.com".into()
    } else {
        lower
    }
}

fn parse_scheme(raw: &str) -> Option<(String, &str)> {
    let (scheme, rest) = raw.split_once("://")?;
    let bytes = scheme.as_bytes();
    if bytes.is_empty()
        || !bytes[0].is_ascii_alphabetic()
        || !bytes.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    Some((scheme.to_ascii_lowercase(), rest))
}

fn parse_scp(raw: &str) -> Option<(&str, &str)> {
    if raw.starts_with('[') {
        let end = raw.find("]:")?;
        return Some((&raw[1..end], &raw[end + 2..]));
    }
    let colon = raw.find(':')?;
    let left = &raw[..colon];
    if left.is_empty() || left.contains('/') {
        return None;
    }
    if colon == 1 && left.as_bytes()[0].is_ascii_alphabetic() {
        return None;
    }
    let host = left.rsplit_once('@').map_or(left, |(_, h)| h);
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if host.is_empty() {
        return None;
    }
    Some((host, &raw[colon + 1..]))
}

fn lexical_clean(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(out.components().next_back(), None | Some(Component::RootDir | Component::Prefix(_))) {
                    out.pop();
                }
            }
            other => out.push(other),
        }
    }
    out
}

fn canonicalize_best(path: &Path) -> (PathBuf, Option<(u64, u64)>) {
    if let Ok(real) = std::fs::canonicalize(path) {
        return (real.clone(), dev_ino(&real));
    }
    let mut alt = path.as_os_str().to_owned();
    alt.push(".git");
    let alt_path = PathBuf::from(alt);
    if let Ok(real) = std::fs::canonicalize(&alt_path) {
        return (real.clone(), dev_ino(&real));
    }
    let mut cur = path;
    let mut tail = Vec::new();
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_owned());
        }
        if let Ok(mut real) = std::fs::canonicalize(parent) {
            for part in tail.into_iter().rev() {
                real.push(part);
            }
            return (real, None);
        }
        cur = parent;
    }
    (path.to_path_buf(), None)
}

#[cfg(unix)]
fn dev_ino(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path).ok()?;
    (meta.ino() != 0).then_some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn dev_ino(_path: &Path) -> Option<(u64, u64)> {
    None
}

fn parse_local(raw: &str, repo_root: &Path) -> RemoteKey {
    let joined = if Path::new(raw).is_absolute() {
        PathBuf::from(raw)
    } else {
        repo_root.join(raw)
    };
    let cleaned = lexical_clean(&joined);
    let (real, id) = canonicalize_best(&cleaned);
    let text = real.to_string_lossy().replace('\\', "/");
    let norm = normalize_path_tail(&text, text.starts_with('/'));
    RemoteKey::Local { path: norm, id, real, plain: plain_folder(&joined, &cleaned, repo_root) }
}

/// The first of the names that Git tries for this path, whatever is there. A link on the way to it can lead to the server.
/// Those above the repository itself are on the way to both.
fn plain_folder(asked: &Path, cleaned: &Path, repo_root: &Path) -> Option<PathBuf> {
    let found = ["/.git", "", ".git/.git", ".git"].into_iter().map(|end| {
        let mut path = cleaned.as_os_str().to_owned();
        // A resolved path of Windows (`\\?\C:\...`) takes no `/`.
        path.push(end.replace('/', std::path::MAIN_SEPARATOR_STR));
        PathBuf::from(path)
    });
    let found = found.into_iter().find(|path| path.symlink_metadata().is_ok())?;
    let is_link = |path: &Path| path.symlink_metadata().is_ok_and(|at| at.is_symlink());
    let has_link = asked.ancestors().chain(found.ancestors()).any(|at| !repo_root.starts_with(at) && is_link(at));
    (!has_link).then_some(found)
}

fn rewrite_prefix(url: &str, rules: &[(String, Vec<String>)]) -> Option<String> {
    let mut best: Option<(&str, &str)> = None;
    for (base, prefixes) in rules {
        for prefix in prefixes {
            if url.starts_with(prefix.as_str())
                && best.is_none_or(|(bp, _)| prefix.len() > bp.len())
            {
                best = Some((prefix.as_str(), base.as_str()));
            }
        }
    }
    best.map(|(prefix, base)| format!("{base}{}", &url[prefix.len()..]))
}

pub(crate) fn rewrite_push<'a>(
    url: &'a str,
    instead_of: &[(String, Vec<String>)],
    push_instead_of: &[(String, Vec<String>)],
) -> Cow<'a, str> {
    rewrite_prefix(url, push_instead_of)
        .or_else(|| rewrite_prefix(url, instead_of))
        .map_or(Cow::Borrowed(url), Cow::Owned)
}

pub(crate) fn effective_remote_urls(cfg: &Config, remote: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_unique = |u: String| {
        if !out.contains(&u) {
            out.push(u);
        }
    };
    if let Some(fetch) = cfg.fetch_urls.get(remote) {
        for u in fetch {
            push_unique(rewrite_prefix(u, &cfg.instead_of).unwrap_or_else(|| u.clone()));
        }
    }
    if let Some(push) = cfg.push_urls.get(remote)
        && !push.is_empty()
    {
        for u in push {
            push_unique(rewrite_prefix(u, &cfg.instead_of).unwrap_or_else(|| u.clone()));
        }
    } else if let Some(fetch) = cfg.fetch_urls.get(remote) {
        for u in fetch {
            push_unique(rewrite_push(u, &cfg.instead_of, &cfg.push_instead_of).into_owned());
        }
    }
    out
}

pub(crate) fn parse(raw: &str, repo_root: &Path) -> RemoteKey {
    if let Some((scheme, rest)) = parse_scheme(raw) {
        if scheme == "file" {
            let local_raw = if rest.starts_with('/') {
                rest
            } else if rest.len() >= 10 && rest[..10].eq_ignore_ascii_case("localhost/") {
                &rest[9..]
            } else {
                rest
            };
            let decoded = percent_decode(local_raw);
            let local = if cfg!(windows)
                && decoded.len() >= 3
                && decoded.as_bytes()[0] == b'/'
                && decoded.as_bytes()[1].is_ascii_alphabetic()
                && decoded.as_bytes()[2] == b':'
            {
                &decoded[1..]
            } else {
                &decoded
            };
            return parse_local(local, repo_root);
        }
        let (authority, path_raw) = rest.split_once('/').map_or((rest, ""), |(a, p)| (a, p));
        let hostport = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
        let (raw_host, mut port) = if let Some(after_open) = hostport.strip_prefix('[') {
            if let Some((h, tail)) = after_open.split_once(']') {
                let p = tail
                    .strip_prefix(':')
                    .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                    .and_then(|s| s.parse::<u16>().ok());
                (h, p)
            } else {
                (hostport, None)
            }
        } else if let Some((h, p)) = hostport.rsplit_once(':')
            && !p.is_empty()
            && p.bytes().all(|b| b.is_ascii_digit())
        {
            (h, p.parse::<u16>().ok())
        } else {
            (hostport, None)
        };
        let lower_host = raw_host.to_ascii_lowercase();
        let is_default = matches!(
            (scheme.as_str(), port),
            ("http", Some(80))
                | ("https", Some(443))
                | ("ssh" | "git+ssh" | "ssh+git", Some(22))
                | ("git", Some(9418))
                | ("ftp", Some(21))
                | ("ftps", Some(990))
        ) || (matches!(scheme.as_str(), "ssh" | "git+ssh" | "ssh+git")
            && lower_host == "ssh.github.com"
            && port == Some(443));
        if is_default {
            port = None;
        }
        let host = normalize_host(&lower_host);
        let decoded = percent_decode(path_raw);
        let folded = fold_key(&decoded);
        let path = normalize_path_tail(&folded, false);
        return RemoteKey::Net { host, port, path };
    }
    if let Some((raw_host, path_raw)) = parse_scp(raw) {
        let host = normalize_host(raw_host);
        let decoded = percent_decode(path_raw);
        let folded = fold_key(&decoded);
        let path = normalize_path_tail(&folded, false);
        return RemoteKey::Net { host, port: None, path };
    }
    parse_local(raw, repo_root)
}
