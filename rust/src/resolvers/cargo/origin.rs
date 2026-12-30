//! The address of a registry or a Git repository, in the form in which Cargo compares two of them.
use std::collections::BTreeMap;

const CRATES_IO_INDEX: &str = "https://github.com/rust-lang/crates.io-index";

/// The place that a crate normally comes from.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Origin {
    CratesIo,
    At(String),
    /// A name that nothing in this repository explains, or a text that is no address.
    Unreadable,
}

impl Origin {
    pub const CRATES_IO: &str = "crates-io";

    pub fn address(&self) -> Option<&str> {
        match self {
            Self::CratesIo => Some(CRATES_IO_INDEX),
            Self::At(address) => Some(address),
            Self::Unreadable => None,
        }
    }

    /// `registries` has the addresses that the configuration gives to names.
    pub fn of(key: &str, registries: &BTreeMap<String, String>) -> Self {
        if key == Self::CRATES_IO {
            return Self::CratesIo;
        }
        address(registries.get(key).map_or(key, String::as_str)).map_or(Self::Unreadable, Self::At)
    }
}

/// The form in which Cargo compares two addresses: `http://GitHub.com/A/b.git/` is `https://github.com/a/b`.
fn address(text: &str) -> Option<String> {
    let (scheme, rest) = text.split_once("://")?;
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    // What else an address may contain can be written in more than one way.
    let plain = text.bytes().all(|b| b.is_ascii_graphic() && !matches!(b, b'?' | b'#' | b'\\'));
    if !plain || text.to_ascii_lowercase().contains("%2e") || scheme.is_empty() {
        return None;
    }
    let mut scheme = scheme.to_ascii_lowercase();
    let (user, host) = host.rsplit_once('@').map_or((None, host), |(user, host)| (Some(user), host));
    let mut host = host.to_ascii_lowercase();
    if let Some(port) = [("https", ":443"), ("http", ":80")].iter().find(|(name, _)| *name == scheme) {
        host = host.strip_suffix(port.1).unwrap_or(&host).to_owned();
    }
    if host.is_empty() && scheme != "file" {
        return None;
    }
    let mut parts = Vec::new();
    for part in path.strip_suffix('/').unwrap_or(path).split('/') {
        match part {
            "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    let mut path = parts.join("/");
    if host == "github.com" {
        scheme = "https".into();
        path.make_ascii_lowercase();
    }
    let path = path.strip_suffix(".git").unwrap_or(&path);
    let user = user.map(|user| format!("{user}@")).unwrap_or_default();
    Some(format!("{scheme}://{user}{host}/{path}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_compared_as_cargo_does() {
        for (text, wanted) in [
            ("http://github.com/Rust-Lang/crates.io-index.git", Some(CRATES_IO_INDEX)),
            ("ssh://git@github.com/A/b", Some("https://git@github.com/a/b")),
            ("https://Host:443/A/./x/../b.git/", Some("https://host/A/b")),
            ("https://host:8443/a", Some("https://host:8443/a")),
            ("sparse+https://index.crates.io/", Some("sparse+https://index.crates.io/")),
            ("file:///srv/a.git", Some("file:///srv/a")),
            ("company", None),
            ("://a/b", None),
            ("https:///a", None),
            ("https://host/%2E%2e/a", None),
            ("https://host/a b", None),
            ("https://host/a#b", None),
        ] {
            assert_eq!(address(text).as_deref(), wanted, "{text}");
        }
    }
}
