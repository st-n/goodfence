//! Validate the bounded lockfile profile and resolve dependency strings to
//! exact package keys before making any permission decisions.
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

pub(super) type Key<'a> = (&'a str, &'a str, Option<&'a str>);
pub(super) type Catalog<'a> = BTreeMap<Key<'a>, Option<&'a str>>;
pub(super) struct Graph<'a> {
    pub packages: Catalog<'a>,
    pub unused: Catalog<'a>,
    pub edges: BTreeSet<(Key<'a>, Key<'a>)>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Document {
    version: i64,
    package: Vec<Package>,
    #[serde(default)]
    patch: Patch,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Patch {
    #[serde(default)]
    unused: Vec<Package>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Package {
    name: String,
    version: String,
    source: Option<String>,
    checksum: Option<String>,
    dependencies: Option<Vec<String>>,
}

pub(super) type Error = (&'static str, &'static str);
type Result<T> = std::result::Result<T, Error>;
fn malformed(reason: &'static str) -> Error {
    ("malformed", reason)
}

/// The versions that are read, and the answer for every other one.
const READ: std::ops::RangeInclusive<i64> = 3..=4;
const MARK: char = '\u{feff}';
const UNSUPPORTED: Error = ("unsupported-version", "version");

fn number(s: &str) -> bool {
    !s.is_empty() && (s == "0" || !s.starts_with('0')) && s.bytes().all(|b| b.is_ascii_digit())
}

fn identifiers(s: &str, prerelease: bool) -> bool {
    s.split('.').all(|id| {
        !id.is_empty()
            && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            && (!prerelease || !id.bytes().all(|b| b.is_ascii_digit()) || number(id))
    })
}

pub(super) fn track(version: &str) -> Option<[u64; 3]> {
    let mut core = version;
    if let Some((v, build)) = core.split_once('+') {
        identifiers(build, false).then_some(())?;
        core = v;
    }
    if let Some((v, pre)) = core.split_once('-') {
        identifiers(pre, true).then_some(())?;
        core = v;
    }
    let mut parts = core.split('.');
    let mut result = [0; 3];
    let mut significant = true;
    for part in &mut result {
        let n = parts.next()?;
        number(n).then_some(())?;
        let n = n.parse().ok()?;
        if significant {
            *part = n;
            significant = n == 0;
        }
    }
    parts.next().is_none().then_some(result)
}

fn hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn url_part(s: &str) -> bool {
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            if !(0..2).all(|_| bytes.next().is_some_and(|c| c.is_ascii_hexdigit())) {
                return false;
            }
        } else if !b.is_ascii_alphanumeric() && !b"._~!$&'*,+/=:@;-".contains(&b) {
            return false;
        }
    }
    !s.is_empty()
}

fn valid_source(source: &str) -> bool {
    let Some((kind, mut url)) = source.split_once('+') else {
        return false;
    };
    if kind == "git" {
        let Some((base, commit)) = url.rsplit_once('#') else {
            return false;
        };
        if !matches!(commit.len(), 40 | 64) || !hex(commit) {
            return false;
        }
        url = base;
        if let Some((base, query)) = url.split_once('?') {
            let Some(("branch" | "tag" | "rev", value)) = query.split_once('=') else {
                return false;
            };
            if !url_part(value) {
                return false;
            }
            url = base;
        }
    } else if !matches!(kind, "registry" | "sparse") {
        return false;
    }
    let Some((scheme, address)) = url.split_once("://") else {
        return false;
    };
    let Some((mut host, path)) = address.split_once('/') else {
        return false;
    };
    if !url_part(path) {
        return false;
    }
    match scheme {
        "file" => return host.is_empty() && kind != "sparse",
        "http" | "https" => {}
        "git" | "ssh" if kind == "git" => host = host.strip_prefix("git@").unwrap_or(host),
        _ => return false,
    }
    if let Some((name, port)) = host.split_once(':') {
        if !(1..=5).contains(&port.len()) || !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        host = name;
    }
    host.split('.')
        .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)))
}

impl Package {
    fn key(&self) -> Key<'_> {
        (&self.name, &self.version, self.source.as_deref())
    }
}

fn catalog(rows: &[Package], unused: bool) -> Result<Catalog<'_>> {
    let mut result = Catalog::new();
    for row in rows {
        let (name, version, source) = row.key();
        if name.len() > 256 || version.len() > 256 || source.is_some_and(|s| s.len() > 8192) {
            return Err(("limit", "field-bytes"));
        }
        if name.is_empty()
            || name.starts_with('-')
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        {
            return Err(malformed("name"));
        }
        if track(version).is_none() {
            return Err(malformed("version"));
        }
        if source.is_some_and(|s| !valid_source(s)) {
            return Err(malformed("source"));
        }
        if row.checksum.as_ref().is_some_and(|s| s.len() != 64 || !hex(s)) {
            return Err(malformed("checksum"));
        }
        if unused && row.dependencies.is_some() {
            return Err(malformed("patch"));
        }
        if result.insert(row.key(), row.checksum.as_deref()).is_some() {
            return Err(malformed("duplicate-key"));
        }
    }
    Ok(result)
}

#[derive(Default)]
struct Index<'a> {
    versions: BTreeMap<&'a str, BTreeSet<&'a str>>,
    by_version: BTreeMap<(&'a str, &'a str), Vec<Key<'a>>>,
    qualified: BTreeMap<Key<'a>, Vec<Key<'a>>>,
}

impl<'a> Index<'a> {
    fn add(&mut self, key @ (name, version, source): Key<'a>) {
        self.versions.entry(name).or_default().insert(version);
        self.by_version.entry((name, version)).or_default().push(key);
        let url = source.map(|s| s.split('#').next().unwrap());
        self.qualified.entry((name, version, url)).or_default().push(key);
    }

    fn resolve(&self, dep: &str) -> Result<Key<'a>> {
        if dep.len() > 8192 {
            return Err(("limit", "field-bytes"));
        }
        let mut parts = dep.split(' ');
        let name = parts.next().unwrap();
        let version = if let Some(v) = parts.next() {
            v
        } else {
            let versions = self
                .versions
                .get(name)
                .ok_or(malformed("unresolved-dependency"))?;
            if versions.len() != 1 {
                return Err(malformed("ambiguous-dependency"));
            }
            versions.first().unwrap()
        };
        let candidates = if let Some(spec) = parts.next() {
            let source = spec
                .strip_prefix('(')
                .and_then(|s| s.strip_suffix(')'))
                .ok_or(malformed("dependency"))?;
            if parts.next().is_some() {
                return Err(malformed("dependency"));
            }
            self.qualified.get(&(name, version, Some(source)))
        } else {
            self.qualified
                .get(&(name, version, None))
                .or_else(|| self.by_version.get(&(name, version)))
        };
        match candidates.map(Vec::as_slice) {
            Some([key]) => Ok(*key),
            None => Err(malformed("unresolved-dependency")),
            _ => Err(malformed("ambiguous-dependency")),
        }
    }
}

// Serde also accepts inline arrays of tables for Vec<Package>. Restrict
// records to Cargo's table headers and cap their number before allocating
// the document. TOML decoding still checks syntax and field types.
fn preflight(text: &str) -> Result<usize> {
    let mut records = 0;
    for line in text.lines().map(str::trim_start) {
        if line.is_empty() || line.starts_with(['#', ']', '"', '\'']) {
            continue;
        }
        if line.starts_with('[') {
            let header = line.split('#').next().unwrap().replace([' ', '\t'], "");
            match header.as_str() {
                "[[package]]" | "[[patch.unused]]" => records += 1,
                "[patch]" => {}
                _ => return Err(malformed("profile")),
            }
            if records > 16_384 {
                return Err(("limit", "packages"));
            }
        } else if let Some((key, value)) = line.split_once('=')
            && (!matches!(
                key.trim_end(),
                "version" | "name" | "source" | "checksum" | "dependencies"
            ) || value.trim_start().starts_with("\"\"\"")
                || value.trim_start().starts_with("'''"))
        {
            return Err(malformed("profile"));
        }
    }
    Ok(records)
}

/// The version that a lockfile names in its first entry, where Cargo writes it.
fn named_version(text: &str) -> Option<i64> {
    let first = text.lines().map(str::trim).find(|line| !line.is_empty() && !line.starts_with('#'))?;
    let value = first.strip_prefix("version")?.trim_start().strip_prefix('=')?;
    value.split('#').next()?.trim().parse().ok()
}

impl Document {
    pub fn parse(raw: &[u8], total: &mut usize) -> Result<Self> {
        *total += raw.len();
        if raw.len() > 4 << 20 {
            return Err(("limit", "bytes"));
        }
        if *total > 16 << 20 {
            return Err(("limit", "total-bytes"));
        }
        let text = str::from_utf8(raw).map_err(|_| malformed("utf8"))?;
        // Cargo skips one byte order mark, so everything behind it counts. It refuses a second one.
        let text = text.strip_prefix(MARK).unwrap_or(text);
        if text.starts_with(MARK) {
            return Err(malformed("toml"));
        }
        // A later version can have fields that nobody knows here, which is no mistake in the file.
        if named_version(text).is_some_and(|version| !READ.contains(&version)) {
            return Err(UNSUPPORTED);
        }
        let count = preflight(text)?;
        let doc: Self = toml::from_str(text).map_err(|_| malformed("toml"))?;
        if count != doc.package.len() + doc.patch.unused.len() {
            return Err(malformed("profile"));
        }
        Ok(doc)
    }

    pub fn graph(&self) -> Result<Graph<'_>> {
        if !READ.contains(&self.version) {
            return Err(UNSUPPORTED);
        }
        if self.package.is_empty() {
            return Err(malformed("package"));
        }
        let packages = catalog(&self.package, false)?;
        let unused = catalog(&self.patch.unused, true)?;
        let mut index = Index::default();
        for &key in packages.keys() {
            index.add(key);
        }
        let mut edges = BTreeSet::new();
        for row in &self.package {
            for dep in row.dependencies.iter().flatten() {
                if edges.len() >= 131_072 {
                    return Err(("limit", "dependencies"));
                }
                if !edges.insert((row.key(), index.resolve(dep)?)) {
                    return Err(malformed("duplicate-dependency"));
                }
            }
        }
        Ok(Graph {
            packages,
            unused,
            edges,
        })
    }
}
