//! `[layers.cpp]`: where C and C++ look for a header.
use crate::{graph::Rule, policy_values as values, types::FenceResult};
use rustc_hash::FxHashSet;
use serde::{Deserialize, Deserializer};
use std::sync::LazyLock;

/// One table `[[layers.cpp.search]]`. `None` for `entry_root` stands for a key that is not there.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CppSearch {
    pub id: String,
    #[serde(deserialize_with = "sorted")]
    pub from: Vec<String>,
    pub include_roots: Vec<String>,
    #[serde(default)]
    pub quote_roots: Vec<String>,
    #[serde(default)]
    pub system_roots: Vec<String>,
    pub entry_root: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CppLayers {
    pub include_roots: Vec<String>,
    #[serde(default, deserialize_with = "sorted")]
    pub internal_headers: Vec<String>,
    #[serde(default, deserialize_with = "sorted")]
    pub external_headers: Vec<String>,
    #[serde(default, deserialize_with = "sorted")]
    pub generated_headers: Vec<String>,
    #[serde(default)]
    pub uht_generated_headers: bool,
    #[serde(default, deserialize_with = "sorted")]
    pub search: Vec<CppSearch>,
}

/// The order of these entries means nothing, so another order is no change of the policy. That of the roots counts.
fn sorted<'de, D: Deserializer<'de>, T: Deserialize<'de> + Ord>(input: D) -> Result<Vec<T>, D::Error> {
    let mut entries = Vec::deserialize(input)?;
    entries.sort();
    Ok(entries)
}

/// The table is there exactly if a rule names C and C++.
/// Python reports these two as a configuration error (exit 2), and every other mistake in the table as a finding.
pub(crate) const UNPAIRED: [&str; 2] = ["is missing, but a rule names C and C++", "is there, but no rule names C and C++"];

pub(super) fn validate(table: Option<&CppLayers>, rules: &[Rule]) -> FenceResult<()> {
    let is_ruled = rules.iter().any(|rule| rule.langs.iter().any(|lang| lang == "cpp"));
    let table = match (table, is_ruled) {
        (None, false) => return Ok(()),
        (Some(table), true) => table,
        (None, true) => {
            return Err(values::refuse("layers.cpp", UNPAIRED[0], "add `[layers.cpp]` with `include_roots = [\".\"]`"));
        }
        (Some(_), false) => {
            return Err(values::refuse("layers.cpp", UNPAIRED[1], "add \"cpp\" to `langs` of a rule, or remove the table"));
        }
    };
    list("layers.cpp.include_roots", &table.include_roots, values::directory)?;
    headers(table)?;
    at_most_256("layers.cpp.search", table.search.len())?;
    let mut ids = FxHashSet::default();
    for profile in &table.search {
        search(profile)?;
        if !ids.insert(&profile.id) {
            return Err(values::refuse("layers.cpp.search.id", format!("two profiles have the name {:?}", profile.id), "rename one of them"));
        }
    }
    Ok(())
}

fn at_most_256(key: &str, entries: usize) -> FenceResult<()> {
    if entries > 256 {
        return Err(values::refuse(key, format!("has {entries} entries, at most 256 are read"), "join some of them"));
    }
    Ok(())
}

fn list(key: &str, entries: &[String], read: impl Fn(&str, &str) -> FenceResult<()>) -> FenceResult<()> {
    at_most_256(key, entries.len())?;
    values::list(key, entries, true, read)
}

/// No name may have two owners, else the order of the questions decides what a rule sees.
fn headers(table: &CppLayers) -> FenceResult<()> {
    let CppLayers { internal_headers: internal, external_headers: external, generated_headers: generated, .. } = table;
    for (key, names) in [("layers.cpp.internal_headers", internal), ("layers.cpp.external_headers", external)] {
        list(key, names, |key, name| {
            if name.len() > 1024 || !is_external(name) {
                let next = "write it as in `#include`, such as `fmt/core.h`, or `fmt/**` for a folder";
                return Err(values::refuse(key, format!("{name:?} is no name of a header"), next));
            }
            if table.uht_generated_headers && !name.contains('/') && name.strip_suffix(".generated.h").is_some_and(|stem| !stem.is_empty()) {
                return Err(values::refuse(key, format!("{name:?} belongs to `uht_generated_headers` already"), "remove one of the two"));
            }
            Ok(())
        })?;
    }
    for name in internal {
        if let Some(other) = external.iter().find(|other| covers(name, other) || covers(other, name)) {
            let reason = format!("{other:?} overlaps {name:?} in `internal_headers`");
            return Err(values::refuse("layers.cpp.external_headers", reason, "name each header in one of the two"));
        }
    }
    list("layers.cpp.generated_headers", generated, |key, name| {
        let reason = if name.len() > 1024 || !is_header(name) {
            "is no exact name of a header"
        } else if STANDARD_HEADERS.contains(name) {
            "is a header of the standard library"
        } else if internal.iter().chain(external).any(|selector| covers(selector, name)) {
            "is in `internal_headers` or `external_headers` too"
        } else {
            return Ok(());
        };
        Err(values::refuse(key, format!("{name:?} {reason}"), "name only headers that the build writes, such as `version.h`"))
    })
}

fn search(profile: &CppSearch) -> FenceResult<()> {
    let id = &profile.id;
    if !values::is_id(id) {
        return Err(values::refuse("layers.cpp.search.id", format!("{id:?} is no profile name"), "use a-z, 0-9 and `-`, a letter first, at most 64"));
    }
    let key = |field: &str| format!("layers.cpp.search ({id}).{field}");
    if profile.from.is_empty() {
        return Err(values::refuse(&key("from"), "is empty", "name at least one"));
    }
    list(&key("from"), &profile.from, values::selector)?;
    let mut chain = vec![];
    for (field, roots) in [("quote_roots", &profile.quote_roots), ("include_roots", &profile.include_roots), ("system_roots", &profile.system_roots)] {
        list(&key(field), roots, values::directory)?;
        for root in roots {
            if chain.contains(&root) {
                return Err(values::refuse(&key(field), format!("{root:?} is in another list of this profile too"), "keep it in one list"));
            }
        }
        chain.extend(roots);
    }
    match &profile.entry_root {
        Some(root) if !chain.contains(&root) => {
            Err(values::refuse(&key("entry_root"), format!("{root:?} is no root of this profile"), "name one of its roots, or remove the key"))
        }
        _ => Ok(()),
    }
}

/// Whether `selector` stands for `name`. It is an exact name, or `DIR/**` for everything below a folder.
fn covers(selector: &str, name: &str) -> bool {
    name == selector || selector.strip_suffix("**").is_some_and(|dir| name.starts_with(dir))
}

/// Whether `name` can stand in `to_external` of a rule for C and C++, such as `fmt/core.h` or `fmt/**`.
pub(crate) fn is_external(name: &str) -> bool {
    is_header(name.strip_suffix("/**").unwrap_or(name))
}

/// Whether `name` is spelled like the one name of a header. Another spelling, such as `a/../b.h`, has no owner.
pub(crate) fn is_header(name: &str) -> bool {
    let is_plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'.' | b'-');
    name.split('/').all(|part| !matches!(part, "" | "." | "..") && part.bytes().all(is_plain))
}

/// The headers of the C and C++ standard libraries and of POSIX, as `#include` names them.
pub(crate) static STANDARD_HEADERS: LazyLock<FxHashSet<&str>> = LazyLock::new(|| STANDARD.split_ascii_whitespace().collect());

const STANDARD: &str = "
aio.h algorithm any arpa/inet.h array assert.h atomic barrier bit bitset
cassert cctype cerrno cfenv cfloat charconv chrono cinttypes climits clocale
cmath codecvt compare complex complex.h concepts condition_variable coroutine
cpio.h csetjmp csignal cstdarg cstddef cstdint cstdio cstdlib cstring ctime
ctype.h cuchar cwchar cwctype deque devctl.h dirent.h dlfcn.h endian.h
errno.h exception execution expected fcntl.h fenv.h filesystem flat_map
flat_set float.h fmtmsg.h fnmatch.h format forward_list fstream ftw.h
functional future generator glob.h grp.h iconv.h initializer_list inttypes.h
iomanip ios iosfwd iostream iso646.h istream iterator langinfo.h latch libgen.h
libintl.h limits limits.h list locale locale.h map math.h mdspan memory
memory_resource monetary.h mqueue.h mutex ndbm.h net/if.h netdb.h
netinet/in.h netinet/tcp.h new nl_types.h numbers numeric optional ostream
poll.h print pthread.h pwd.h queue random ranges ratio regex regex.h sched.h
scoped_allocator search.h semaphore semaphore.h set setjmp.h shared_mutex
signal.h source_location span spanstream spawn.h sstream stack stacktrace
stdalign.h stdarg.h stdatomic.h stdbit.h stdbool.h stdckdint.h stddef.h
stdexcept stdfloat stdint.h stdio.h stdlib.h stdnoreturn.h stop_token streambuf
string string.h string_view strings.h strstream syncstream sys/ipc.h sys/mman.h
sys/msg.h sys/resource.h sys/select.h sys/sem.h sys/shm.h sys/socket.h
sys/stat.h sys/statvfs.h sys/time.h sys/times.h sys/types.h sys/uio.h sys/un.h
sys/utsname.h sys/wait.h syslog.h system_error tar.h termios.h tgmath.h thread
threads.h time.h tuple type_traits typeindex typeinfo uchar.h unistd.h
unordered_map unordered_set utility utmpx.h valarray variant vector version
wchar.h wctype.h wordexp.h
";

#[cfg(test)]
mod tests {
    use super::*;

    const RULE: &str = "id = \"ui\"\nlangs = [\"cpp\"]\nfrom = [\"app/**\"]\nto = [\"store/**\"]\nreason = \"One way.\"";

    fn read(table: &str) -> Result<CppLayers, toml::de::Error> {
        toml::from_str(table)
    }

    /// The reason why the table is refused, or nothing.
    fn refusal(table: &str) -> String {
        let table = read(table).unwrap();
        validate(Some(&table), &[toml::from_str(RULE).unwrap()]).map_or_else(|error| error.to_string(), |()| String::new())
    }

    fn assert_refused(table: &str, key: &str, reason: &str) {
        let text = refusal(table);
        assert!(text.contains(&format!("`{key}`")) && text.contains(reason), "{table}\n{text}");
    }

    #[test]
    fn the_table_is_there_exactly_if_a_rule_needs_it() {
        let table = read("include_roots = []").unwrap();
        let rule: Rule = toml::from_str(RULE).unwrap();
        let other: Rule = toml::from_str(&RULE.replace("cpp", "rust")).unwrap();
        assert!(validate(Some(&table), std::slice::from_ref(&rule)).is_ok());
        assert!(validate(None, std::slice::from_ref(&other)).is_ok());
        assert!(validate(None, &[other.clone(), rule]).is_err());
        assert!(validate(Some(&table), &[other]).is_err());
        assert!(validate(Some(&table), &[]).is_err());
        assert!(read("").is_err(), "include_roots is needed");
        assert!(read("include_roots = []\nembed_roots = []").is_err());
    }

    #[test]
    fn a_root_is_a_folder_of_the_repository() {
        for root in [".", "inc", "a/b c", "\u{e9}"] {
            assert_eq!(refusal(&format!("include_roots = [{root:?}]")), "");
        }
        for root in ["/tmp", "C:temp", "x//a", "a/", "", "x/.", "x/../y", "x\\y", "x[0]", "a*", "b?", ".git", "a/.goodfence/y", " inc", "a\tb", "a\u{200b}b"] {
            let table = format!("include_roots = [{}]", serde_json::json!(root));
            assert_refused(&table, "layers.cpp.include_roots", "");
        }
        assert_refused("include_roots = [\"a\", \"a\"]", "layers.cpp.include_roots", "twice");
        let many: Vec<_> = (0..257).map(|n| format!("r{n}")).collect();
        assert_eq!(refusal(&format!("include_roots = {:?}", &many[..256])), "");
        assert_refused(&format!("include_roots = {many:?}"), "layers.cpp.include_roots", "257");
    }

    #[test]
    fn a_header_has_one_owner() {
        let table = |keys: &str| format!("include_roots = []\n{keys}");
        for fine in [
            "internal_headers = [\"a\", \"c++/b.h\"]\nexternal_headers = [\"a/**\", \"openssl/**\"]",
            "internal_headers = [\"ab/c.h\"]\nexternal_headers = [\"a/**\"]",
            "external_headers = [\"vector\"]\ngenerated_headers = [\"sub/G.h\"]",
            "external_headers = [\"sub/a.generated.h\", \".generated.h\"]\nuht_generated_headers = true",
        ] {
            assert_eq!(refusal(&table(fine)), "", "{fine}");
        }
        for name in ["a/*", "b/**/c", "a?", "**", ".", "..", "a/../b", "a//b", "x/y/", "\u{a9}", "a b", "/h", "a:b", ""] {
            assert_refused(&table(&format!("internal_headers = [{name:?}]")), "layers.cpp.internal_headers", "no name");
            assert!(!is_external(name), "{name}");
        }
        for (left, right) in [("a/**", "a/b.h"), ("a/**", "a/b/**"), ("a.h", "a.h"), ("a/b/c.h", "a/**"), ("a/**", "a/**")] {
            let keys = format!("internal_headers = [{left:?}]\nexternal_headers = [{right:?}]");
            assert_refused(&table(&keys), "layers.cpp.external_headers", "overlaps");
        }
        for (keys, reason) in [
            ("generated_headers = [\"G/**\"]", "no exact name"),
            ("generated_headers = [\"vector\"]", "standard library"),
            ("generated_headers = [\"sys/G.h\"]\ninternal_headers = [\"sys/**\"]", "too"),
        ] {
            assert_refused(&table(keys), "layers.cpp.generated_headers", reason);
        }
        assert_refused(&table("external_headers = [\"A.generated.h\"]\nuht_generated_headers = true"), "layers.cpp.external_headers", "uht");
    }

    #[test]
    fn a_profile_has_a_name_files_and_each_root_once() {
        let table = |keys: &str| format!("include_roots = []\n[[search]]\n{keys}");
        assert_eq!(refusal(&table("id = \"p\"\nfrom = [\"a.cc\"]\ninclude_roots = []")), "");
        assert_eq!(
            refusal(&table("id = \"p-1\"\nfrom = [\"**\"]\nquote_roots = [\"q\"]\ninclude_roots = [\"i\"]\nsystem_roots = [\"s\"]\nentry_root = \"s\"")),
            ""
        );
        for id in ["", "P", "1p", "p_1", "\u{e9}", &"p".repeat(65)] {
            assert_refused(&table(&format!("id = {id:?}\nfrom = [\"a.cc\"]\ninclude_roots = []")), "layers.cpp.search.id", "");
        }
        for (keys, key, reason) in [
            ("from = []\ninclude_roots = []", "from", "empty"),
            ("from = [\"a[b]\"]\ninclude_roots = []", "from", "`[`"),
            ("from = [\"a\", \"a\"]\ninclude_roots = []", "from", "twice"),
            ("from = [\"a\"]\ninclude_roots = [\"i\"]\nsystem_roots = [\"i\"]", "system_roots", "another list"),
            ("from = [\"a\"]\ninclude_roots = [\"../i\"]", "include_roots", ""),
            ("from = [\"a\"]\ninclude_roots = [\"i\"]\nentry_root = \"j\"", "entry_root", "no root"),
        ] {
            assert_refused(&table(&format!("id = \"p\"\n{keys}")), &format!("layers.cpp.search (p).{key}"), reason);
        }
        let twin = "id = \"p\"\nfrom = [\"a\"]\ninclude_roots = []\n";
        assert_refused(&table(&format!("{twin}[[search]]\n{twin}")), "layers.cpp.search.id", "two profiles");
        for missing in ["from = [\"a\"]\ninclude_roots = []", "id = \"p\"\ninclude_roots = []", "id = \"p\"\nfrom = [\"a\"]"] {
            assert!(read(&table(missing)).is_err(), "{missing}");
        }
    }

    #[test]
    fn only_the_order_of_roots_changes_the_table() {
        let table = |headers: &str, roots: &str, from: &str, ids: [&str; 2]| {
            let search = ids.map(|id| format!("[[search]]\nid = {id:?}\nfrom = {from}\ninclude_roots = {roots}\n")).concat();
            read(&format!("include_roots = {roots}\ninternal_headers = {headers}\n{search}")).unwrap()
        };
        let old = table("[\"a\", \"b\"]", "[\"x\", \"y\"]", "[\"c\", \"d\"]", ["p", "q"]);
        assert_eq!(old, table("[\"b\", \"a\"]", "[\"x\", \"y\"]", "[\"d\", \"c\"]", ["q", "p"]));
        assert_ne!(old, table("[\"a\", \"b\"]", "[\"y\", \"x\"]", "[\"c\", \"d\"]", ["p", "q"]));
    }

    #[test]
    fn the_standard_library_is_complete() {
        assert_eq!(STANDARD_HEADERS.len(), 195);
        assert!(["vector", "stdio.h", "sys/types.h", "wordexp.h"].iter().all(|name| STANDARD_HEADERS.contains(name)));
        assert!(STANDARD_HEADERS.iter().all(|name| is_header(name)));
    }
}
