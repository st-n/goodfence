#![forbid(unsafe_code)]
//! Tests that a change puts behind a name which nothing defines. The compiler never sees them.
//!
//! One file cannot tell what a name stands for. It counts as undefined only if this change brings it in, no other
//! file of the change defines or uses it, and the base does not know it either. A name that the compiler, the
//! platform or a common library may define is never judged.
use crate::{
    authority::test_integrity_scan::analyze_without,
    cfamily::{
        branches::{condition_names, mentions},
        lang_rules::LexOpts,
        lex::{PaddedText, Tok, lex_cfamily},
    },
    check::extra_skips::ExtraSource,
    facts_types::{FileFacts, LangDialect as D, source_text},
    resolvers,
    types::FenceResult,
};
use std::collections::BTreeSet;

/// Names or prefixes of names that come from outside the repository.
const FROM_OUTSIDE: &[&str] = &[
    "ANDROID", "APPLE", "ARM", "ASAN", "AVX", "BOOST_", "BSD", "CATCH_", "CHECKED", "CMAKE", "CPPUNIT", "CUDA", "CV_", "CYGWIN", "DEBUG",
    "DOCTEST_", "EMSCRIPTEN", "GLIBC", "GMOCK_", "GTEST_", "IOS", "IPHONE", "LINUX", "MAC", "MINGW", "MONO", "MSAN", "MSVC",
    "NDEBUG", "NEON", "NET", "OPENSSL_", "OSX", "POSIX", "PY_", "Py", "Q_", "QT_", "RELEASE", "SDL_", "SILVERLIGHT", "SSE", "TARGET_",
    "TRACE", "TSAN", "UNICODE", "UNITY_", "UNIX", "UWP", "WASM", "WIN", "X86", "X64", "XAMARIN", "linux", "unix",
];

fn may_come_from_outside(name: &str) -> bool {
    // The language keeps names with a leading underscore for the compiler and its library.
    name.starts_with('_') || FROM_OUTSIDE.iter().any(|known| name.starts_with(known))
}

fn conditional_dialect(path: &str) -> Option<D> {
    resolvers::classify_source(path).map(|(d, _)| d).filter(|d| matches!(d, D::C | D::Cpp | D::CSharp))
}

fn tokens(text: &[u8], dialect: D) -> (PaddedText, Vec<Tok>) {
    let padded = PaddedText::from_string(String::from_utf8_lossy(text).into_owned());
    let options = LexOpts::for_dialect(dialect).unwrap_or(LexOpts::default_opts());
    let (toks, _) = lex_cfamily(&padded, &options, false);
    (padded, toks)
}

/// Whether the file may define `name` or count on it. Prose does neither. A condition only asks for the name, which
/// tells enough about a name that was there `before` the change.
fn knows(path: &str, raw: &[u8], name: &str, before: bool) -> bool {
    if !memchr::memmem::find_iter(raw, name).any(|at| stands_alone(raw, at, name.len())) {
        return false;
    }
    if let Some(dialect) = conditional_dialect(path) {
        let (padded, toks) = tokens(&source_text(raw, dialect), dialect);
        return mentions(&toks, padded.as_str(), name) || before && condition_names(&toks, padded.as_str()).contains(name);
    }
    let file = path.rsplit('/').next().unwrap_or(path);
    let ext = file.rsplit_once('.').map_or("", |(_, ext)| ext).to_ascii_lowercase();
    !matches!(&*ext, "md" | "rst" | "adoc" | "html") && (ext != "txt" || matches!(file, "CMakeLists.txt" | "meson_options.txt"))
}

/// `-DNAME` and `/DNAME` define a name too.
fn stands_alone(raw: &[u8], at: usize, len: usize) -> bool {
    let word = |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
    let before = &raw[..at];
    !word(raw.get(at + len)) && (!word(before.last()) || before.ends_with(b"-D") || before.ends_with(b"/D"))
}

pub(super) fn drop_hidden_tests<'a>(
    files: impl Iterator<Item = &'a mut FileFacts>,
    changed: &BTreeSet<String>,
    base_paths: impl Iterator<Item = &'a String>,
    src: &dyn ExtraSource,
) -> FenceResult<()> {
    let mut suspects = Vec::new();
    let mut names: BTreeSet<String> = BTreeSet::new();
    for f in files.filter(|f| f.test_integrity.active_tests > 0 && changed.contains(&f.raw_path)) {
        let Some(dialect) = conditional_dialect(&f.raw_path) else { continue };
        let Some(raw) = src.cand(&f.raw_path)? else { continue };
        let text = source_text(&raw, dialect).into_owned();
        let (padded, toks) = tokens(&text, dialect);
        let asked: BTreeSet<String> =
            condition_names(&toks, padded.as_str()).into_iter().filter(|name| !may_come_from_outside(name)).collect();
        // Most conditions stand around no test. Then nobody needs to look for their names.
        if !asked.is_empty() && analyze_without(&f.raw_path, &text, dialect, &asked) != f.test_integrity {
            names.extend(asked);
            suspects.push((f, text, dialect));
        }
    }
    if suspects.is_empty() {
        return Ok(());
    }
    let mut look = |path: &str, raw: &[u8], before: bool| {
        names.retain(|name| !knows(path, raw, name, before));
        names.is_empty()
    };
    for path in changed {
        if let Some(raw) = src.cand(path)?
            && look(path, &raw, false)
        {
            return Ok(());
        }
    }
    for path in base_paths {
        if let Some(raw) = src.base(path)?
            && look(path, &raw, true)
        {
            return Ok(());
        }
    }
    for (f, text, dialect) in suspects {
        f.test_integrity = analyze_without(&f.raw_path, &text, dialect, &names);
    }
    Ok(())
}
