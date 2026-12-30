#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! Which crate a dependency reaches, where the manifests and the configuration of Cargo send it elsewhere.
//! `cargo tree` of Cargo 1.99.1 picks the package in `local` for every change that is blocked here.

#[path = "support/repo.rs"]
mod support;
#[path = "cargo_layers/projects.rs"]
mod projects;

use serde_json::Value;
use support::{BASELINE, Repo, text};

const ROOT: &str = "[workspace]\nmembers = [\"app\"]\nexclude = [\"local\"]\n";
const LOCAL: &str = "[package]\nname = \"wgpu\"\nversion = \"1.0.0\"\n";
const PATCH: &str = "wgpu = { path = \"local\" }\n";
const GIT: &str = "https://example.invalid/a/wgpu";

type Files<'a> = &'a [(&'a str, &'a str)];

fn app(dependency: &str) -> String {
    format!("[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\n{dependency}\n")
}

fn policy(rule: &str) -> String {
    format!("schema = 1\nmode = \"team\"\ntarget = \"main\"\n[[layers.forbid]]\nid = \"guard\"\nlangs = [\"rust\"]\nfrom = [\"app/**\"]\n{rule}\nreason = \"Keep it out.\"\n")
}

/// The exit code and the findings after `change`, as `rule file actual`.
fn check(rule: &str, base: Files<'_>, change: Files<'_>) -> (i32, Vec<String>) {
    check_policy(&policy(rule), base, change)
}

fn check_policy(config: &str, base: Files<'_>, change: Files<'_>) -> (i32, Vec<String>) {
    let (code, report) = report(config, base, change);
    let word = |finding: &Value, key: &str| finding[key].as_str().unwrap_or_default().to_owned();
    let findings = report["findings"].as_array().into_iter().flatten();
    (code, findings.map(|f| format!("{} {} {}", word(f, "rule"), word(f, "file"), word(f, "actual"))).collect())
}

fn report(config: &str, base: Files<'_>, change: Files<'_>) -> (i32, Value) {
    let repo = Repo::new();
    repo.write(".goodfence/config.toml", config);
    repo.write(".goodfence/baseline.toml", BASELINE);
    for (path, body) in base {
        repo.write(path, body);
    }
    repo.commit("base");
    repo.git(&["switch", "-q", "-c", "topic"]);
    for (path, body) in change {
        repo.write(path, body);
    }
    repo.commit("change");
    let out = repo.goodfence(&["check", "--ci", "--target", "main", "--json"]);
    let report = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{}", text(&out.stderr)));
    (out.status.code().unwrap(), report)
}

/// `change` leads the dependency of `app` into `local`: a rule against that folder blocks, a rule against another passes.
fn leads_into_local(name: &str, dependency: &str, change: Files<'_>) {
    let app = app(dependency);
    let base = [("Cargo.toml", ROOT), ("app/Cargo.toml", &app), ("app/src/lib.rs", ""), ("local/Cargo.toml", LOCAL), ("local/src/lib.rs", "")];
    let (code, found) = check("to = [\"local/**\"]", &base, change);
    let is_edge = |line: &String| line.starts_with("goodfence-layer-") && line.contains(" app/Cargo.toml ") && !line.contains("integrity");
    assert!(code == 1 && found.iter().any(is_edge), "{name}: {code} {found:?}");
    let (code, found) = check("to = [\"other/**\"]", &base, change);
    assert_eq!(code, 0, "{name}, allowed: {found:?}");
}

fn passes(name: &str, dependency: &str, change: Files<'_>) {
    let app = app(dependency);
    let base = [("Cargo.toml", ROOT), ("app/Cargo.toml", &app), ("local/Cargo.toml", LOCAL)];
    let (code, found) = check("to = [\"local/**\"]", &base, change);
    assert_eq!(code, 0, "{name}: {found:?}");
}

fn patch(key: &str) -> String {
    format!("{ROOT}[patch.\"{key}\"]\n{PATCH}")
}

#[test]
fn a_patch_counts_under_every_spelling_of_an_address() {
    let index = "https://github.com/rust-lang/crates.io-index";
    for key in ["crates-io", index, &format!("{index}.git"), "http://github.com/Rust-Lang/crates.io-index/"] {
        leads_into_local(key, "wgpu = \"1\"", &[("Cargo.toml", &patch(key))]);
    }
    let from_git = format!("wgpu = {{ git = \"{GIT}\" }}");
    for key in [GIT, &format!("{GIT}.git"), &format!("{GIT}/"), "https://EXAMPLE.invalid:443/a/./b/../wgpu.git/"] {
        leads_into_local(key, &from_git, &[("Cargo.toml", &patch(key))]);
    }
    leads_into_local("upper case", "wgpu = { git = \"https://github.com/Gfx/Wgpu.git\" }", &[("Cargo.toml", &patch("https://github.com/gfx/wgpu"))]);
}

#[test]
fn a_patch_for_another_address_changes_nothing() {
    let from_git = format!("wgpu = {{ git = \"{GIT}\" }}");
    passes("crates.io for a crate from Git", &from_git, &[("Cargo.toml", &patch("crates-io"))]);
    passes("Git for a crate from crates.io", "wgpu = \"1\"", &[("Cargo.toml", &patch(GIT))]);
    passes("case of a path outside GitHub", &from_git, &[("Cargo.toml", &patch("https://example.invalid/A/wgpu"))]);
    passes("sparse index", "wgpu = \"1\"", &[("Cargo.toml", &patch("sparse+https://index.crates.io/"))]);
    let another = format!("{ROOT}[patch.crates-io]\nnaga = {{ path = \"local\" }}\n");
    let naga = LOCAL.replace("wgpu", "naga");
    passes("another crate", "wgpu = \"1\"", &[("Cargo.toml", &another), ("local/Cargo.toml", &naga)]);
}

#[test]
fn an_address_that_nobody_can_read_leaves_the_owner_open() {
    for key in ["company", "https://example.invalid/w%2e/wgpu", "https://example.invalid/wgpu?x=1"] {
        let dependency = "wgpu = \"1\"";
        let app = app(dependency);
        let base = [("Cargo.toml", ROOT), ("app/Cargo.toml", app.as_str()), ("local/Cargo.toml", LOCAL)];
        let (code, found) = check("to_external = [\"openssl\"]", &base, &[("Cargo.toml", &patch(key))]);
        assert_eq!((code, found), (1, vec!["goodfence-layer-unresolved app/Cargo.toml unresolved".to_owned()]), "{key}");
    }
}

#[test]
fn the_configuration_counts_for_the_packages_below_it() {
    let crates_io = format!("[patch.crates-io]\n{PATCH}");
    for (path, body) in [
        (".cargo/config.toml", crates_io.as_str()),
        (".cargo/config", &crates_io),
        ("app/.cargo/config.toml", &crates_io.replace("local", "../local")),
        (".cargo/config.toml", "paths = [\"local\"]\n"),
        (".cargo/config.toml", "paths = [\".\"]\n"),
        (".cargo/config.toml", "[registries.mirror]\nindex = \"https://github.com/rust-lang/crates.io-index\"\n[patch.mirror]\nwgpu = { path = \"local\" }\n"),
    ] {
        leads_into_local(&format!("{path}: {body}"), "wgpu = \"1\"", &[(path, body)]);
    }
    for include in ["\"more.toml\"", "{ path = \"more.toml\" }", "\"../.cargo/more.toml\""] {
        let including = format!("include = [{include}]\n");
        leads_into_local(include, "wgpu = \"1\"", &[(".cargo/config.toml", &including), (".cargo/more.toml", &crates_io)]);
    }
    // A folder beside the package has a configuration of its own.
    passes("beside", "wgpu = \"1\"", &[("other/.cargo/config.toml", "paths = [\"../local\"]\n")]);
}

#[test]
fn an_override_of_the_configuration_goes_before_a_path_too() {
    let near = [("near/Cargo.toml", LOCAL), (".cargo/config.toml", "paths = [\"local\"]\n")];
    leads_into_local("path", "wgpu = { path = \"../near\" }", &near);
}

#[test]
fn a_replacement_names_its_crate_in_several_ways() {
    let replace = |key: &str| format!("{ROOT}[replace]\n\"{key}\" = {{ path = \"local\" }}\n");
    for key in ["wgpu:1.0.0", "wgpu@1.0.0", "https://github.com/rust-lang/crates.io-index#wgpu@1.0.0"] {
        leads_into_local(key, "wgpu = \"1\"", &[("Cargo.toml", &replace(key))]);
    }
    let from_git = format!("wgpu = {{ git = \"{GIT}\" }}");
    for key in [format!("{GIT}#1.0.0"), format!("git+{GIT}#wgpu@1.0.0")] {
        leads_into_local(&key, &from_git, &[("Cargo.toml", &replace(&key))]);
    }
}

#[test]
fn a_manifest_with_a_mistake_is_named_with_its_cause() {
    let good = app("wgpu = { path = \"../local\" }");
    let base = [("Cargo.toml", ROOT), ("app/Cargo.toml", good.as_str()), ("local/Cargo.toml", LOCAL)];
    let package = "[package]\nname = \"app\"\n";
    let deep = format!("{package}[package.metadata]\nx = {}1{}\n", "[".repeat(70), "]".repeat(70));
    let hostile = "[".repeat(200_000);
    for (path, body, cause) in [
        ("app/Cargo.toml", "[package", "manifest-syntax"),
        ("app/Cargo.toml", "name = {{ name }}", "manifest-syntax"),
        ("app/Cargo.toml", &hostile, "manifest-syntax"),
        ("app/Cargo.toml", &deep, "manifest-depth-cap"),
        ("app/Cargo.toml", "package = 1", "cargo-package"),
        ("app/Cargo.toml", "[package]\nname = 1", "cargo-package"),
        ("app/Cargo.toml", "[package]\nname = \"app\"\nbuild = 123", "cargo-target"),
        ("app/Cargo.toml", "dependencies = 1", "cargo-dependency-table"),
        ("app/Cargo.toml", "[package]\nname = \"app\"\nworkspace = \"../local\"", "cargo-workspace"),
        ("app/Cargo.toml", "[package]\nname = \"app\"\n[dependencies]\nwgpu.workspace = true", "cargo-workspace-dependency"),
        ("app/Cargo.toml", "[package]\nname = \"app\"\n[dependencies]\nwgpu = 1", "cargo-dependency"),
        ("app/Cargo.toml", "[package]\nname = \"app\"\n[dependencies]\nwgpu = { path = 1 }", "cargo-dependency-path"),
        ("app/Cargo.toml", "[package]\nname = \"app\"\n[dependencies]\nwgpu = { path = \"../gone\" }", "cargo-path-manifest"),
        ("local/Cargo.toml", "[package]\nname = \"other\"", "cargo-package-identity"),
        ("Cargo.toml", "[workspace]\nmembers = [1]", "cargo-workspace"),
        ("Cargo.toml", "[workspace]\nmembers = [\"app\"]\n[patch]\ncrates-io = 1", "cargo-override"),
        (".cargo/config.toml", "paths = \"local\"", "cargo-override"),
        (".cargo/config.toml", "paths = [", "manifest-syntax"),
    ] {
        let (code, found) = check("to = [\"other/**\"]", &base, &[(path, body)]);
        let start = &body[..body.len().min(60)];
        // The package that names a dependency has the mistake, not the one that it names.
        let named = if cause == "cargo-package-identity" { "app/Cargo.toml" } else { path };
        let wanted = format!("goodfence-layer-input-integrity {named} {cause}");
        assert!(code == 1 && found.contains(&wanted), "{path} {start}: {code} {found:?}");
    }
}

/// A crate that is not here is an old mistake only while the text leads to the same place.
#[test]
fn a_missing_crate_that_is_turned_elsewhere_is_a_new_one() {
    let own = |path: &str| ("app/Cargo.toml", app(&format!("wgpu = {{ path = \"{path}\" }}")));
    let shared = |path: &str| ("Cargo.toml", format!("{ROOT}[workspace.dependencies]\nwgpu = {{ path = \"{path}\" }}\n"));
    let patched = |path: &str| ("Cargo.toml", format!("{ROOT}[patch.crates-io]\nwgpu = {{ path = \"{path}\" }}\n"));
    let (inherits, plain) = (("app/Cargo.toml", app("wgpu = { workspace = true }")), ("app/Cargo.toml", app("wgpu = \"1\"")));
    let (root, code) = (("Cargo.toml", ROOT.to_owned()), || ("app/src/lib.rs", "pub fn a() {}\n".to_owned()));
    for (name, other, before, after, is_new) in [
        ("outside", &root, own("../gone"), own("../../out"), true),
        ("from one place outside to another", &root, own("../../out"), own("../../other"), true),
        // Nothing here says whether a computer has this folder, such as a submodule.
        ("missing elsewhere", &root, own("../gone"), own("../sub"), true),
        ("by the workspace", &inherits, shared("gone"), shared("../out"), true),
        ("by the workspace to a folder that is missing", &inherits, shared("gone"), shared("sub"), true),
        ("by a patch", &plain, patched("gone"), patched("../out"), true),
        ("up over the root, with the same end", &root, own("gone"), own("../../app/gone"), true),
        ("from the root of the disk", &root, own("gone"), own("/app/gone"), true),
        ("the same place", &root, own("../gone"), code(), false),
        ("the same place in another spelling", &root, own("../gone"), own(".././x/../gone/"), false),
        ("the same place outside in another spelling", &root, own("../../out"), own("./../../out/"), false),
        ("the same place by a patch in another spelling", &plain, patched("gone"), patched("./gone"), false),
        ("the same place outside", &root, own("../../out"), code(), false),
        ("the same place by a patch", &plain, patched("../out"), code(), false),
    ] {
        let base = [(other.0, &*other.1), (before.0, &*before.1)];
        let (code, found) = check("to = [\"local/**\"]", &base, &[(after.0, &after.1)]);
        assert_eq!(code, i32::from(is_new), "{name}: {found:?}");
        assert!(found.iter().any(|line| line.starts_with("goodfence-layer-unresolved app/Cargo.toml ")), "{name}: {found:?}");
    }
}

#[test]
fn a_crate_from_an_unknown_place_is_no_old_missing_one() {
    let (own, broken) = (app("wgpu = { path = \"../gone\" }"), ("Cargo.toml", "[package\n"));
    let config = ("app/.cargo/config.toml", "paths = [\"../../out\"]\n");
    for (name, other, after) in [("a workspace that nobody can read", broken, "wgpu = { workspace = true }"), ("a folder outside", config, "wgpu = \"1\"")] {
        let (after, base) = (app(after), [("Cargo.toml", ROOT), ("app/Cargo.toml", &*own), other]);
        let blocks = |change: Files<'_>| check("to = [\"local/**\"]", &base, change).0;
        assert_eq!((blocks(&[("app/Cargo.toml", &after)]), blocks(&[("app/src/lib.rs", "")])), (1, 0), "{name}");
    }
}

/// Nobody reads a manifest behind a linked folder, but the link says which one it would be.
#[cfg(unix)]
#[test]
fn a_missing_crate_behind_a_link_is_new_where_the_link_is_turned() {
    let own = app("wgpu = { path = \"gone\" }");
    for to in ["../local", "./../ok"] {
        let repo = Repo::new();
        let link = |to: &str| {
            let _ = std::fs::remove_file(repo.root.join("app/gone"));
            std::os::unix::fs::symlink(to, repo.root.join("app/gone")).unwrap();
        };
        repo.write(".goodfence/config.toml", &policy("to = [\"local/**\"]"));
        for (path, body) in [(".goodfence/baseline.toml", BASELINE), ("Cargo.toml", ROOT), ("app/Cargo.toml", &own), ("ok/x.txt", ""), ("local/Cargo.toml", LOCAL)] {
            repo.write(path, body);
        }
        link("../ok");
        repo.commit("base");
        repo.git(&["switch", "-q", "-c", "topic"]);
        link(to);
        repo.commit("change");
        let out = repo.goodfence(&["check", "--ci", "--target", "main"]);
        assert_eq!(out.status.code(), Some(1), "{to}: {}", text(&out.stdout));
    }
}

#[test]
fn without_rules_for_rust_a_broken_manifest_counts_as_empty() {
    let repo = Repo::new();
    repo.write(".goodfence/config.toml", "schema = 1\nmode = \"team\"\ntarget = \"main\"\n");
    repo.write(".goodfence/baseline.toml", BASELINE);
    repo.write("app/Cargo.toml", "[package");
    repo.commit("base");
    repo.git(&["switch", "-q", "-c", "topic"]);
    repo.write("app/src/lib.rs", "pub fn a() {}\n");
    repo.commit("change");
    let out = repo.goodfence(&["check", "--ci", "--target", "main"]);
    assert_eq!(out.status.code(), Some(0), "{}{}", text(&out.stdout), text(&out.stderr));
}

#[test]
fn the_new_spelling_of_a_table_goes_before_the_old_one() {
    let both = "[package]\nname = \"app\"\n[build-dependencies]\nused = \"1\"\n[build_dependencies]\nwgpu = { path = \"../local\" }\n";
    let base = [("Cargo.toml", ROOT), ("app/Cargo.toml", "[package]\nname = \"app\"\n"), ("local/Cargo.toml", LOCAL)];
    let (code, found) = check("to = [\"local/**\"]", &base, &[("app/Cargo.toml", both)]);
    assert_eq!(code, 0, "{found:?}");
    let (code, _) = check("to = [\"local/**\"]", &base, &[("app/Cargo.toml", &both.replace("build-dep", "dev-dep"))]);
    assert_eq!(code, 1, "the old spelling alone still counts");
}

#[test]
fn a_vendored_project_stays_green_until_a_rule_names_its_folder() {
    let app = app("wgpu = \"1\"\nnaga = \"2\"");
    let base = [("Cargo.toml", "[workspace]\nmembers = [\"app\"]\n"), ("app/Cargo.toml", app.as_str())];
    // As `cargo vendor` writes them.
    let source = "[source.crates-io]\nreplace-with = \"vendored-sources\"\n\n[source.vendored-sources]\ndirectory = \"vendor\"\n";
    let naga = "[package]\nedition = \"2021\"\nname = \"naga\"\nversion = \"2.0.0\"\nbuild = false\nautobins = false\n[lib]\nname = \"naga\"\npath = \"src/lib.rs\"\n[dependencies.wgpu]\nversion = \"1\"\noptional = true\n";
    let vendored = [(".cargo/config.toml", source), ("vendor/wgpu/Cargo.toml", LOCAL), ("vendor/naga/Cargo.toml", naga), ("vendor/naga/src/lib.rs", "pub fn a() {}\n")];
    for allowed in ["to = [\"other/**\"]", "to_external = [\"openssl\"]"] {
        assert_eq!(check(allowed, &base, &vendored), (0, vec![]), "{allowed}");
    }
    let forbidden = "goodfence-layer-forbidden app/Cargo.toml present".to_owned();
    for (rule, count) in [("to = [\"vendor/wgpu/**\"]", 1), ("to = [\"vendor/**\"]", 2)] {
        assert_eq!(check(rule, &base, &vendored), (1, vec![forbidden.clone(); count]), "{rule}");
    }
    let plain = app.replace("wgpu = \"1\"\n", "");
    let change = [&vendored[..], &[("app/Cargo.toml", app.as_str())]].concat();
    let base = [base[0], ("app/Cargo.toml", plain.as_str())];
    assert_eq!(check("to_external = [\"wgpu\"]", &base, &change), (1, vec![forbidden]), "it is still the same crate");
}

#[test]
fn a_configuration_that_leaves_the_repository_is_named() {
    let app = app("wgpu = \"1\"");
    let base = [("Cargo.toml", ROOT), ("app/Cargo.toml", app.as_str())];
    for include in ["/srv/conf.toml", "../../conf.toml"] {
        let config = format!("include = [\"{include}\"]\n");
        let (code, found) = check("to = [\"local/**\"]", &base, &[(".cargo/config.toml", &config)]);
        let wanted = ["goodfence-layer-input-integrity .cargo/config.toml cargo-config-outside", "goodfence-layer-unresolved app/Cargo.toml unresolved"];
        assert_eq!((code, found), (1, wanted.map(String::from).to_vec()), "{include}");
    }
}

/// The findings in `app/src/a.rs` with this text, if nothing in it may lead into `app/src/hidden`. A module `NAME` in the
/// text is `open` first and `hidden` second; both have the same names.
fn open_and_hidden(name: &str, text: &str, others: Files<'_>) -> [Vec<String>; 2] {
    const ITEMS: &str = "pub enum K { A }\npub mod deep { pub enum D { B } }\n";
    let app = app("serde = \"1\"");
    ["open", "hidden"].map(|module| {
        let text = text.replace("NAME", module);
        let others: Vec<_> = others.iter().map(|(path, body)| (*path, body.replace("NAME", module))).collect();
        // The policy protects the files that it excepts, so that one is there before.
        let (before, others): (Vec<_>, Vec<_>) = others.iter().map(|(path, body)| (*path, body.as_str())).partition(|(path, _)| path.ends_with("api.rs"));
        let base = [("app/Cargo.toml", app.as_str()), ("app/src/lib.rs", "mod a;\nmod open;\nmod hidden;\nmod api;\n"), ("app/src/open.rs", ITEMS), ("app/src/hidden/mod.rs", ITEMS)];
        let (base, change) = ([&base[..], &before].concat(), [&[("app/src/a.rs", text.as_str())], &others[..]].concat());
        let (code, found) = check("to = [\"app/src/hidden/**\"]\nexcept_from = [\"app/src/lib.rs\", \"app/src/api.rs\", \"app/Cargo.toml\"]", &base, &change);
        assert_eq!(code, i32::from(!found.is_empty()), "{name}: {found:?}");
        found
    })
}

/// rustc 1.99.1 accepts each of these texts.
#[test]
fn a_name_leads_where_the_earlier_use_leads() {
    let api = [("app/src/api.rs", "pub use crate::NAME::K;\npub use crate::NAME as inner;\n")];
    for (name, first, second, others, unresolved, is_named) in [
        ("enum", "use super::NAME::K;", "use K::*;", &[][..], 1, true),
        ("a variant", "use super::NAME::K;", "use K::A;", &[], 1, true),
        ("module", "use crate::NAME;", "use NAME::deep::D;", &[], 1, true),
        ("two steps", "use crate::NAME::deep;", "use deep::D; use D::B;", &[], 2, true),
        ("passed on", "pub use crate::NAME::K;", "use K::A;", &[], 1, true),
        ("all names", "use crate::NAME::*;", "use deep::D;", &[], 1, true),
        ("passed on by another module", "use crate::api::K;", "use K::A;", &api, 1, false),
        ("a new name", "use super::NAME::K as M;", "use M::*;", &[], 1, true),
        ("new names one after another", "use crate::NAME as x;\nuse x as y;\nuse y::deep::D as E;", "use E::B;", &[], 3, true),
        ("the module of a group", "use crate::NAME::{self as m, K};", "use m::deep::D;", &[], 1, true),
        ("a new name for the crate", "use crate as root;", "use root::NAME::K;", &[], 1, false),
        ("a new name in another module", "use crate::api::*;", "use inner::deep::D;", &api, 1, false),
        ("all names of another module", "use crate::api::*;", "use K::A;", &api, 1, false),
    ] {
        for text in [format!("{first}\nfn f() {{ {second} }}\n"), format!("fn f() {{ {second} }}\n{first}\n"), format!("{first}\nmod t {{ use super::*; fn f() {{ {second} }} }}\n")] {
            let [open, hidden] = open_and_hidden(name, &text, others);
            let stays_open = vec!["goodfence-layer-unresolved app/src/a.rs unresolved"; unresolved];
            assert_eq!(open, stays_open, "{name}: {text}");
            let mut hidden = hidden;
            hidden.sort();
            let forbidden = vec!["goodfence-layer-forbidden app/src/a.rs present"; usize::from(is_named)];
            assert_eq!(hidden, [forbidden, stays_open].concat(), "{name}: {text}");
        }
    }
}

#[test]
fn a_new_name_hides_the_old_one() {
    let [open, _] = open_and_hidden("crate", "extern crate serde as s;\nuse s::Serialize;\n", &[]);
    assert_eq!(open, ["goodfence-layer-unresolved app/src/a.rs unresolved"]);
    for found in open_and_hidden("old name", "use crate::open::K as M;\nfn f() { use K::*; }\n", &[]) {
        assert_eq!(found, ["goodfence-layer-unresolved app/src/a.rs unresolved"]);
    }
}

#[test]
fn a_name_that_nothing_explains_stays_open() {
    for text in ["use K::*;\n", "use K::*;\nuse D::*;\n", "use K as D;\nuse D as K;\nfn f() { use K::*; }\n", "use nowhere::K;\nfn f() { use K::*; }\n"] {
        for found in open_and_hidden(text, text, &[]) {
            assert!(!found.is_empty() && found.iter().all(|line| line == "goodfence-layer-unresolved app/src/a.rs unresolved"), "{text}: {found:?}");
        }
    }
}

#[test]
fn excluded_rust_files_are_owners_but_never_sources() {
    let manifest = app("");
    let library = format!("{manifest}[lib]\npath = 'src/pb/mod.rs'\n");
    let base = [("app/Cargo.toml", manifest.as_str()), ("app/src/lib.rs", "pub mod client;\n"), ("app/src/client.rs", "")];
    let target = ("app/src/pb/mod.rs", "use nowhere::X; pub mod inner { pub enum N { A } }\n");
    let client = ("app/src/client.rs", "use crate::pb as p; use p::inner::N;\n");
    let glob_client = ("app/src/client.rs", "use crate::pb::*; use N::A;\n");
    let module = ("app/src/lib.rs", "pub mod client; pub mod pb;\n");
    let path = ("app/src/lib.rs", "pub mod client; #[path = \"pb/mod.rs\"] pub mod pb;\n");
    let include = ("app/src/lib.rs", "include!(\"pb/mod.rs\");\n");
    let test = ("app/tests/t.rs", "use app as a; use a::inner::N;\n");
    for (setting, change, sources, open) in [
        ("exclude_dirs = ['pb']", vec![module, target, client], vec!["src/client.rs", "src/lib.rs"], Some("src/client.rs")),
        ("exclude_dirs = ['pb']", vec![module, target, glob_client], vec!["src/client.rs", "src/lib.rs"], Some("src/client.rs")),
        ("generated_globs = ['app/src/pb/**']", vec![path, target, client], vec!["src/client.rs", "src/lib.rs"], Some("src/client.rs")),
        ("vendor_globs = ['app/src/pb/mod.rs']", vec![include, target], vec!["src/lib.rs"], None),
        ("exclude_dirs = ['pb']", vec![("app/Cargo.toml", &library), ("app/src/lib.rs", ""), target, test], vec!["tests/t.rs"], Some("tests/t.rs")),
    ] {
        let run = |rule| check_policy(&format!("{setting}\n{}", policy(rule)), &base, &change);
        let open: Vec<_> = open.iter().map(|path| format!("goodfence-layer-unresolved app/{path} unresolved")).collect();
        assert_eq!(run("to = ['other/**']"), (i32::from(!open.is_empty()), open.clone()), "{change:?}");
        let forbidden = sources.iter().map(|path| format!("goodfence-layer-forbidden app/{path} present")).chain(open).collect();
        assert_eq!(run("to = ['app/src/pb/**']"), (1, forbidden), "{change:?}");
    }
}

#[test]
fn excluded_modules_need_a_file_and_do_not_blame_parent() {
    let manifest = app("");
    let base = [("app/Cargo.toml", manifest.as_str()), ("app/src/lib.rs", "mod client;\n"), ("app/src/client.rs", "")];
    let module = ("app/src/lib.rs", "mod client; mod pb;\n");
    let target = ("app/src/pb/mod.rs", "pub struct N;\n");
    let client = ("app/src/client.rs", "use crate::pb::N;\n");
    let config = format!("exclude_dirs = ['pb']\n{}", policy("to = ['app/src/lib.rs']"));
    for change in [vec![module], vec![module, (".gitignore", "pb/\n"), target]] {
        let result = check_policy(&config, &base, &change);
        assert_eq!(result, (1, vec!["goodfence-layer-unresolved app/src/lib.rs unresolved".into()]));
    }
    assert_eq!(check_policy(&config, &base, &[module, target, client]), (0, vec![]));
}

#[test]
fn an_excluded_owner_can_appear_and_disappear_without_a_source_edit() {
    let repo = Repo::new();
    let config = format!("exclude_dirs = ['pb']\n{}", policy("to = ['app/src/pb/**']"));
    repo.write(".goodfence/config.toml", &config);
    repo.write(".goodfence/baseline.toml", BASELINE);
    repo.write("app/Cargo.toml", &app(""));
    repo.write("app/src/lib.rs", "mod pb; mod client;\n");
    repo.write("app/src/client.rs", "use crate::pb::N;\n");
    repo.commit("no generated file");
    let path = "app/src/pb/mod.rs";
    repo.write(path, "pub struct N;\n");
    repo.commit("generated file");
    let output = repo.goodfence(&["report", "--json"]);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let rule = &report["layers"]["rules"][0];
    assert_eq!(rule["source_count"], 2);
    assert_eq!(rule["reference_count"], 3);
    assert_eq!(rule["owners_seen"], serde_json::json!([["excluded_path", path], ["path", "app/src/client.rs"]]));
    for (action, file, wanted) in [("add", "client.rs", "forbidden"), ("remove", "lib.rs", "unresolved")] {
        if action == "remove" {
            repo.git(&["rm", path]);
            repo.commit("remove generated file");
        }
        let out = repo.goodfence(&["check", "--ci", "--target", repo.git(&["rev-parse", "HEAD^"]).trim()]);
        let shown = text(&out.stdout) + &text(&out.stderr);
        assert!(out.status.code() == Some(1) && shown.contains(&format!("goodfence-layer-{wanted} app/src/{file}")), "{shown}");
    }
}

/// The library is gone, or Git ignores it: its manifest names a file that nobody can read.
#[test]
fn a_new_name_for_a_library_that_is_not_there_stays_open() {
    let named = format!("{}[lib]\npath = \"made/lib.rs\"\n", app("serde = \"1\""));
    let plain = app("serde = \"1\"");
    for (manifest, ignored) in [(&plain, ""), (&named, "made/\n")] {
        let base = [("Cargo.toml", ROOT), ("app/Cargo.toml", manifest.as_str()), (".gitignore", ignored), ("app/src/main.rs", "fn main() {}\n"), ("app/made/lib.rs", "pub struct Q;\n"), ("app/tests/t.rs", "")];
        let base = if ignored.is_empty() { [&base[..4], &base[5..]].concat() } else { base.to_vec() };
        for text in ["use app as b;\nuse b::Q;\n", "use app as b;\nfn f() { use b::Q; }\n", "use app as b;\nuse b as c;\nuse c::Q;\n", "use app as b;\nuse b::*;\nuse Q::R;\n"] {
            let (code, found) = check("to_external = [\"tokio\"]", &base, &[("app/tests/t.rs", text)]);
            assert!(code == 1 && found.iter().all(|line| line == "goodfence-layer-unresolved app/tests/t.rs unresolved"), "{text}: {code} {found:?}");
        }
    }
}

/// Another `use` with a star explains nothing, and neither does a crate of the language with the same name.
#[test]
fn a_library_that_is_not_seen_is_no_way_around_a_rule() {
    let hidden = format!("{}[lib]\npath = \"made/lib.rs\"\n", app("serde = \"1\""));
    let base = [("Cargo.toml", ROOT), ("app/Cargo.toml", hidden.as_str()), (".gitignore", "made/\n"), ("app/src/main.rs", "fn main() {}\n"), ("app/tests/t.rs", "")];
    for text in ["use std::fmt::*;\nuse app::Q;\n", "mod h {}\nuse h::*;\nuse app::Q;\n", "use std::fmt::*;\nuse app as b;\nuse b::Q;\n"] {
        let (code, found) = check("to = [\"app/made/**\"]", &base, &[("app/tests/t.rs", text)]);
        assert!(code == 1 && found.iter().all(|line| line == "goodfence-layer-unresolved app/tests/t.rs unresolved"), "{text}: {code} {found:?}");
    }
    let core = "[package]\nname = \"core\"\nversion = \"0.1.0\"\n";
    let base = [("Cargo.toml", ROOT), ("app/Cargo.toml", core), ("app/src/main.rs", "mod h;\nmod c;\nfn main() {}\n"), ("app/src/h.rs", "pub use core as x;\n"), ("app/src/c.rs", "")];
    let (code, found) = check("to_external = [\"core\"]\nexcept_from = [\"app/src/h.rs\"]", &base, &[("app/src/c.rs", "use crate::h::x;\nuse x::option::Option as O;\n")]);
    assert_eq!(code, 1, "{found:?}");
}

/// The answers are those of 0.18.0. Each text goes into `app/src/a.rs`, beside the modules `b`, `hidden` and `c.txt`.
#[test]
fn an_import_leads_where_its_own_words_lead() {
    let manifest = app("serde = \"1\"");
    let base = [
        ("app/Cargo.toml", manifest.as_str()), ("app/src/lib.rs", "mod a;\nmod b;\nmod hidden;\n#[path = \"c.txt\"]\nmod c;\n"), ("app/src/a.rs", ""),
        ("app/src/b.rs", "pub struct Q;\n"), ("app/src/hidden.rs", "pub struct Q;\n"), ("app/src/c.txt", "pub struct Q;\n"),
    ];
    let (none, forbidden, unresolved): (&[&str], &[&str], &[&str]) = (&[], &["forbidden app/src/a.rs present"], &["unresolved app/src/a.rs unresolved"]);
    for (text, expected) in [
        ("#[cfg(any())]\nuse crate::hidden::Q;\n", forbidden),
        ("macro_rules! m { () => { use crate::hidden::Q; } }\n", forbidden),
        ("macro_rules! m { ($x:ident) => { $x::hidden::Q } }\n", none),
        ("const S: &str = stringify!(crate::hidden::Q);\n", none),
        ("fn stringify() {}\nconst S: &str = stringify!(crate::hidden::Q);\n", none),
        ("fn f() { crate::hidden::<u8>::g(); }\n", forbidden),
        ("pub(in crate::hidden) struct S;\n", forbidden),
        ("use crate::c::Q;\n", forbidden),
        ("use super::super::hidden::Q;\n", forbidden),
        ("use super::super::super::hidden::Q;\n", none),
        ("use core::fmt;\n", forbidden),
        ("use crate::b as core;\nuse core::Q;\n", none),
        ("#[cfg(x)]\nuse crate::b as core;\nuse core::Q;\n", unresolved),
        ("use serde::Serialize;\n", none),
        ("use unlisted::Q;\n", unresolved),
        ("fn f() { unlisted::g(); }\n", none),
        ("use crate::b::*;\nuse Q as R;\n", unresolved),
        ("struct K;\nuse K::*;\n", none),
        ("fn f() { mod hidden; }\n", unresolved),
    ] {
        let found: Vec<String> = ["to = ['app/src/hidden.rs', 'app/src/c.txt']", "to_external = ['core']"].iter()
            .flat_map(|rule| check(rule, &base, &[("app/src/a.rs", text)]).1).filter(|line| line.contains(" app/src/a.rs ")).map(|line| line.replace("goodfence-layer-", "")).collect();
        let found: std::collections::BTreeSet<&str> = found.iter().map(String::as_str).collect();
        assert_eq!(found.into_iter().collect::<Vec<_>>(), expected, "{text}");
    }
    let raw = |path: &str, bytes: &[u8]| {
        let repo = Repo::new();
        repo.write(".goodfence/config.toml", &policy("to = ['other/**']"));
        repo.write(".goodfence/baseline.toml", BASELINE);
        base.iter().for_each(|(path, body)| repo.write(path, body));
        repo.commit("base");
        repo.git(&["switch", "-q", "-c", "topic"]);
        std::fs::write(repo.root.join(path), bytes).unwrap();
        repo.commit("change");
        let out = repo.goodfence(&["check", "--ci", "--target", "main"]);
        (out.status.code(), text(&out.stdout) + &text(&out.stderr))
    };
    let utf16: Vec<u8> = "\u{feff}use crate::b::Q;\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
    for (path, bytes, cause) in [
        ("app/src/a.rs", &utf16[..], "nul-byte"), ("app/src/a.rs", b"// \0\n", "nul-byte"), ("app/src/a.rs", b"// \xff\n", "invalid-utf8"),
        ("app/Cargo.toml", &utf16, "nul-byte"), ("app/Cargo.toml", b"\xff\xfe-\x4e", "invalid-utf8"),
    ] {
        let (code, shown) = raw(path, bytes);
        assert!(code == Some(1) && shown.contains("goodfence-layer-input-integrity") && shown.contains(cause), "{path} {cause}: {shown}");
    }
}

/// A file of `a` that an example of `b` takes in too: there its `b` is the library of that package, and not `a` itself.
#[test]
fn an_import_that_stays_open_is_new_where_it_can_lead_to_a_new_place() {
    let [a, b] = ["a", "b"].map(|name| format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\n"));
    let base = [
        ("Cargo.toml", "[workspace]\nmembers = [\"a\", \"b\"]\n"), ("a/Cargo.toml", a.as_str()), ("b/Cargo.toml", b.as_str()),
        ("a/src/lib.rs", "extern crate self as b;\npub struct Q;\nmod s;\n"), ("a/src/s.rs", "use b::Q;\n"), ("b/src/lib.rs", "pub struct Q;\n"), ("b/examples/ex.rs", "fn main() {}\n"),
    ];
    let config = policy("to = ['b/**']").replace("app/**", "a/**");
    let open = vec!["goodfence-layer-unresolved a/src/s.rs unresolved".to_owned()];
    let main = "#[path = \"../../a/src/s.rs\"] mod s;\nfn main() {}\n";
    assert_eq!(check_policy(&config, &base, &[("b/examples/ex.rs", main)]), (1, open));
    assert_eq!(check_policy(&config, &base, &[("b/examples/ex.rs", "fn main() { let _ = 1; }\n")]), (0, vec!["goodfence-layer-unresolved a/src/s.rs unresolved".to_owned()]));
}

/// The patch under `company` can be for any crate, so the owner stays open. The second one leads to the folder.
#[test]
fn a_dependency_that_stays_open_is_new_where_it_can_lead_to_a_new_place() {
    let manifest = app("wgpu = \"1\"");
    let open = patch("company");
    let base = [("Cargo.toml", open.as_str()), ("app/Cargo.toml", manifest.as_str()), ("local/Cargo.toml", LOCAL), ("other/Cargo.toml", LOCAL)];
    let found = vec!["goodfence-layer-unresolved app/Cargo.toml unresolved".to_owned()];
    let more = format!("{open}[patch.crates-io]\nwgpu = {{ path = \"other\" }}\n");
    assert_eq!(check("to = ['other/**']", &base, &[("Cargo.toml", &more)]), (1, found.clone()));
    assert_eq!(check("to = ['other/**']", &base, &[("Cargo.toml", &format!("{open}# Note.\n"))]), (0, found));
}

/// The findings in `app/src/c.rs` after its `text` came, under a rule against the file.
fn against(file: &str, base: Files<'_>, text: &str) -> Vec<String> {
    let (_, found) = check(&format!("to = ['{file}']"), base, &[("app/src/c.rs", text)]);
    found.into_iter().filter(|line| line.contains(" app/src/c.rs ")).collect()
}

/// Nobody knows what a variable of a macro stands for, so the import leads to the last module before it.
#[test]
fn a_variable_in_an_import_ends_its_path() {
    let manifest = app("");
    let base = [("app/Cargo.toml", manifest.as_str()), ("app/src/lib.rs", "mod c;\nmod sec;\n"), ("app/src/sec.rs", "pub struct Q;\npub mod m;\n"), ("app/src/sec/m.rs", ""), ("app/src/c.rs", "")];
    for text in ["use crate::sec::$m;", "use $crate::sec::$m;", "use crate::{sec::{$m}};", "use crate::sec::$m::*;", "use crate::sec::$m as X;", "use crate::sec::$m; use core::fmt;"] {
        let text = format!("macro_rules! take {{ ($m:ident) => {{ {text} }} }}\n");
        assert_eq!(against("app/src/sec.rs", &base, &text), ["goodfence-layer-forbidden app/src/c.rs present"], "{text}");
        assert_eq!(against("app/src/sec/m.rs", &base, &text), Vec::<String>::new(), "{text}");
    }
    assert_eq!(against("app/src/sec.rs", &base, "macro_rules! take { ($m:ident) => { use $m::sec; } }\n"), Vec::<String>::new());
}

#[test]
fn an_import_reaches_a_module_at_any_depth() {
    let manifest = app("");
    for depth in [3, 254, 255, 700] {
        let root = format!("mod c;\n{}#[path = \"sec.rs\"] pub mod sec;{}\n", "#[path = \".\"] pub mod a { ".repeat(depth), " }".repeat(depth));
        let base = [("app/Cargo.toml", manifest.as_str()), ("app/src/lib.rs", root.as_str()), ("app/src/sec.rs", "pub struct Q;\n"), ("app/src/c.rs", "")];
        let text = format!("use crate::{}sec::Q;\n", "a::".repeat(depth));
        assert_eq!(against("app/src/sec.rs", &base, &text), ["goodfence-layer-forbidden app/src/c.rs present"], "{depth}");
        assert_eq!(against("app/src/lib.rs", &base, &text), Vec::<String>::new(), "{depth}");
    }
}

/// `rustc` compiles it where the macro adds the semicolon. The layer rules read the names as a path in the code.
#[test]
fn an_import_without_a_semicolon_counts_as_a_path() {
    let manifest = app("");
    let base = [("app/Cargo.toml", manifest.as_str()), ("app/src/lib.rs", "mod c;\nmod sec;\n"), ("app/src/sec.rs", "pub struct Q;\npub mod m;\n"), ("app/src/sec/m.rs", ""), ("app/src/c.rs", "")];
    for text in [
        "e!(use crate::sec::Q);", "e![use crate::sec::Q];", "e! { use crate::sec::Q }", "e!(@a use super::sec::*);", "e!(use crate::sec::{Q});", "e!(use crate::sec::Q as R);",
        "e!(use ::own::R, crate::sec::Q);", "#[e(use crate::sec::Q)]\nfn f() {}", "use crate::sec::Q",
    ] {
        assert_eq!(against("app/src/sec.rs", &base, text), ["goodfence-layer-forbidden app/src/c.rs present"], "{text}");
        assert_eq!(against("app/src/sec/m.rs", &base, text), Vec::<String>::new(), "{text}");
    }
    assert_eq!(against("app/src/sec.rs", &base, "e!(use own::Q);\n"), Vec::<String>::new());
}

/// The graph follows an import as deep as `rustc` does, and draws no line to a module above the end.
#[test]
fn a_circle_through_a_deep_module_is_seen() {
    let manifest = app("");
    for depth in [254, 255, 600] {
        let root = |inner: &str| format!("mod c;\n{}{inner} #[path = \"g.rs\"] pub mod g;{}\n", "#[path = \".\"] pub mod a { ".repeat(depth), " }".repeat(depth));
        let text = format!("use crate::{}g::Q;\n", "a::".repeat(depth));
        for (inner, deep, circles) in [("", "use crate::c;\npub struct Q;\n", 1), ("use crate::c;", "pub struct Q;\n", 0)] {
            let root = root(inner);
            let base = [("app/Cargo.toml", manifest.as_str()), ("app/src/lib.rs", root.as_str()), ("app/src/g.rs", deep), ("app/src/c.rs", "")];
            let (code, found) = check("to = ['app/src/z.rs']", &base, &[("app/src/c.rs", &text)]);
            assert_eq!((code, found.iter().filter(|line| line.starts_with("goodfence-cycle-new ")).count()), (circles, circles as usize), "{depth} {inner}: {found:?}");
        }
    }
}

/// A name with an arm of a `cfg` for each of 257 files, and a path that no reader follows to its end.
#[test]
fn an_import_without_a_bound_stops_the_check() {
    let manifest = app("");
    let arms: String = (0..257).map(|i| format!("#[cfg(a{i})] #[path = \"p{i}.rs\"] mod p;\n")).collect();
    let files: Vec<String> = (0..257).map(|i| format!("app/src/p{i}.rs")).collect();
    for (arms, text, cause) in [(arms.as_str(), "use crate::p::Q;\n".to_owned(), "layer-candidate-cap"), ("", format!("use crate::{}Q;\n", "a::".repeat(3_000)), "layer-operand-cap")] {
        for (from, is_told) in [("app/**", true), ("other/**", false)] {
            let repo = Repo::new();
            repo.write(".goodfence/config.toml", &policy("to = ['local/**']").replace("app/**", from));
            repo.write(".goodfence/baseline.toml", BASELINE);
            repo.write("app/Cargo.toml", &manifest);
            files.iter().for_each(|path| repo.write(path, ""));
            repo.write("app/src/lib.rs", &format!("mod c;\n{arms}"));
            repo.write("app/src/c.rs", &text);
            repo.commit("base");
            let out = repo.goodfence(&["check", "--ci", "--target", "main"]);
            let shown = support::text(&out.stdout) + &support::text(&out.stderr);
            assert_eq!((out.status.code(), shown.contains(cause)), (Some(if is_told { 2 } else { 0 }), is_told), "{from}: {shown}");
        }
    }
}

/// Cargo takes `src/main.rs` for the first of them. The layer rules know no root there, so its modules stay open.
#[test]
fn a_program_without_a_path_has_no_root_where_none_is_looked_for() {
    for (setting, place, is_open) in [("autobins = false\n", "", true), ("autobins = false\n", "path = \"src/main.rs\"\n", false), ("autobins = false\n", "path = \"\"\n", true), ("", "", false), ("", "path = \"\"\n", false)] {
        let manifest = format!("[package]\nname = \"app\"\nversion = \"0.1.0\"\n{setting}[[bin]]\nname = \"app\"\n{place}");
        let base = [("app/Cargo.toml", manifest.as_str()), ("app/src/main.rs", "fn main() {}\n"), ("app/src/a.rs", "")];
        let open = vec!["goodfence-layer-unresolved app/src/main.rs unresolved".to_owned(); usize::from(is_open)];
        assert_eq!(check("to = ['app/src/z.rs']", &base, &[("app/src/main.rs", "mod a;\nfn main() {}\n")]), (i32::from(is_open), open), "{manifest}");
        // The module that Cargo finds is still known, so a new use of an old module counts.
        let base = [base[0], ("app/src/main.rs", "mod a;\nfn main() {}\n"), base[2]];
        let (code, found) = check("to = ['app/src/a.rs']", &base, &[("app/src/main.rs", "mod a;\nuse a::Q;\nfn main() {}\n")]);
        assert!(code == 1 && found.iter().any(|line| line == "goodfence-layer-forbidden app/src/main.rs present"), "{manifest}: {found:?}");
    }
}

/// The rules look for a file from the folder of `src/main.rs`, whatever stands around the line, and also where another
/// program has the same name.
#[test]
fn a_file_without_a_root_owns_what_its_own_lines_name() {
    let manifest = |bins: &str| format!("[package]\nname = \"app\"\nversion = \"0.1.0\"\nautobins = false\n{bins}[[bin]]\nname = \"app\"\n");
    let twice = manifest("[[bin]]\nname = \"app\"\npath = \"src/other.rs\"\n");
    let once = manifest("");
    let in_main = |rule: &str, manifest: &str, files: &[&str], text: &str| {
        let mut base = vec![("app/Cargo.toml", manifest), ("app/src/other.rs", "fn main() {}\n"), ("app/src/main.rs", "fn main() {}\n")];
        base.extend(files.iter().map(|file| (*file, "pub struct Q;\n")));
        check(&format!("to = ['{rule}']"), &base, &[("app/src/main.rs", &format!("{text}\nfn main() {{}}\n"))])
    };
    let (forbidden, open) = (vec!["goodfence-layer-forbidden app/src/main.rs present".to_owned()], vec!["goodfence-layer-unresolved app/src/main.rs unresolved".to_owned()]);
    for text in ["mod d { #[path = \"a.rs\"] mod a; }", "mod d { #[cfg_attr(all(), path = \"a.rs\")] mod a; }", "#[path = \"k\"] mod d { mod e { #[path = \"a.rs\"] mod a; } }"] {
        assert_eq!(in_main("app/src/a.rs", &once, &["app/src/a.rs", "app/src/d/a.rs"], text), (1, forbidden.clone()), "{text}");
        assert_eq!(in_main("app/src/z.rs", &once, &["app/src/a.rs", "app/src/d/a.rs"], text), (0, vec![]), "{text}");
    }
    assert_eq!(in_main("app/src/z.rs", &once, &["app/src/d/a.rs"], "mod d { #[path = \"a.rs\"] mod a; }"), (1, open.clone()));
    assert_eq!(in_main("app/src/z.rs", &twice, &["app/src/a.rs"], "mod a;\nuse a::Q;"), (1, open));
}

/// Its file is `mod.rs`, whose modules stand beside it.
#[test]
fn a_module_with_the_name_mod_has_its_modules_beside_it() {
    let manifest = app("");
    let base = [
        ("app/Cargo.toml", manifest.as_str()), ("app/src/lib.rs", "mod c;\nmod r#mod;\n"), ("app/src/mod.rs", "pub mod sec;\n"), ("app/src/sec.rs", "pub struct Q;\n"),
        ("app/src/mod/sec.rs", "pub struct Q;\n"), ("app/src/c.rs", ""),
    ];
    let text = "use crate::r#mod::sec::Q;\n";
    assert_eq!(against("app/src/sec.rs", &base, text), ["goodfence-layer-forbidden app/src/c.rs present"]);
    assert_eq!(against("app/src/mod/sec.rs", &base, text), Vec::<String>::new());
}

/// rustc 1.99.1 accepts it: without a library, the name of the crate is free for a module.
#[test]
fn a_module_can_have_the_name_of_a_crate_without_a_library() {
    let app = app("serde = \"1\"");
    let base = [("Cargo.toml", ROOT), ("app/Cargo.toml", app.as_str()), ("app/src/main.rs", "mod app;\nmod cli;\nfn main() {}\n"), ("app/src/app.rs", "pub enum Kind { A }\n"), ("app/src/cli.rs", "")];
    for (text, unresolved) in [("use crate::app;\nuse app::*;\nfn f() { use Kind::A; }\n", 2), ("use crate::app;\nuse app::{self as other, Kind};\nfn f() { use Kind::A; use other::Kind as K; }\n", 4), ("use crate::app::{self as other, Kind};\nfn f() { use other::Kind::A; }\n", 1)] {
        let (code, found) = check("to_external = [\"tokio\"]", &base, &[("app/src/cli.rs", text)]);
        assert_eq!((code, found), (1, vec!["goodfence-layer-unresolved app/src/cli.rs unresolved".to_owned(); unresolved]), "{text}");
    }
}

#[test]
fn absent_and_excluded_rust_names_follow_three_state_rule() {
    let manifest = app("");
    // Excluded and gitignored: an old absent `mod` does not stop callers on an unrelated rule.
    let cfg = format!("exclude_dirs = ['pb']\n{}", policy("to = ['other/**']\nexcept_from = ['app/src/lib.rs']"));
    let base = [(".gitignore", "pb/\n"), ("app/Cargo.toml", manifest.as_str()), ("app/src/lib.rs", "mod pb; mod d;\n"), ("app/src/d.rs", "")];
    assert_eq!(check_policy(&cfg, &base, &[("app/src/d.rs", "use crate::pb::P;\n")]), (0, vec![]));

    // Absent in-repo file-only declarations pass `to_external`, while computed or escaping paths still stop.
    let base = [(".gitignore", "gen.rs\n"), ("app/Cargo.toml", manifest.as_str()), ("app/src/lib.rs", "")];
    assert_eq!(check("to_external = ['tokio']", &base, &[("app/src/lib.rs", "mod gen;\n#[path = \"gen.rs\"] mod g;\ninclude!(\"gen.rs\");\n")]), (0, vec![]));
    for bad in ["include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));\n", "#[path = \"../../../out.rs\"] mod out;\n"] {
        let (code, found) = check("to_external = ['tokio']", &base, &[("app/src/lib.rs", bad)]);
        assert_eq!((code, found), (1, vec!["goodfence-layer-unresolved app/src/lib.rs unresolved".into()]), "{bad}");
    }
    assert_eq!(check("to = ['other/**']", &base, &[("app/src/lib.rs", "mod gen;\n")]).0, 1);

    // A path dependency in an excluded folder still binds its `[lib] name`.
    let with_dep = app("foo = { path = '../vendor/foo' }");
    let vendor_cfg = format!("exclude_dirs = ['vendor']\n{}", policy("to = ['other/**']"));
    let base = [("app/Cargo.toml", with_dep.as_str()), ("app/src/lib.rs", ""), ("vendor/foo/Cargo.toml", "[package]\nname = 'foo'\nversion = '0.1.0'\n[lib]\nname = 'own'\n"), ("vendor/foo/src/lib.rs", "pub struct Q;\n")];
    assert_eq!(check_policy(&vendor_cfg, &base, &[("app/src/lib.rs", "use own::Q;\n")]), (0, vec![]));

    // An unread opaque module behind a glob never cancels an unseen library or a forbidden sibling glob.
    let hidden = format!("{manifest}[lib]\npath = 'made/lib.rs'\n");
    let cfg = format!("exclude_dirs = ['gen']\n{}", policy("to = ['app/made/**']"));
    let base = [(".gitignore", "made/\n"), ("app/Cargo.toml", hidden.as_str()), ("app/src/main.rs", "fn main() {}\n"), ("app/tests/gen/mod.rs", ""), ("app/tests/t.rs", "mod gen; use gen::*;\n")];
    assert_eq!(check_policy(&cfg, &base, &[("app/tests/t.rs", "mod gen; use gen::*; use app::Q;\n")]), (1, vec!["goodfence-layer-unresolved app/tests/t.rs unresolved".into()]));

    let cfg = format!("exclude_dirs = ['gen']\ngenerated_globs = ['app/src/lib.rs']\n{}", policy("to = ['app/tests/m/secret.rs']\nexcept_from = ['app/tests/m.rs']"));
    let base = [("app/Cargo.toml", manifest.as_str()), ("app/src/lib.rs", "pub enum Kind { A }\n"), ("app/tests/gen/mod.rs", ""), ("app/tests/m/secret.rs", "pub enum Kind { A }\n"), ("app/tests/m.rs", "mod secret; pub use super::gen::*; pub use secret::*;\n"), ("app/tests/t.rs", "mod gen; mod m;\n#[cfg(a)] use app::Kind as K;\n#[cfg(b)] use m::Kind as K;\n")];
    let (code, found) = check_policy(&cfg, &base, &[("app/tests/t.rs", "mod gen; mod m;\n#[cfg(a)] use app::Kind as K;\n#[cfg(b)] use m::Kind as K;\nuse K::A;\n")]);
    assert_eq!((code, found), (1, vec!["goodfence-layer-unresolved app/tests/t.rs unresolved".into()]));

    // Private modules/aliases behind a glob never hide an unseen library or a sibling glob's forbidden module.
    for views in ["mod app {} pub struct W;\n", "pub(self) mod app {}\n", "use super::other as app;\n"] {
        let base = [(".gitignore", "made/\n"), ("app/Cargo.toml", hidden.as_str()), ("app/src/other.rs", ""), ("app/src/views.rs", views), ("app/src/main.rs", "mod other; mod views; use views::*;\nfn main() {}\n")];
        let (code, found) = check("to = ['app/made/**']", &base, &[("app/src/main.rs", "mod other; mod views; use views::*; use app::Q;\nfn main() {}\n")]);
        assert_eq!((code, found), (1, vec!["goodfence-layer-unresolved app/src/main.rs unresolved".into()]), "{views}");
    }
    for views in ["mod deep {}\n", "pub(self) mod deep {}\n"] {
        let base = [("app/Cargo.toml", manifest.as_str()), ("app/src/views.rs", views), ("app/src/secret.rs", "pub enum deep { D }\n"), ("app/src/main.rs", "mod views; mod secret; use views::*; use secret::*;\nfn main() {}\n")];
        let (code, found) = check("to = ['app/src/secret.rs']", &base, &[("app/src/main.rs", "mod views; mod secret; use views::*; use secret::*; use deep::D;\nfn main() {}\n")]);
        assert_eq!(code, 1, "{views}: {found:?}");
    }

    // Two cfg arms (one opaque, one scanned with an excluded child): forbid the child, allow when only the scanned arm is banned.
    let lib = "#[cfg(feature=\"gen\")] #[path=\"gen/foo.rs\"] pub mod foo;\n#[cfg(not(feature=\"gen\"))] #[path=\"real/foo.rs\"] pub mod foo;\npub mod c;\n";
    let base = [("app/Cargo.toml", manifest.as_str()), ("app/src/lib.rs", lib), ("app/src/gen/foo.rs", "pub mod bar { pub struct Sub; }\n"), ("app/src/real/foo.rs", "#[path=\"bar.rs\"] pub mod bar;\n"), ("app/src/real/bar.rs", "pub struct Sub;\n"), ("app/src/c.rs", "")];
    let cfg_bar = format!("exclude_dirs = ['gen']\ngenerated_globs = ['app/src/real/bar.rs']\n{}", policy("to = ['app/src/real/bar.rs']\nexcept_from = ['app/src/lib.rs', 'app/src/real/foo.rs']"));
    assert_eq!(check_policy(&cfg_bar, &base, &[("app/src/c.rs", "use crate::foo::bar::Sub;\n")]), (1, vec!["goodfence-layer-forbidden app/src/c.rs present".into()]));
    let cfg_arm = format!("exclude_dirs = ['gen']\n{}", policy("to = ['app/src/real/foo.rs']\nexcept_from = ['app/src/lib.rs']"));
    assert_eq!(check_policy(&cfg_arm, &base, &[("app/src/c.rs", "use crate::foo::bar::Sub;\n")]), (0, vec![]));

    // Aliasing an unread name inside an excluded file stays unresolved (can re-export `core`).
    let cfg_excl = format!("generated_globs = ['app/src/h.rs']\n{}", policy("to_external = ['core']"));
    let base = [("app/Cargo.toml", manifest.as_str()), ("app/src/lib.rs", "pub mod h; pub mod c;\n"), ("app/src/h.rs", "pub use core as x;\n"), ("app/src/c.rs", "")];
    assert_eq!(check_policy(&cfg_excl, &base, &[("app/src/c.rs", "use crate::h::x;\nuse x::option::Option;\n")]), (1, vec!["goodfence-layer-unresolved app/src/c.rs unresolved".into()]));

    // Glob re-export of an unseen library, or a prior unresolved glob beside `std::fmt::*`, stays unresolved.
    let base = [(".gitignore", "made/\n"), ("app/Cargo.toml", hidden.as_str()), ("app/src/m.rs", "pub use app as b;\n"), ("app/src/main.rs", "mod m; use m::*;\nfn main() {}\n")];
    assert_eq!(check("to = ['app/made/**']\nexcept_from = ['app/src/m.rs']", &base, &[("app/src/main.rs", "mod m; use m::*; use b::Q;\nfn main() {}\n")]), (1, vec!["goodfence-layer-unresolved app/src/main.rs unresolved".into()]));
    let base = [(".gitignore", "made/\n"), ("app/Cargo.toml", hidden.as_str()), ("app/src/main.rs", "use app::*; use std::fmt::*;\nfn main() {}\n")];
    let (code, found) = check("to = ['app/made/**']", &base, &[("app/src/main.rs", "use app::*; use std::fmt::*; use Q::R;\nfn main() {}\n")]);
    assert_eq!((code, found), (1, vec!["goodfence-layer-unresolved app/src/main.rs unresolved".into(); 2]));

    // Reaching an absent (gitignored) submodule through an alias, glob, or re-export stays unresolved, while direct `crate::pb::Q` passes an unrelated rule.
    let base = [(".gitignore", "pb/\n"), ("app/Cargo.toml", manifest.as_str()), ("app/src/lib.rs", "mod pb; mod c;\n"), ("app/src/c.rs", "")];
    for (rule, body) in [
        ("to = ['app/src/pb/**']\nexcept_from = ['app/src/lib.rs']", "use crate::pb as x;\nuse x::Q;\n"),
        ("to = ['app/src/pb/**']\nexcept_from = ['app/src/lib.rs']", "use crate::pb::*;\nuse Q::A;\n"),
        ("to_external = ['core']", "use crate::pb::x;\nuse x::option::Option;\n"),
    ] {
        assert_eq!(check(rule, &base, &[("app/src/c.rs", body)]), (1, vec!["goodfence-layer-unresolved app/src/c.rs unresolved".into()]), "{rule} {body}");
    }
    assert_eq!(check("to = ['other/**']\nexcept_from = ['app/src/lib.rs']", &base, &[("app/src/c.rs", "use crate::pb::Q;\n")]), (0, vec![]));

    // For a new `use` of an absent `mod` of the same file nobody says anything. The one finding is that of the old `mod`, and it warns.
    let base = [(".gitignore", "app/src/app/\n"), ("app/Cargo.toml", manifest.as_str()), ("app/src/main.rs", "mod app;\nfn main() {}\n")];
    let (code, found) = report(&policy("to = ['app/src/app/**']"), &base, &[("app/src/main.rs", "mod app;\nuse app::Kind;\nfn main() {}\n")]);
    let symbol = serde_json::json!(["guard", "rust", "app/src/main.rs", "unresolved", "[\"rust-mod\",\"app\"]"]).to_string();
    let found: Vec<_> = found["findings"].as_array().unwrap().iter().map(|f| [&f["severity"], &f["symbol"]]).collect();
    assert_eq!((code, found), (0, vec![[&Value::from("WARN"), &Value::from(symbol)]]));
    assert_eq!(check("to_external = ['core']", &base, &[("app/src/main.rs", "mod app;\nuse app::Kind;\nfn main() {}\n")]), (0, vec![]));
}

#[test]
fn unexpanded_macro_mod_declarations_do_not_block_moves() {
    let manifest = app("");
    let mac = "macro_rules! mac { () => { mod types; }; }\n";
    let base = [("app/Cargo.toml", manifest.as_str()), ("app/src/lib.rs", "mod m;\n"), ("app/src/m.rs", mac)];
    // Moving a file with an unexpanded `mod` inside `macro_rules!` passes when no `types.rs` exists.
    let repo = Repo::new();
    repo.write(".goodfence/config.toml", &policy("to = ['other/**']"));
    repo.write(".goodfence/baseline.toml", BASELINE);
    for (path, body) in base {
        repo.write(path, body);
    }
    repo.commit("base");
    repo.git(&["switch", "-q", "-c", "topic"]);
    repo.git(&["rm", "-q", "app/src/m.rs"]);
    repo.write("app/src/m/mod.rs", mac);
    repo.commit("move");
    let out = repo.goodfence(&["check", "--ci", "--target", "main"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stdout) + &text(&out.stderr));

    // Control 1: a plain `mod types;` outside `macro_rules!` still blocks as unresolved.
    let (code, found) = check("to = ['other/**']", &base[..2], &[("app/src/m/mod.rs", "mod types;\n")]);
    assert_eq!((code, found), (1, vec!["goodfence-layer-unresolved app/src/m/mod.rs unresolved".into()]));

    // Control 2: when the file referenced inside `macro_rules!` exists and is forbidden, it still blocks.
    let (code, found) = check("to = ['app/src/m/types.rs']", &[("app/Cargo.toml", manifest.as_str()), ("app/src/lib.rs", "mod m;\n"), ("app/src/m/types.rs", "")], &[("app/src/m/mod.rs", mac)]);
    assert_eq!((code, found), (1, vec!["goodfence-layer-forbidden app/src/m/mod.rs present".into()]));
}

/// rustc 1.99.1 finds `deep` only in the module behind the second glob.
#[test]
fn a_module_that_a_glob_passes_on_is_the_only_owner() {
    let api = [("app/src/api.rs", "pub use crate::NAME::*;\n")];
    let [open, hidden] = open_and_hidden("two globs", "use crate::api::*;\nuse deep::D;\n", &api);
    assert_eq!((&open, &open[..]), (&hidden, &["goodfence-layer-unresolved app/src/a.rs unresolved".to_owned()][..]));
}

/// `cargo check` does not even open such a file.
#[test]
fn a_file_that_no_module_names_is_read_like_its_neighbours() {
    let serde = "use serde::Serialize;\n";
    let below = ("app/src/a/old/below.rs", "use crate::NAME::K;\n");
    for (path, text, others, unresolved) in [
        ("app/src/old.rs", "use crate::NAME::K;\nfn f() { use K::*; }\n", vec![], ["app/src/old.rs"; 3].as_slice()),
        ("app/src/a/old.rs", "use super::super::NAME::K;\nmod t { use super::*; }\n", vec![], &["app/src/a/old.rs"; 3]),
        ("app/src/a/old/mod.rs", "mod below;\n", vec![below], &["app/src/a/old/below.rs", "app/src/a/old/mod.rs", "app/src/a/old/mod.rs"]),
        ("app/src/a/old.rs", "", vec![below], &["app/src/a/old.rs", "app/src/a/old/below.rs"]),
    ] {
        let text = format!("// Old.\n{serde}{text}");
        let unresolved: Vec<_> = unresolved.iter().map(|path| format!("goodfence-layer-unresolved {path} unresolved")).collect();
        for found in open_and_hidden(path, serde, &[&[(path, text.as_str())], &others[..]].concat()) {
            assert_eq!(found, unresolved, "{path}");
        }
    }
    // Nobody knows the module of these, but the manifest lists serde all the same.
    let [open, _] = open_and_hidden("no neighbour", "", &[("app/tests/ui/old.rs", serde)]);
    assert_eq!(open, ["goodfence-layer-unresolved app/tests/ui/old.rs unresolved"]);
    for (path, text, including) in [("app/tests/ui/old.rs", "use super::NAME::K;\n", ""), ("app/tests/ui/old.rs", "use unlisted::K;\n", ""), ("app/src/part.rs", "use self::NAME::K;\n", "include!(\"part.rs\");\n")] {
        for found in open_and_hidden(path, including, &[(path, text)]) {
            assert_eq!(found, [format!("goodfence-layer-unresolved {path} unresolved")], "{path}: {text}");
        }
    }
}

/// The answers to a change that adds links: before and after its commit, and in CI. Each reads them in another way.
#[cfg(unix)]
fn with_links(rule: &str, files: Files<'_>, links: Files<'_>) -> [(i32, String); 3] {
    let repo = Repo::new();
    repo.write(".goodfence/config.toml", &policy(rule));
    repo.write(".goodfence/baseline.toml", BASELINE);
    for (path, body) in [("Cargo.toml", ROOT), ("app/Cargo.toml", &app("wgpu = \"1\"")), ("local/Cargo.toml", LOCAL)] {
        repo.write(path, body);
    }
    repo.commit("base");
    repo.git(&["switch", "-q", "-c", "topic"]);
    for (path, body) in files {
        repo.write(path, body);
    }
    for (link, target) in links {
        std::fs::create_dir_all(repo.root.join(link).parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, repo.root.join(link)).unwrap();
    }
    let answer = |args: &[&str]| {
        let out = repo.goodfence(&[&["check", "--target", "main"], args].concat());
        (out.status.code().unwrap(), text(&out.stdout) + &text(&out.stderr))
    };
    let live = answer(&[]);
    repo.commit("change");
    [live, answer(&[]), answer(&["--ci"])]
}

#[cfg(unix)]
#[test]
fn a_linked_configuration_is_read_or_refused() {
    let conf = [("conf/config.toml", "paths = [\"local\"]\n")];
    for (link, target) in [(".cargo", "conf"), (".cargo/config.toml", "../conf/config.toml")] {
        for (code, shown) in with_links("to = [\"local/**\"]", &conf, &[(link, target)]) {
            assert!(code == 1 && shown.contains("goodfence-layer-unresolved app/Cargo.toml"), "{link}: {code} {shown}");
        }
        for (code, shown) in with_links("to = [\"other/**\"]", &conf, &[(link, target)]) {
            assert_eq!(code, 0, "{link}, allowed: {shown}");
        }
        for (code, shown) in with_links("to = [\"other/**\"]", &[], &[(link, "/etc/cargo")]) {
            assert!(code == 1 && shown.contains("this link leads outside the repository"), "{link}: {code} {shown}");
        }
    }
}

#[cfg(unix)]
#[test]
fn a_rule_can_name_a_linked_folder_or_the_place_it_leads_to() {
    let source = "[source.crates-io]\nreplace-with = \"v\"\n[source.v]\ndirectory = \"vendor\"\n";
    let files = [(".cargo/config.toml", source), ("real/wgpu/Cargo.toml", LOCAL)];
    let one = ("vendor/wgpu", "../real/wgpu");
    // Git stores the same text only once, whichever link comes first.
    for links in [&[("vendor", "real")][..], &[one], &[one, ("a/wgpu", one.1), ("z/wgpu", one.1)]] {
        for rule in ["to = [\"vendor/**\"]", "to = [\"real/**\"]"] {
            for (code, shown) in with_links(rule, &files, links) {
                assert!(code == 1 && shown.contains("goodfence-layer-forbidden app/Cargo.toml"), "{links:?} {rule}: {code} {shown}");
            }
        }
        for (code, shown) in with_links("to = [\"other/**\"]", &files, links) {
            assert_eq!(code, 0, "{links:?}, allowed: {shown}");
        }
    }
}

/// `cargo metadata` of 1.99.1 takes the crate in each case.
#[cfg(unix)]
#[test]
fn a_rule_can_name_each_step_to_a_linked_crate() {
    let config = (".cargo/config.toml", "[source.crates-io]\nreplace-with = \"v\"\n[source.v]\ndirectory = \"vendor\"\n");
    let third = [config, ("third/wgpu/Cargo.toml", LOCAL)];
    let ignored = [config, (".gitignore", "third/\n"), ("third/wgpu/Cargo.toml", LOCAL)];
    let real = [config, ("real/wgpu/Cargo.toml", LOCAL)];
    for (name, files, links, steps) in [
        ("ignored", &ignored[..], &[("vendor/wgpu", "../third/wgpu")][..], &["vendor", "third"][..]),
        ("ignored, by another name", &ignored, &[("vendor/w", "../mid"), ("mid", "third/wgpu")], &["vendor", "mid", "third"]),
        ("folder", &real, &[("vendor", "mid"), ("mid", "real")], &["vendor", "mid", "real"]),
        ("manifest", &third, &[("vendor/w-1/Cargo.toml", "../../third/wgpu/Cargo.toml")], &["vendor", "third"]),
    ] {
        for step in steps {
            for (code, shown) in with_links(&format!("to = [\"{step}/**\", \"{step}\"]"), files, links) {
                assert!(code == 1 && shown.contains("goodfence-layer-") && shown.contains(" app/Cargo.toml"), "{name}, {step}: {code} {shown}");
            }
        }
        // Goodfence checks a manifest in every place, and nobody knows what stands in one behind a link.
        let stops = i32::from(name == "manifest");
        for (code, shown) in with_links("to = [\"other/**\"]", files, links) {
            assert_eq!(code, stops, "{name}, not named: {shown}");
        }
    }
    for (to, stops) in [("other", 0), ("vendor", 1)] {
        for link in [("vendor/wgpu", "/srv/third/wgpu"), ("vendor", "/srv/third"), ("vendor", "vendor")] {
            for (code, shown) in with_links(&format!("to = [\"{to}/**\"]"), &[config], &[link]) {
                let is_told = shown.contains("goodfence-layer-") && shown.contains(" app/Cargo.toml");
                assert!(code == stops && is_told == (stops == 1), "{link:?} {to}: {code} {shown}");
            }
        }
    }
}

/// A submodule has no files here, only the commit that it stands at. What was there before only warns.
#[cfg(unix)]
#[test]
fn a_link_into_a_submodule_or_to_the_outside_blocks_once() {
    for (target, rule, codes) in [("../third/wgpu", "third/**", [1, 0]), ("../third/wgpu", "other/**", [0, 0]), ("/srv/wgpu", "other/**", [0, 0]), ("/srv/wgpu", "vendor/**", [1, 0])] {
        let repo = Repo::new();
        repo.write(".goodfence/config.toml", &policy(&format!("to = [\"{rule}\"]")));
        repo.write(".goodfence/baseline.toml", BASELINE);
        for (path, body) in [("Cargo.toml", ROOT), ("app/Cargo.toml", &app("wgpu = \"1\"")), ("app/src/lib.rs", ""), ("vendor/.keep", "")] {
            repo.write(path, body);
        }
        repo.commit("base");
        repo.git(&["update-index", "--add", "--cacheinfo", "160000,1111111111111111111111111111111111111111,third"]);
        repo.git(&["commit", "-qm", "submodule"]);
        repo.git(&["switch", "-q", "-c", "topic"]);
        std::os::unix::fs::symlink(target, repo.root.join("vendor/wgpu")).unwrap();
        repo.write(".cargo/config.toml", "[source.crates-io]\nreplace-with = \"v\"\n[source.v]\ndirectory = \"vendor\"\n");
        repo.git(&["add", "vendor", ".cargo"]);
        repo.git(&["commit", "-qm", "link"]);
        let new = repo.goodfence(&["check", "--ci", "--target", "main"]);
        repo.write("app/src/lib.rs", "// Nothing.\n");
        repo.git(&["commit", "-qam", "harmless"]);
        let later = repo.goodfence(&["check", "--ci", "--target", "HEAD~1"]);
        let shown = [&new, &later].map(|out| text(&out.stdout) + &text(&out.stderr)).join("\n---\n");
        assert_eq!([new, later].map(|out| out.status.code().unwrap()), codes, "{target} {rule}: {shown}");
    }
}

#[test]
fn an_import_may_have_eight_thousand_bytes() {
    let app = app("");
    let base = [("Cargo.toml", ROOT), ("app/Cargo.toml", app.as_str())];
    let rust = |n: usize| ("app/src/lib.rs", format!("use {};\n", "a".repeat(n)));
    let script = |n: usize| ("web/a.ts", format!("import \"./{}\";\n", "a".repeat(n)));
    for ((path, body), wanted) in [(rust(6000), "goodfence-layer-unresolved"), (script(6000), "OK"), (rust(9000), "operand-byte-limit"), (script(9000), "operand-byte-limit")] {
        let repo = Repo::new();
        repo.write(".goodfence/config.toml", &policy("to = [\"local/**\"]"));
        repo.write(".goodfence/baseline.toml", BASELINE);
        base.iter().for_each(|(path, body)| repo.write(path, body));
        repo.commit("base");
        repo.git(&["switch", "-q", "-c", "topic"]);
        repo.write(path, &body);
        repo.commit("change");
        let out = repo.goodfence(&["check", "--ci", "--target", "main"]);
        let shown = text(&out.stdout) + &text(&out.stderr);
        assert!(shown.contains(wanted), "{path} {}: {shown}", body.len());
    }
}

// Shared code.

#[test]
fn a_redirected_crate_has_two_owners_and_the_rule_is_named() {
    let app = app("wgpu = \"1\"");
    let base = [("Cargo.toml", ROOT), ("app/Cargo.toml", app.as_str()), ("local/Cargo.toml", LOCAL)];
    for rule in ["to = [\"local/**\"]", "to_external = [\"wgpu\"]"] {
        let base = if rule.contains("external") { [base[0], ("app/Cargo.toml", "[package]\nname = \"app\"\n"), base[2]] } else { base };
        let (code, found) = check(rule, &base, &[("Cargo.toml", &patch("crates-io")), ("app/Cargo.toml", &app)]);
        assert_eq!((code, found), (1, vec!["goodfence-layer-unresolved app/Cargo.toml unresolved".to_owned()]), "{rule}");
    }
}

#[test]
fn a_rule_for_sources_alone_is_refused() {
    let app = app("");
    let base = [("app/Cargo.toml", app.as_str()), ("app/src/lib.rs", ""), ("local/Cargo.toml", LOCAL), ("local/src/lib.rs", "")];
    for (rule, refused) in [
        ("to = [\"local/src/**\"]", true),
        ("to = [\"local/**\"]", false),
        ("to_external = [\"x\"]\nexcept_from = [\"app/Cargo.toml\"]", true),
        ("to_external = [\"x\"]\nexcept_from = [\"app/src/**\"]", false),
    ] {
        let repo = Repo::new();
        repo.write(".goodfence/config.toml", &policy(rule));
        repo.write(".goodfence/baseline.toml", BASELINE);
        for (path, body) in base {
            repo.write(path, body);
        }
        repo.commit("base");
        let out = repo.goodfence(&["check", "--ci", "--target", "main"]);
        let shown = text(&out.stdout) + &text(&out.stderr);
        assert_eq!((out.status.code(), shown.contains("cargo-selector-granularity")), (Some(if refused { 2 } else { 0 }), refused), "{rule}: {shown}");
    }
}

#[test]
fn a_root_package_to_selector_passes_when_its_manifest_is_listed() {
    let root = "[workspace]\nmembers = [\"crates/sub\"]\n[package]\nname = \"root\"\nversion = \"0.1.0\"\n";
    let sub = "[package]\nname = \"sub\"\nversion = \"0.1.0\"\n";
    let cfg = "schema = 1\nmode = \"team\"\ntarget = \"main\"\n[[layers.forbid]]\nid = \"guard\"\nlangs = [\"rust\"]\nfrom = [\"crates/sub/**\"]\nto = [\"Cargo.toml\", \"src/**\"]\nreason = \"Keep root out.\"\n";
    let mk = |config: &str, extra: &[(&str, &str)]| {
        let repo = Repo::new();
        repo.write(".goodfence/config.toml", config);
        repo.write(".goodfence/baseline.toml", BASELINE);
        repo.write("Cargo.toml", root);
        repo.write("src/lib.rs", "pub fn root_fn() {}\n");
        repo.write("crates/sub/Cargo.toml", sub);
        repo.write("crates/sub/src/lib.rs", "");
        for (p, b) in extra {
            repo.write(p, b);
        }
        repo.commit("base");
        repo
    };
    let repo = mk(cfg, &[]);
    let out = repo.goodfence(&["check", "--ci", "--target", "main"]);
    let shown = text(&out.stdout) + &text(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{shown}");
    // Cheats beside it: manifest dependency and direct #[path] inclusion both block.
    let dep = format!("{sub}[dependencies]\nroot = {{ path = \"../..\" }}\n");
    for (path, body) in [
        ("crates/sub/Cargo.toml", dep.as_str()),
        ("crates/sub/src/lib.rs", "#[path = \"../../../src/lib.rs\"]\nmod root;\n"),
    ] {
        let repo = mk(cfg, &[]);
        repo.git(&["switch", "-q", "-c", "topic"]);
        repo.write(path, body);
        repo.commit("cheat");
        let out = repo.goodfence(&["check", "--ci", "--target", "main"]);
        let shown = text(&out.stdout) + &text(&out.stderr);
        assert!(out.status.code() == Some(1) && shown.contains("goodfence-layer-forbidden"), "{path}: {shown}");
    }
    // Another foreign package whose manifest is missing from `to` is still refused.
    let bad = cfg.replace("\"src/**\"", "\"other/src/**\"");
    let repo = mk(&bad, &[("other/Cargo.toml", "[package]\nname = \"other\"\nversion = \"0.1.0\"\n"), ("other/src/lib.rs", "")]);
    let out = repo.goodfence(&["check", "--ci", "--target", "main"]);
    let shown = text(&out.stdout) + &text(&out.stderr);
    assert!(out.status.code() == Some(2) && shown.contains("cargo-selector-granularity"), "{shown}");
}

/// Rust re-export circles follow `cycles.gate` and `languages` like ordinary circles across policy versions 1 and 2.
#[test]
fn rust_reexport_circle_warning_follows_policy_settings_and_formats() {
    let manifest = |name: &str| format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
    let demo = manifest("demo");
    let baseline = "schema = 1\ndetector = \"goodfence/2\"\n[limits]\nwarn_lines = 1200\nhard_fail_lines = 2500\n\
        [cycles.\"rust:root\"]\nmodules = 1\nin_cycle = 0\nacyclic = [\"crate\"]\n[suppressions]\n\"rust:root\" = 0\n";
    let run = |schema: u8, extra_cfg: &str, base: Files<'_>, change: Files<'_>, fmt: &str| -> (i32, Value) {
        let repo = Repo::new();
        repo.write(".goodfence/config.toml", &format!("schema = {schema}\nmode = \"team\"\ntarget = \"main\"\n{extra_cfg}"));
        if schema == 1 {
            repo.write(".goodfence/baseline.toml", baseline);
        }
        for (path, body) in base {
            repo.write(path, body);
        }
        repo.commit("base");
        repo.git(&["switch", "-q", "-c", "topic"]);
        for (path, body) in change {
            repo.write(path, body);
        }
        repo.commit("change");
        let out = repo.goodfence(&["check", "--ci", "--target", "main", "--format", fmt]);
        let doc = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{}", text(&out.stderr)));
        (out.status.code().unwrap(), doc)
    };
    let rules = |doc: &Value| -> Vec<(String, String)> {
        doc["findings"].as_array().into_iter().flatten().map(|f| {
            (f["severity"].as_str().unwrap_or_default().into(), f["rule"].as_str().unwrap_or_default().into())
        }).collect()
    };

    let base = [("Cargo.toml", demo.as_str()), ("src/lib.rs", "pub fn root() {}\n")];
    let ordinary = [
        ("src/lib.rs", "mod a;\nmod b;\npub fn run() { a::f(); b::g(); }\n"),
        ("src/a.rs", "pub fn f() { crate::b::g() }\n"),
        ("src/b.rs", "pub fn g() { crate::a::f() }\n"),
    ];
    let reexport = [
        ("src/lib.rs", "mod a;\nmod b;\npub use b::g;\npub fn run() { a::f() }\n"),
        ("src/a.rs", "pub fn f() { crate::g() }\n"),
        ("src/b.rs", "pub fn g() {}\n"),
    ];
    let both = [
        ("src/lib.rs", "mod a;\nmod b;\npub use b::g;\npub fn h() {}\npub fn run() { a::f() }\n"),
        ("src/a.rs", "pub fn f() { crate::g(); crate::h(); }\n"),
        ("src/b.rs", "pub fn g() {}\n"),
    ];
    let (one_m, two_m) = (manifest("one"), manifest("two"));
    let ws_base = [
        ("Cargo.toml", "[workspace]\nmembers = [\"crates/one\", \"crates/two\"]\n"),
        ("crates/one/Cargo.toml", one_m.as_str()), ("crates/one/src/lib.rs", "pub fn root() {}\n"),
        ("crates/two/Cargo.toml", two_m.as_str()), ("crates/two/src/lib.rs", "pub fn root() {}\n"),
    ];
    let ws_change: Vec<(String, &str)> = ["crates/one", "crates/two"]
        .into_iter()
        .flat_map(|dir| reexport.iter().map(move |(p, b)| (format!("{dir}/{p}"), *b)))
        .collect();
    let ws_change_refs: Vec<(&str, &str)> = ws_change.iter().map(|(p, b)| (p.as_str(), *b)).collect();

    for schema in [1u8, 2u8] {
        // Leaving Rust out of `cycles.gate` warns on ordinary circles and warns on re-export circles.
        for gate in ["[cycles]\ngate = [\"python\"]\n", "[cycles]\ngate = []\n"] {
            let (code, doc) = run(schema, gate, &base, &ordinary, "json");
            let found = rules(&doc);
            assert_eq!(code, 0, "schema={schema} ordinary {gate}: {found:?}");
            assert!(!found.is_empty() && found.iter().all(|r| r == &("WARN".into(), "goodfence-cycle-report".into())), "{found:?}");

            let (code, doc) = run(schema, gate, &base, &reexport, "json");
            assert_eq!((code, rules(&doc)), (0, vec![("WARN".into(), "goodfence-cycle-reexport".into())]), "schema={schema} reexport {gate}");

            let (code, doc) = run(schema, gate, &base, &both, "json");
            let found = rules(&doc);
            assert_eq!(code, 0, "schema={schema} both ungated {gate}: {found:?}");
            assert!(!found.is_empty() && found.iter().all(|r| r == &("WARN".into(), "goodfence-cycle-report".into())), "{found:?}");
        }

        // Switching Rust off in `languages` silences both ordinary and re-export circles.
        for change in [&ordinary[..], &reexport[..]] {
            let (code, doc) = run(schema, "languages = [\"python\"]\n", &base, change, "json");
            assert_eq!((code, rules(&doc)), (0, vec![]), "schema={schema} languages=python");
        }

        // Rust switched on: re-export warns once in JSON and SARIF; direct closure stops without a second warning.
        let (code, doc) = run(schema, "", &base, &reexport, "json");
        assert_eq!((code, doc["ok"].as_bool(), doc["hard_fail"].as_u64(), doc["warn"].as_u64()), (0, Some(true), Some(0), Some(1)));
        assert_eq!(rules(&doc), vec![("WARN".into(), "goodfence-cycle-reexport".into())]);
        assert_eq!(doc["findings"][0]["actual"].as_str(), Some("src/a.rs, src/lib.rs"));

        let (code, sarif) = run(schema, "", &base, &reexport, "sarif");
        assert_eq!(code, 0, "schema={schema} sarif");
        assert_eq!(sarif["runs"][0]["invocations"][0]["executionSuccessful"].as_bool(), Some(true));
        assert_eq!(sarif["runs"][0]["tool"]["driver"]["rules"][0]["id"].as_str(), Some("goodfence-cycle-reexport"));
        assert_eq!(sarif["runs"][0]["tool"]["driver"]["rules"][0]["defaultConfiguration"]["level"].as_str(), Some("warning"));
        let results = sarif["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!((results[0]["ruleId"].as_str(), results[0]["level"].as_str()), (Some("goodfence-cycle-reexport"), Some("warning")));

        let (code, doc) = run(schema, "", &base, &both, "json");
        let found = rules(&doc);
        assert_eq!(code, 1, "schema={schema} direct closure: {found:?}");
        assert!(!found.is_empty() && found.iter().all(|r| r == &("HARD FAIL".into(), "goodfence-cycle-new".into())), "{found:?}");

        // An existing re-export circle on the target stays silent on unrelated edits.
        let old_base = [("Cargo.toml", demo.as_str()), reexport[0], reexport[1], reexport[2]];
        let (code, doc) = run(schema, "", &old_base, &[("src/b.rs", "pub fn g() { let _ = 1; }\n")], "json");
        assert_eq!((code, rules(&doc)), (0, vec![]), "schema={schema} old circle");

        // Two crates each report their own re-export circle once.
        let (code, doc) = run(schema, "", &ws_base, &ws_change_refs, "json");
        assert_eq!(code, 0, "schema={schema} two crates: {doc}");
        assert_eq!(rules(&doc), vec![("WARN".into(), "goodfence-cycle-reexport".into()); 2]);
        let actuals: Vec<_> = doc["findings"].as_array().unwrap().iter().filter_map(|f| f["actual"].as_str()).collect();
        assert_eq!(actuals, vec!["crates/one/src/a.rs, crates/one/src/lib.rs", "crates/two/src/a.rs, crates/two/src/lib.rs"]);
    }
}
