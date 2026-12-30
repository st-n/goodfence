//! `goodfence upgrade`: an offline install advisor. It prints exact commands and runs nothing.
//!
//! It spawns no process and opens no socket. Detection reads the *unresolved* executable path first, because
//! resolving symlinks would hide Homebrew, Scoop and WinGet shims behind the file they point at. The text is
//! the Python engine's text line for line (`src/goodfence/upgrade.py`), with pip added; `{v}` is the installed version.

use std::path::{Path, PathBuf};

pub const SIGNER: &str = "st-n/goodfence/.github/workflows/release.yml";
const HEAD: &str = "goodfence upgrade: installed {v} via {m}";
const RUN: &str = "Run:";
const SKILLS: [&str; 2] = ["Then refresh the agent skill:", "  goodfence skills install"];
const FOOT: &str = "This command downloaded, executed and replaced nothing.";
const STANDALONE: [&str; 4] = [
    "Needs gh >= 2.102: gh 2.68 added `--source-ref` and 2.102 fixed GHSA-4mq3-hpgx-9cx8 ref verification.",
    "The release you download must be strictly newer than the installed {v}; replace the binary only after verification succeeds.",
    "  gh release download v<new-version> --repo st-n/goodfence --dir <new-empty-directory>",
    "  gh attestation verify <file> --repo st-n/goodfence --signer-workflow st-n/goodfence/.github/workflows/release.yml --source-ref refs/tags/v<new-version>",
];
const WORKTREE: &str = "goodfence upgrade: this goodfence runs from inside a Git worktree (a development checkout); update it with git, not `upgrade`.";
const UNKNOWN: [&str; 2] = [
    "goodfence upgrade: cannot tell how this goodfence was installed (unknown install); not guessing.",
    "Reinstall with one of: uv tool install goodfence | pipx install goodfence | brew install st-n/tap/goodfence | winget install --id st-n.goodfence | scoop install goodfence",
];
const USAGE: &str = "usage: goodfence upgrade\nPrints the exact upgrade commands for this installation. Offline: runs nothing.";

/// `(label, command)`; the label is also the method name printed on the first line.
const COMMANDS: [(&str, &str); 7] = [
    ("uv", "uv tool upgrade goodfence"),
    ("pipx", "pipx upgrade goodfence"),
    ("Homebrew", "brew upgrade st-n/tap/goodfence"),
    ("WinGet", "winget upgrade --id st-n.goodfence"),
    ("Scoop", "scoop update goodfence"),
    ("pip", "pip install --upgrade goodfence"),
    ("uv pip", "uv pip install --upgrade goodfence"),
];

#[derive(Debug, PartialEq, Eq)]
pub struct Advice {
    pub code: i32,
    pub out: Vec<String>,
    pub err: Vec<String>,
}

fn parts(path: &str) -> Vec<String> {
    path.split(['/', '\\']).filter(|p| !p.is_empty()).map(str::to_lowercase).collect()
}

fn has(parts: &[String], seq: &[&str]) -> bool {
    parts.windows(seq.len()).any(|w| w.iter().zip(seq).all(|(a, b)| a == b))
}

fn method_of(path: &str) -> Option<&'static str> {
    let p = parts(path);
    if has(&p, &["uv", "tools", "goodfence"]) {
        Some("uv")
    } else if has(&p, &["pipx", "venvs", "goodfence"]) {
        Some("pipx")
    } else if has(&p, &["scoop", "apps", "goodfence"]) || has(&p, &["scoop", "shims"]) {
        Some("Scoop")
    } else if has(&p, &["winget", "packages"]) || has(&p, &["winget", "links"]) {
        Some("WinGet")
    } else if has(&p, &["cellar", "goodfence"]) || p.iter().any(|c| matches!(c.as_str(), "homebrew" | ".linuxbrew" | "linuxbrew")) {
        Some("Homebrew")
    } else {
        None
    }
}

/// First manager found; `paths` is ordered strongest signal first.
pub fn detect(paths: &[String]) -> Option<&'static str> {
    paths.iter().find_map(|p| method_of(p))
}

/// The folder above `bin` or `Scripts`: an environment for Python packages, or the user's own folder for them.
fn roots(paths: &[String]) -> impl Iterator<Item = &Path> {
    paths.iter().filter_map(|p| Path::new(p).ancestors().nth(2))
}

/// Who installed the program there. uv and pipx may keep their environments in a folder of any name, and one for pip
/// often lies inside a Git worktree.
fn environment(paths: &[String], version: &str) -> Option<&'static str> {
    let marks = [("uv-receipt.toml", "uv"), ("pipx_metadata.json", "pipx")];
    let marked = marks.into_iter().find(|(file, _)| roots(paths).any(|root| root.join(file).is_file()));
    marked.map(|(_, method)| method).or_else(|| roots(paths).find_map(|root| installer(root, version)))
}

/// pip and uv leave their name beside each package. Only the entry for this very version counts: another one belongs to
/// a program that somebody replaced by hand.
fn installer(root: &Path, version: &str) -> Option<&'static str> {
    let libs = ["lib", "lib64"].into_iter().filter_map(|lib| std::fs::read_dir(root.join(lib)).ok());
    let pythons = libs.flatten().flatten().map(|entry| entry.path());
    let name = pythons.chain([root.join("Lib"), root.to_path_buf()]).find_map(|python| {
        ["site-packages", "dist-packages"].iter().find_map(|packages| {
            std::fs::read_to_string(python.join(packages).join(format!("goodfence-{version}.dist-info/INSTALLER"))).ok()
        })
    })?;
    [("pip", "pip"), ("uv", "uv pip")].into_iter().find(|(tool, _)| *tool == name.trim()).map(|(_, method)| method)
}

/// True when the path, as given or fully resolved so a symlink cannot hide a checkout, has a `.git` ancestor.
pub fn in_worktree(paths: &[String]) -> bool {
    paths.iter().any(|raw| {
        let given = PathBuf::from(raw);
        let resolved = std::fs::canonicalize(&given).ok();
        [Some(given), resolved].into_iter().flatten().any(|cand| {
            cand.ancestors().any(|a: &Path| a.join(".git").symlink_metadata().is_ok())
        })
    })
}

pub fn advise(paths: &[String], version: &str) -> Advice {
    if paths.is_empty() {
        return unknown();
    }
    let Some(method) = detect(paths).or_else(|| environment(paths, version)) else {
        if roots(paths).any(|root| root.join("pyvenv.cfg").is_file()) {
            return unknown();
        }
        if in_worktree(paths) {
            return Advice { code: 2, out: vec![], err: vec![WORKTREE.to_string()] };
        }
        // Native binaries ship only through release archives and the managers above, so the rest is standalone.
        return render("standalone binary", STANDALONE.iter().map(|s| (*s).to_string()).collect(), version);
    };
    let cmd = COMMANDS.iter().find(|(label, _)| *label == method).map_or("", |(_, c)| *c);
    render(method, vec![RUN.to_string(), format!("  {cmd}")], version)
}

fn render(method: &str, body: Vec<String>, version: &str) -> Advice {
    let mut out = vec![HEAD.replace("{v}", version).replace("{m}", method)];
    out.extend(body.iter().map(|s| s.replace("{v}", version)));
    out.extend(SKILLS.iter().chain([&FOOT]).map(|s| (*s).to_string()));
    Advice { code: 0, out, err: vec![] }
}

pub fn unknown() -> Advice {
    Advice { code: 2, out: vec![], err: UNKNOWN.iter().map(|s| (*s).to_string()).collect() }
}

pub fn run(args: &[String], version: &str) -> i32 {
    if matches!(args, [a] if a == "-h" || a == "--help") {
        return crate::check::render::help(USAGE);
    }
    if !args.is_empty() {
        eprintln!("goodfence upgrade: takes no arguments");
        return 2;
    }
    let mut paths: Vec<PathBuf> = Vec::new();
    if let Some(arg0) = std::env::args_os().next().map(PathBuf::from) {
        // `argv[0]` is often a bare name found on PATH; anchor a relative one without resolving symlinks.
        let anchored = match std::env::current_dir() {
            Ok(cwd) if !arg0.is_absolute() && arg0.components().count() > 1 => cwd.join(&arg0),
            _ => arg0,
        };
        paths.push(anchored);
    }
    if let Ok(exe) = std::env::current_exe() {
        paths.push(exe);
    }
    let paths: Vec<String> = paths.iter().filter_map(|p| p.to_str().map(String::from)).collect();
    let advice = advise(&paths, version);
    let text: String = advice.out.iter().map(|l| format!("{l}\n")).collect();
    advice.err.iter().for_each(|l| eprintln!("{l}"));
    if text.is_empty() {
        advice.code
    } else {
        crate::check::render::print_or("upgrade", text.as_bytes(), advice.code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Vec<String> {
        vec![s.to_string()]
    }

    #[test]
    fn managers_are_detected_from_unresolved_paths() {
        for (path, want) in [
            ("/home/u/.local/share/uv/tools/goodfence/bin/goodfence", "uv"),
            ("C:\\Users\\u\\AppData\\Roaming\\uv\\tools\\goodfence\\Scripts\\goodfence.exe", "uv"),
            ("/home/u/.local/pipx/venvs/goodfence/bin/python", "pipx"),
            ("/opt/homebrew/bin/goodfence", "Homebrew"),
            ("/usr/local/Cellar/goodfence/0.13.0/libexec/bin/goodfence", "Homebrew"),
            ("/home/linuxbrew/.linuxbrew/bin/goodfence", "Homebrew"),
            ("C:\\Users\\u\\AppData\\Local\\Microsoft\\WinGet\\Links\\goodfence.exe", "WinGet"),
            ("C:\\Users\\u\\AppData\\Local\\Microsoft\\WinGet\\Packages\\st-n.goodfence_x\\goodfence.exe", "WinGet"),
            ("C:\\Users\\u\\scoop\\apps\\goodfence\\current\\goodfence.exe", "Scoop"),
            ("C:\\Users\\u\\scoop\\shims\\goodfence.exe", "Scoop"),
        ] {
            assert_eq!(detect(&p(path)), Some(want), "{path}");
        }
        assert_eq!(detect(&p("/usr/local/bin/goodfence")), None);
        assert_eq!(detect(&p("/home/u/uv/tools/other/bin/goodfence")), None);
    }

    #[test]
    fn strongest_signal_wins() {
        let paths = vec!["/home/u/.local/share/uv/tools/goodfence".to_string(), "/opt/homebrew/bin/goodfence".to_string()];
        assert_eq!(detect(&paths), Some("uv"));
    }

    #[test]
    fn managed_installs_print_one_command_then_skills() {
        let a = advise(&p("/home/u/.local/share/uv/tools/goodfence/bin/goodfence"), "0.13.0");
        assert_eq!(a.code, 0);
        assert_eq!(a.out, [
            "goodfence upgrade: installed 0.13.0 via uv",
            "Run:",
            "  uv tool upgrade goodfence",
            "Then refresh the agent skill:",
            "  goodfence skills install",
            "This command downloaded, executed and replaced nothing.",
        ]);
        assert!(a.err.is_empty());
        for (label, cmd) in COMMANDS {
            assert!(!cmd.is_empty() && !label.is_empty());
        }
    }

    #[test]
    fn standalone_states_gh_floor_and_attestation_pins() {
        let dir = std::env::temp_dir().join(format!("gf-upgrade-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = advise(&p(dir.join("goodfence").to_str().unwrap()), "0.13.0");
        std::fs::remove_dir_all(&dir).unwrap();
        let text = a.out.join("\n");
        assert_eq!(a.code, 0);
        assert!(text.contains("via standalone binary"));
        assert!(text.contains("gh >= 2.102") && text.contains("GHSA-4mq3-hpgx-9cx8") && text.contains("strictly newer than the installed 0.13.0"));
        assert!(!text.contains("2.49") && !text.contains("2.46") && !text.contains("gh >= 2.68"), "gh 2.68..2.101 had GHSA-4mq3-hpgx-9cx8");
        assert!(text.contains(&format!("--repo st-n/goodfence --signer-workflow {SIGNER} --source-ref refs/tags/v<new-version>")));
        assert!(text.ends_with("replaced nothing."));
    }

    #[test]
    fn a_virtual_environment_names_who_made_it_also_inside_a_worktree() {
        let repo = std::env::temp_dir().join(format!("gf-upgrade-env-{}", std::process::id()));
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(repo.join(".venv/bin")).unwrap();
        let program = p(repo.join(".venv/bin/goodfence").to_str().unwrap());
        let mut said = vec![advise(&program, "0.13.0")];
        let info = "lib/python3.12/site-packages/goodfence-0.13.0.dist-info";
        std::fs::create_dir_all(repo.join(".venv").join(info)).unwrap();
        let installer = format!("{info}/INSTALLER");
        for (file, text) in [("pyvenv.cfg", ""), (&installer, "pip\n"), (&installer, "uv"), (&installer, "other"),
                             ("pipx_metadata.json", ""), ("uv-receipt.toml", "")] {
            std::fs::write(repo.join(".venv").join(file), text).unwrap();
            said.push(advise(&program, "0.13.0"));
        }
        std::fs::remove_dir_all(&repo).unwrap();
        assert_eq!((said[0].code, &said[0].err), (2, &vec![WORKTREE.to_string()]));
        let commands: Vec<&str> = said[1..].iter().map(|a| a.out.get(2).map_or("unknown", |line| line.trim())).collect();
        assert_eq!(commands, ["unknown", "pip install --upgrade goodfence", "uv pip install --upgrade goodfence", "unknown",
                              "pipx upgrade goodfence", "uv tool upgrade goodfence"]);
    }

    #[test]
    fn pip_in_the_folder_of_the_user_is_named_only_for_the_version_that_it_installed() {
        let home = std::env::temp_dir().join(format!("gf-upgrade-user-{}", std::process::id()));
        for (packages, program) in [(".local/lib/python3.14/site-packages", ".local/bin/goodfence"),
                                    ("usr/local/lib64/python3.12/site-packages", "usr/local/bin/goodfence"),
                                    ("Python312/site-packages", "Python312/Scripts/goodfence.exe")] {
            let info = home.join(packages).join("goodfence-0.13.0.dist-info");
            std::fs::create_dir_all(&info).unwrap();
            std::fs::write(info.join("INSTALLER"), "pip\n").unwrap();
            let program = p(home.join(program).to_str().unwrap());
            assert!(advise(&program, "0.13.0").out[0].ends_with("via pip"));
            assert!(advise(&program, "0.14.0").out[0].ends_with("via standalone binary"), "replaced by hand");
        }
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn unknown_and_worktree_refuse_with_exit_two() {
        let repo = std::env::temp_dir().join(format!("gf-upgrade-wt-{}", std::process::id()));
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(repo.join("target/release")).unwrap();
        let a = advise(&p(repo.join("target/release/goodfence").to_str().unwrap()), "0.13.0");
        std::fs::remove_dir_all(&repo).unwrap();
        assert_eq!((a.code, a.out.len()), (2, 0));
        assert_eq!(a.err, [WORKTREE]);
        let u = unknown();
        assert_eq!(u.code, 2);
        assert!(u.err[1].contains("winget install --id st-n.goodfence"));
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_into_a_worktree_cannot_hide_it() {
        let base = std::env::temp_dir().join(format!("gf-upgrade-ln-{}", std::process::id()));
        std::fs::create_dir_all(base.join("repo/.git")).unwrap();
        std::fs::create_dir_all(base.join("repo/bin")).unwrap();
        std::fs::write(base.join("repo/bin/goodfence"), b"").unwrap();
        std::fs::create_dir_all(base.join("plain")).unwrap();
        std::os::unix::fs::symlink(base.join("repo/bin/goodfence"), base.join("plain/goodfence")).unwrap();
        let a = advise(&p(base.join("plain/goodfence").to_str().unwrap()), "0.13.0");
        std::fs::remove_dir_all(&base).unwrap();
        assert_eq!((a.code, a.err), (2, vec![WORKTREE.to_string()]));
    }

    #[test]
    fn upgrade_source_has_no_process_or_network_surface() {
        let src = include_str!("upgrade.rs");
        let body = src.split("#[cfg(test)]").next().unwrap();
        for banned in ["std::process", "Command::", "std::net", "TcpStream", "UdpSocket", "reqwest", "ureq", "hyper", "open::"] {
            assert!(!body.contains(banned), "banned surface {banned}");
        }
    }
}
