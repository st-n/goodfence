//! Which files a pack may hold, by their names alone. Names are bytes: Git does not promise UTF-8.

const DENIED_NAMES: [&[u8]; 7] = [b".env", b".npmrc", b".pypirc", b".netrc", b"_netrc", b".pgpass", b".git-credentials"];
const DENIED_STARTS: [&[u8]; 5] = [b".env.", b"id_rsa", b"id_ed25519", b"id_ecdsa", b"id_dsa"];
const DENIED_ENDS: [&[u8]; 11] = [
    b".env", b".pem", b".key", b".p12", b".pfx", b".kdbx", b".tfvars", b".tfstate", b".ppk", b".jks", b".keystore",
];
const DENIED_PARTS: [&[u8]; 2] = [b".tfvars.", b".tfstate."];
const DENIED_TAILS: [&[u8]; 4] = [b"/.aws/credentials", b"/.kube/config", b"/.docker/config.json", b"/.dockercfg"];
const ENV_TEMPLATES: [&[u8]; 4] = [b".env.example", b".env.sample", b".env.template", b".env.schema"];
const DATA_SUFFIXES: [&str; 10] = [".yaml", ".yml", ".json", ".toml", ".ini", ".cfg", ".conf", ".properties", ".txt", ".env"];
/// Endings of files that some program runs or obeys, besides those that `language` knows.
const CODE_SUFFIXES: &str = " .sh .bash .zsh .ksh .csh .fish .ps1 .psm1 .psd1 .bat .cmd .vbs .wsf .pyw .pyi .pyx .rb .pl .pm .php \
    .lua .tcl .r .jl .go .java .scala .groovy .gradle .clj .ex .exs .erl .hs .ml .fs .vb .dart .zig .nim .m .mm .asm .s .sql .awk .sed \
    .wgsl .hlsl .glsl .gdshader .gd .vert .frag .comp .vue .svelte .html .htm .svg .xml .css .json .yml .yaml .ini .cfg .conf .mk .make \
    .cmake .ninja .nix .tf .hcl .bzl .bazel .csproj .props .targets .service .desktop .dockerfile .j2 .tmpl .in .am .ac \
    .lock .mak .properties ";
/// Endings of pictures, sounds, films, fonts and pages. No program obeys such a file, also not `build.png` or `.a.png`.
const SHOWN_SUFFIXES: &str = " .png .jpg .jpeg .gif .webp .bmp .ico .icns .tif .tiff .avif .heic .pdf .woff .woff2 .ttf .otf .eot \
    .mp3 .wav .ogg .flac .mp4 .mov .webm ";
/// Names without an ending, or with a free one as in `Dockerfile.dev`.
const CODE_NAMES: &str = " makefile gnumakefile dockerfile containerfile jenkinsfile rakefile gemfile vagrantfile justfile procfile \
    brewfile pipfile requirements build workspace configure cmakelists codeowners ";
/// Settings whose name begins with a dot, up to the next one: the whole name, how it begins, how it ends.
const DOT_NAMES: &str = " login logout flake8 clang-tidy clangd mailmap yamllint rspec htaccess htpasswd pgpass emacs xsession ";
const DOT_STARTS: [&str; 4] = ["git", "bash", "zsh", "env"];
const DOT_ENDS: [&str; 8] = ["rc", "ignore", "config", "version", "versions", "format", "profile", "init"];

fn name(path: &[u8]) -> &[u8] {
    path.rsplit(|&b| b == b'/').next().unwrap_or(path)
}

fn contains(text: &[u8], part: &[u8]) -> bool {
    memchr::memmem::find(text, part).is_some()
}

/// The ending of the file name in small letters, with its dot. Dots in front of a name begin no ending.
fn suffix(path: &[u8]) -> String {
    let name = name(path);
    let start = name.iter().take_while(|&&b| b == b'.').count();
    let dot = name[start..].iter().rposition(|&b| b == b'.');
    dot.map_or(String::new(), |at| String::from_utf8_lossy(&name[start + at..]).to_lowercase())
}

/// The language whose names a file can use. `None`: no program text.
pub fn language(path: &[u8]) -> Option<&'static str> {
    Some(match suffix(path).as_str() {
        ".rs" | ".toml" => "rust",
        ".py" => "python",
        ".c" | ".h" | ".cc" | ".hh" | ".cpp" | ".hpp" | ".cxx" => "cpp",
        ".cs" => "csharp",
        ".js" | ".jsx" | ".mjs" | ".cjs" | ".ts" | ".tsx" | ".mts" | ".cts" => "jsts",
        ".kt" | ".kts" => "kotlin",
        ".swift" => "swift",
        _ => return None,
    })
}

/// Whether the name says that some program runs or obeys the file. Such a file is never taken for a picture.
pub fn is_code(path: &[u8]) -> bool {
    // `.bashrc`, `.gitattributes`: settings.
    is_code_by_name(path) || !listed(SHOWN_SUFFIXES, &suffix(path)) && name(path).starts_with(b".")
}

/// The same for a file that is no text. A dot alone makes no settings of it: `.DS_Store` and `.data.bin` are data.
pub(crate) fn is_code_in_bytes(path: &[u8]) -> bool {
    let name = String::from_utf8_lossy(name(path)).to_lowercase();
    let word = name.trim_start_matches('.').split('.').next().unwrap_or_default();
    let is_setting = listed(DOT_NAMES, word) || DOT_STARTS.iter().any(|start| word.starts_with(start)) || DOT_ENDS.iter().any(|end| word.ends_with(end));
    is_code_by_name(path) || name.starts_with('.') && is_setting && is_code(path)
}

fn listed(list: &str, word: &str) -> bool {
    !word.is_empty() && list.split(' ').any(|item| item == word)
}

fn is_code_by_name(path: &[u8]) -> bool {
    let name = String::from_utf8_lossy(name(path)).to_lowercase();
    let is_shown = listed(SHOWN_SUFFIXES, &suffix(path));
    language(path).is_some()
        || listed(CODE_SUFFIXES, &suffix(path))
        || name == "go.mod"
        || !is_shown && listed(CODE_NAMES, name.split('.').next().unwrap_or_default())
        || path.split(|&b| b == b'/').any(|folder| folder == b".husky" || folder == b".githooks")
}

pub(crate) fn named_by_finder(path: &[u8]) -> bool {
    name(path) == b".DS_Store" || name(path).starts_with(b"._")
}

/// Whether macOS wrote the file: where the Finder keeps its windows, or what it knows of the file `name` as `._name`. The
/// name alone says nothing: a script can have it.
pub(crate) fn by_finder(path: &[u8], start: &[u8]) -> bool {
    let name = name(path);
    name == b".DS_Store" && start.starts_with(b"\0\0\0\x01Bud1") || name.starts_with(b"._") && start.starts_with(b"\0\x05\x16\x07\0\x02\0\0")
}

/// How the word ends about a new lone return in a file of the desktop.
pub(crate) const BY_FINDER: &str = "the Finder of macOS writes this file, so it blocks nothing";

fn sounds_secret(name: &[u8]) -> bool {
    contains(name, b"secret") || contains(name, b"credential")
}

/// A file that holds logins by custom. One of these in a change stops the pack.
pub fn denied(path: &[u8]) -> bool {
    let path = path.to_ascii_lowercase();
    if DENIED_TAILS.iter().any(|tail| path.ends_with(tail) || path == tail[1..]) {
        return true;
    }
    let name = name(&path);
    let by_name = DENIED_NAMES.contains(&name)
        || DENIED_STARTS.iter().any(|start| name.starts_with(start))
        || DENIED_ENDS.iter().any(|end| name.ends_with(end))
        || DENIED_PARTS.iter().any(|part| contains(name, part));
    by_name && !ENV_TEMPLATES.contains(&name) || sounds_secret(name) && DATA_SUFFIXES.contains(&suffix(name).as_str())
}

/// Whether an unchanged file stays out although a changed name occurs in it.
pub fn private(path: &[u8]) -> bool {
    denied(path) || path.to_ascii_lowercase().split(|&b| b == b'/').any(sounds_secret)
}

/// Whether one changed path is a folder of another: a file was replaced by a folder of its name, or the other way.
pub fn overlap(paths: &std::collections::BTreeSet<&[u8]>) -> bool {
    paths.iter().any(|path| path.iter().enumerate().any(|(at, &b)| b == b'/' && paths.contains(&path[..at])))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_tells_what_some_program_runs() {
        for path in ["a.py", "a/run.sh", "A.PS1", "a.Yml", "x/makefile", "Dockerfile.dev", "CMakeLists.txt", ".bashrc", ".husky/_/run", "a.svg", "go.mod", ".png", ".husky/a.png", "build.zip", "._run"] {
            assert!(is_code(path.as_bytes()), "{path}");
        }
        for path in ["logo.png", "a.bin", "sh", "data", "makefiles/a", "a.sh/logo.png", "notes.txt", "a. ", "b.", "build.PNG", ".a.png", "._a.png", "requirements.pdf", "a.mod"] {
            assert!(!is_code(path.as_bytes()), "{path}");
        }
    }

    #[test]
    fn files_that_hold_logins_are_denied_in_any_case_and_folder() {
        for path in [
            ".env", "a/.ENV.local", "prod.env", "a/b/server.PEM", "x.tfvars.json", "x.tfstate.backup", "id_rsa.pub",
            ".aws/credentials", "home/.kube/config", "app/secrets.yaml", "my-credential.txt", "deploy.key",
        ] {
            assert!(denied(path.as_bytes()), "{path}");
        }
        for path in [".env.example", "a/.env.schema", "src/secret.rs", "env", "keys.md", "kube/config", "secret/a.yaml"] {
            assert!(!denied(path.as_bytes()), "{path}");
        }
        assert!(private(b"secret/a.rs") && private(b"src/Credentials.rs") && !private(b"src/a.rs"));
    }

    #[test]
    fn endings_follow_the_last_dot_but_not_a_leading_one() {
        assert_eq!([language(b"a/b.RS"), language(b".py"), language(b"..py"), language(b"a.py/b"), language(b"x.d.ts")],
            [Some("rust"), None, None, None, Some("jsts")]);
    }

    #[test]
    fn a_file_in_the_place_of_a_folder_overlaps() {
        let set = |paths: &[&'static str]| paths.iter().map(|p| p.as_bytes()).collect();
        assert!(overlap(&set(&["a", "a.b", "a/c"])));
        assert!(!overlap(&set(&["a.b", "a/c", "ab"])));
    }
}
