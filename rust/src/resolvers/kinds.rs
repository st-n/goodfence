//! What a file is by its name alone.
use super::layout::{in_any_test_folder, split, stem};
use crate::facts_types::{FileRole, LangDialect as D, snapshot::LangDialect as Input};

pub fn classify(p: &str) -> Option<(Input, FileRole)> {
    let dialect = match p.rsplit_once('.')?.1.to_ascii_lowercase().as_str() {
        "sh" | "bash" => Input::Shell,
        "ps1" | "psm1" => Input::PowerShell,
        "psd1" => return Some((Input::PowerShell, FileRole::Manifest)),
        _ => return classify_source(p).map(|(d, r)| (d.into(), r)),
    };
    let (dir, name) = split(p);
    let test = common_test_path(dir, stem(name), "");
    Some((dialect, if test { FileRole::Test } else { FileRole::Production }))
}

/// Whether the scan or a rule for shaders reads a file with this name.
pub(crate) fn is_checked(path: &str) -> bool {
    let is_shader = |ending: &str| {
        matches!(
            ending,
            "uproject" | "uplugin" | "hlsl" | "hlsli" | "ush" | "usf" | "fxh" | "cginc" | "compute" | "gdshader" | "gdshaderinc"
        )
    };
    classify(path).is_some() || path.rsplit_once('.').is_some_and(|(_, ending)| is_shader(&ending.to_ascii_lowercase()))
}

pub fn classify_source(p: &str) -> Option<(D, FileRole)> {
    let (dir, name) = split(p);
    if name == "Cargo.toml" {
        return Some((D::Rust, FileRole::Manifest));
    }
    let ext = name.rsplit_once('.')?.1;
    let dialect = match ext.to_ascii_lowercase().as_str() {
        "py" => D::Python2,
        "rs" => D::Rust,
        "wgsl" | "wesl" => D::Wgsl,
        "hlsl" | "hlsli" | "ush" | "usf" | "fxh" | "cginc" | "compute" => D::Hlsl,
        "gdshader" | "gdshaderinc" => D::Gdshader,
        "c" if ext == "c" => D::C,
        "c" | "cc" | "cpp" | "cxx" | "h" | "hh" | "hpp" => D::Cpp,
        "cs" => D::CSharp,
        "swift" => D::Swift,
        "kt" | "kts" => D::Kotlin,
        "tsx" => D::Tsx,
        "ts" | "mts" | "cts" => D::TypeScript,
        "jsx" => D::Jsx,
        "js" | "cjs" | "mjs" => D::JavaScript,
        _ => return None,
    };
    let s = stem(name);
    let test = match dialect {
        D::Python2 => {
            dir.split('/').any(|d| matches!(d, "test" | "tests"))
                || s == "conftest"
                || s.starts_with("test_")
                || s.ends_with("_test")
        }
        // A library may stand in any folder and have any name. `settle_roles` asks Cargo and the module tree.
        D::Rust => false,
        _ => common_test_path(dir, s, &ext.to_ascii_lowercase()),
    };
    Some((dialect, if test { FileRole::Test } else { FileRole::Production }))
}

/// Whether the place or the name of a file is that of a test in most languages.
fn common_test_path(dir: &str, s: &str, ext: &str) -> bool {
            let lower = s.to_ascii_lowercase();
            in_any_test_folder(dir) || lower.starts_with("test_")
                || ["_test", "_tests", ".test", ".spec"]
                    .iter()
                    .any(|x| lower.ends_with(x))
                || matches!(ext, "cs" | "kt" | "swift" | "cpp" | "cc")
                    && (s.ends_with("Test") || s.ends_with("Tests"))
                || matches!(ext, "js" | "jsx" | "cjs" | "mjs" | "ts" | "tsx" | "cts" | "mts") && s == "setupTests"
}
