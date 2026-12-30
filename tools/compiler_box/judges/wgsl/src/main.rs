//! Prints one JSON object per line: which WGSL file uses which, as naga_oil reads the imports, and each file that
//! naga_oil or naga refuses. Arguments: folders below the working folder. A module without `#define_import_path` is
//! known by its quoted path from the folder given, as in `#import "shaders/a.wgsl"::f`.
//! naga_oil drops an import whose names are never used; such an import is not printed.
use naga_oil::compose::{
    ComposableModuleDescriptor, Composer, NagaModuleDescriptor, get_preprocessor_data,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::{env, fs, io};

struct Source {
    path: String,
    name: String,
    is_module: bool,
    text: String,
    imports: BTreeSet<String>,
}

fn collect(folder: &Path, found: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            collect(&entry.path(), found)?;
        } else if entry.path().extension().is_some_and(|e| e == "wgsl") {
            found.push(entry.path());
        }
    }
    Ok(())
}

fn read(root: &Path) -> io::Result<Vec<Source>> {
    let mut paths = Vec::new();
    collect(root, &mut paths)?;
    paths.sort();
    let mut sources = Vec::new();
    for path in paths {
        let text = fs::read_to_string(&path)?;
        let (name, imports, _) = get_preprocessor_data(&text);
        let below = path.strip_prefix(root).unwrap_or(&path).display().to_string();
        sources.push(Source {
            path: path.display().to_string(),
            is_module: name.is_some(),
            name: name.unwrap_or_else(|| format!("\"{below}\"")),
            text,
            imports: imports.into_iter().map(|i| i.import).collect(),
        });
    }
    Ok(sources)
}

/// Adds every module whose imports are there already, until nothing moves. Returns why the others do not go in.
fn compose(sources: &[Source]) -> BTreeMap<&str, String> {
    let mut composer = Composer::default();
    let imported: BTreeSet<&String> = sources.iter().flat_map(|s| &s.imports).collect();
    let mut waiting: Vec<&Source> =
        sources.iter().filter(|s| s.is_module || imported.contains(&s.name)).collect();
    let mut errors = BTreeMap::new();
    loop {
        let before = waiting.len();
        waiting.retain(|source| {
            let added = composer.add_composable_module(ComposableModuleDescriptor {
                source: &source.text,
                file_path: &source.path,
                as_name: Some(source.name.clone()),
                ..Default::default()
            });
            match added {
                Ok(_) => errors.remove(source.path.as_str()),
                Err(why) => errors.insert(source.path.as_str(), why.inner.to_string()),
            };
            errors.contains_key(source.path.as_str())
        });
        if waiting.len() == before {
            break;
        }
    }
    for source in sources.iter().filter(|s| !s.is_module && !imported.contains(&s.name)) {
        let made = composer.make_naga_module(NagaModuleDescriptor {
            source: &source.text,
            file_path: &source.path,
            ..Default::default()
        });
        if let Err(why) = made {
            errors.insert(&source.path, why.inner.to_string());
        }
    }
    errors
}

fn main() -> io::Result<()> {
    let folders: Vec<String> = env::args().skip(1).collect();
    if folders.is_empty() {
        return Err(io::Error::other("no folder given"));
    }
    for folder in folders {
        let sources = read(Path::new(&folder))?;
        if sources.is_empty() {
            return Err(io::Error::other(format!("{folder}: no WGSL file")));
        }
        for source in &sources {
            for import in &source.imports {
                let to: Vec<&str> =
                    sources.iter().filter(|s| s.name == *import).map(|s| s.path.as_str()).collect();
                println!("{{\"from\":{:?},\"module\":{import:?},\"to\":{to:?}}}", source.path);
            }
        }
        for (path, why) in compose(&sources) {
            println!("{{\"from\":{path:?},\"error\":{why:?}}}");
        }
    }
    Ok(())
}
