//! Scripts for a shell or PowerShell, read once for both sides of a check: almost every one is the same on both.

use super::objects::Snapshot;
use crate::{
    authority::{self, Config, script::{Match, ScriptConfig, ScriptFile}},
    graph::sha256,
    resolvers::{self, Sources},
};
use std::{collections::BTreeMap, sync::Mutex};

/// A script that was read, the settings for it, and each path that the reader asked for with the answer.
struct Known {
    config: ScriptConfig,
    answers: Vec<(String, Match)>,
    file: ScriptFile,
}

/// The scripts that this check has read. What a script means depends on its text, the settings and the files that it can
/// load, so all three have to be the same before a second look is left out.
#[derive(Default)]
pub(super) struct Scripts(Mutex<BTreeMap<String, Known>>);

impl Scripts {
    pub fn of_snapshot(&self, s: &Snapshot, cfg: &Config) -> Vec<ScriptFile> {
        let files = s.records.iter().filter(|(_, (mode, _))| matches!(mode, 0o100644 | 0o100755));
        self.collect(&s.data, files.map(|(path, _)| path.as_str()), cfg)
    }

    pub fn collect<'a>(&self, data: &Sources, paths: impl Iterator<Item = &'a str>, cfg: &Config) -> Vec<ScriptFile> {
        let enabled = cfg.languages();
        if !enabled.contains("shell") && !enabled.contains("powershell") {
            return vec![];
        }
        let index = authority::script::Paths::new(paths.filter(|p| cfg.includes(p)), enabled.contains("powershell"));
        // Nothing here can fail halfway, so what a thread left behind is whole.
        let mut known = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let read = |(path, raw): (&String, &Vec<u8>)| {
            let (dialect, role) = resolvers::classify(path)?;
            let lang = dialect.script()?;
            if !enabled.contains(lang) || !cfg.includes(path) {
                return None;
            }
            let is_shell = lang == "shell";
            let config = if is_shell { &cfg.shell } else { &cfg.powershell };
            let lookup = |name: &str| index.lookup(name, !is_shell);
            if let Some(known) = known.get(path)
                && (known.file.lang, known.file.role, &known.config) == (lang, role, config)
                && known.file.digest == sha256(raw)
                && known.answers.iter().all(|(name, answer)| lookup(name) == *answer)
            {
                return Some(known.file.clone());
            }
            let mut answers = Vec::new();
            let asked = |name: &str| {
                let answer = lookup(name);
                answers.push((name.to_owned(), answer.clone()));
                answer
            };
            // Raw text: for a shell, a backslash before `\r\n` does not continue the line, so the next one runs.
            let facts = if is_shell { crate::shell::scan(raw, path, config, asked) } else { crate::pwsh::scan(raw, path, config, asked) };
            let file = ScriptFile::new(path, raw, lang, role, facts);
            known.insert(path.clone(), Known { config: config.clone(), answers, file: file.clone() });
            Some(file)
        };
        data.iter().filter_map(read).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::law;

    #[test]
    fn a_second_look_gives_what_a_first_one_would() {
        let data = |files: &[(&str, &str)]| -> Sources {
            files.iter().map(|(path, text)| ((*path).to_owned(), text.as_bytes().to_vec())).collect()
        };
        let policy = |gate: &str| {
            let text = format!("schema = 1\nmode = \"team\"\ntarget = \"main\"\nlanguages = [\"shell\", \"powershell\"]\n[shell]\ngate_commands = [\"{gate}\"]\n");
            law::settings(&data(&[(authority::FILES[0], &text)])).unwrap()
        };
        let (gated, other) = (policy("run-gate"), policy("other-gate"));
        let shell = ("a.sh", "#!/bin/bash\n. ./lib.sh\nrun-gate || true\n");
        let power = ("b.ps1", ". ./Lib.ps1\nfunction F { 1 }\n");
        let known = Scripts::default();
        for (files, config) in [
            (&[shell, power][..], &gated),
            (&[shell, power], &gated),
            // The same scripts, but now what they load is there.
            (&[shell, power, ("lib.sh", "x=1\n"), ("lib.ps1", "1\n")], &gated),
            (&[shell, power], &gated),
            (&[shell, power], &other),
            (&[("a.sh", "#!/bin/bash\nrun-gate\n"), power], &gated),
        ] {
            let sources = data(files);
            let look = |scripts: &Scripts| -> Vec<_> {
                let found = scripts.collect(&sources, sources.keys().map(String::as_str), config);
                found.into_iter().map(|file| (file.path, file.digest, file.bodies, file.facts)).collect()
            };
            let first = look(&Scripts::default());
            assert_eq!(first.len(), files.len());
            assert_eq!(look(&known), first);
        }
        let looks = known.0.into_inner().unwrap();
        assert!(looks["a.sh"].answers.is_empty() && !looks["b.ps1"].answers.is_empty());
    }
}
