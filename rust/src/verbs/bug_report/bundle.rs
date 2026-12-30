//! The report about a wrong finding or a crash. Every field comes from a closed set.
use crate::{
    check::render::{percent, rules},
    cli::VERSION,
    graph::{ascii, invalid},
    review::secrets,
    types::FenceResult,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, env};

pub const SCHEMA: &str = "goodfence-bug/1";
const ISSUES: &str = "https://github.com/st-n/goodfence/issues/new";
/// GitHub refuses a longer address.
const MAX_URL: usize = 6000;
const MAX_RULES: usize = 32;
const MAX_FRAMES: usize = 24;
const OTHER: &str = "other";
/// The commands of both programs. Any other word is `other` in the report.
const COMMANDS: [&str; 25] = [
    "accept", "allowlist-hash", "attach", "bug-report", "check", "cpp-import", "detach", "doctor", "facts", "hook", "impact",
    "init", "lease-check", "migrate", "policy", "rekey", "report", "review", "setup", "skills", "unity-import", "upgrade",
    "variant", "waive", OTHER,
];

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    schema: String,
    version: String,
    engine: String,
    os: String,
    os_major: String,
    arch: String,
    python: String,
    pub command: String,
    pub exit_code: u8,
    /// Sorted, as every report prints them.
    rules: BTreeSet<String>,
    error_class: String,
    frames: Vec<String>,
    pub repro_sha256: Option<String>,
}

pub fn command(name: &str) -> &'static str {
    COMMANDS.into_iter().find(|known| *known == name).unwrap_or(OTHER)
}

impl Bundle {
    pub fn new(command: Option<&str>, exit_code: u8) -> Self {
        Self {
            schema: SCHEMA.into(),
            version: VERSION.into(),
            engine: "native".into(),
            os: match env::consts::OS {
                "macos" => "darwin",
                name @ ("linux" | "windows") => name,
                _ => OTHER,
            }
            .into(),
            os_major: os_major().unwrap_or_else(|| "0".into()),
            arch: match env::consts::ARCH {
                name @ ("x86_64" | "aarch64") => name,
                _ => OTHER,
            }
            .into(),
            python: "none".into(),
            command: command.map_or(OTHER, self::command).into(),
            exit_code,
            rules: BTreeSet::new(),
            error_class: OTHER.into(),
            frames: vec![],
            repro_sha256: None,
        }
    }

    pub fn crashed(command: Option<&str>, frame: String) -> Self {
        Self { error_class: "Panic".into(), frames: vec![frame], ..Self::new(command, 2) }
    }

    /// Adds a rule or error code under the name that commands print. 0.18.0 wrote it without `goodfence-`.
    pub fn name_rule(&mut self, name: &str) -> FenceResult<()> {
        let unknown = || invalid(format!("`--rule`: {name:?} is no rule; copy the name that goodfence prints"));
        let rule = rules::named(name).ok_or_else(unknown)?;
        if self.rules.len() < MAX_RULES {
            self.rules.insert(rule.into());
        }
        Ok(())
    }

    /// A saved report. Anybody could have edited the file, so every value is checked against its closed set.
    pub fn parse(raw: &[u8]) -> FenceResult<Self> {
        let foreign = || invalid("the crash file is no report of goodfence; delete it");
        let mut bundle: Self = serde_json::from_slice(raw).map_err(|_| foreign())?;
        let tokens = [&bundle.version, &bundle.engine, &bundle.os, &bundle.os_major, &bundle.arch, &bundle.python];
        let is_hash = |text: &String| text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        let closed = bundle.schema == SCHEMA
            && tokens.into_iter().all(|text| is_token(text))
            && COMMANDS.contains(&bundle.command.as_str())
            && (bundle.error_class == OTHER || is_class(&bundle.error_class))
            && bundle.rules.len() <= MAX_RULES
            && bundle.frames.len() <= MAX_FRAMES
            && bundle.frames.iter().all(|frame| is_frame(frame))
            && bundle.repro_sha256.as_ref().is_none_or(is_hash);
        if !closed {
            return Err(foreign());
        }
        for name in std::mem::take(&mut bundle.rules) {
            bundle.name_rule(&name).map_err(|_| foreign())?;
        }
        Ok(bundle)
    }

    /// The bytes of the report, after a search for secrets and for values of the environment.
    pub fn cleared(&self) -> FenceResult<String> {
        let data = ascii(&serde_json::to_string(self).map_err(|e| invalid(e.to_string()))?);
        secrets::clear(data.as_bytes(), "bug-report", &BTreeSet::new())?;
        let public = ascii(&serde_json::to_string(&self.public()).map_err(|e| invalid(e.to_string()))?);
        // Many shells carry the name of a program or a system in a variable. A word that every report has is no secret.
        let is_public = |value: &Vec<u8>| secrets::check_no_env_leak(public.as_bytes(), std::slice::from_ref(value), "bug-report").is_err();
        let mut values: Vec<_> = env::vars_os().map(|(_, value)| value.into_encoded_bytes()).collect();
        values.retain(|value| !is_public(value));
        secrets::check_no_env_leak(data.as_bytes(), &values, "bug-report")?;
        Ok(data)
    }

    /// This report without what could come from the project, the caller's files or an edited crash file.
    fn public(&self) -> Self {
        Self { rules: self.rules.clone(), ..Self::new(Some(&self.command), self.exit_code) }
    }

    pub fn issue(&self, data: &str, digest: &str) -> FenceResult<String> {
        let title = percent(&format!("bug-report: {} exit {} {}", self.command, self.exit_code, self.error_class), b"");
        let address = |body: &str| format!("{ISSUES}?title={title}&body={}", percent(body, b""));
        let mut url = address(&format!("```json\n{data}\n```\nsha256: {digest}\n"));
        if url.len() > MAX_URL {
            url = address(&format!("Paste the printed {SCHEMA} bundle here. sha256: {digest}"));
        }
        secrets::clear(url.as_bytes(), "bug-report:url", &BTreeSet::new())?;
        Ok(url)
    }
}

/// The first number of the version of the system. Windows tells it only to a call that this program does not make.
fn os_major() -> Option<String> {
    let text = match env::consts::OS {
        "linux" => std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?,
        "macos" => {
            let list = std::fs::read_to_string("/System/Library/CoreServices/SystemVersion.plist").ok()?;
            list.split_once("<key>ProductVersion</key>")?.1.split_once("<string>")?.1.to_owned()
        }
        _ => return None,
    };
    let number: String = text.chars().take_while(char::is_ascii_digit).take(4).collect();
    (!number.is_empty()).then_some(number)
}

fn is_token(text: &str) -> bool {
    let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    text.len() <= 64 && text.bytes().next().is_some_and(plain) && text.bytes().all(|b| plain(b) || b"_.-".contains(&b))
}

fn is_class(text: &str) -> bool {
    text.len() <= 64 && text.starts_with(|c: char| c.is_ascii_uppercase()) && text.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// `goodfence.<module>:<function>:<line>`, or `external` for a place in another library.
fn is_frame(text: &str) -> bool {
    let parts: Vec<&str> = text.split(':').collect();
    let [module, function, line] = parts[..] else { return text == "external" };
    let mut names = module.split('.');
    let is_name = |name: &str| !name.is_empty() && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    let function = function.strip_prefix('<').and_then(|f| f.strip_suffix('>')).unwrap_or(function);
    names.next() == Some("goodfence")
        && names.all(is_name)
        && (1..=64).contains(&function.len())
        && !function.starts_with(|c: char| c.is_ascii_digit())
        && function.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && (1..=6).contains(&line.len())
        && line.bytes().all(|b| b.is_ascii_digit())
}
