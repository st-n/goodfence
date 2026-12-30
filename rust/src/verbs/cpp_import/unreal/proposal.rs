//! The proposed policy, and its text.
use super::notes::{Notes, line};
use crate::{
    authority::{Config, FILES, layers::cpp::CppLayers},
    graph::{Rule, ascii, sha256},
    verbs::cpp_import::{reading::Reading, tables},
};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Stands before the digest of the modules in the policy, so that a new module is noticed.
pub const MARK: &str = "# goodfence-ue-inventory-sha256=";

#[derive(Debug, Default)]
pub struct Proposal {
    pub cpp: CppLayers,
    pub rules: Vec<Rule>,
    /// Descriptor, module, build file and declared type.
    pub inventory: BTreeSet<[String; 4]>,
    pub audits: BTreeMap<String, u32>,
    pub notes: Notes,
    pub exit_code: i32,
    pub reading: Reading,
    /// Names that must not be declared as external or generated.
    pub required: BTreeSet<String>,
    /// External headers that only the editor and other programs include. The rule about the editor names them too.
    pub unshipped: BTreeSet<String>,
    /// Source files with an engine header that their module cannot have.
    pub refused: BTreeSet<(String, String)>,
    /// How many of the folders of a profile are those of its module, and not of one that it depends on.
    pub own_folders: BTreeMap<String, usize>,
}

impl Proposal {
    pub fn marker(&self) -> String {
        let rows = serde_json::json!(self.inventory).to_string();
        format!("{MARK}{}", sha256(ascii(&rows).as_bytes()))
    }

    /// The text for the policy, without a line end behind the last line.
    pub fn tables(&self) -> String {
        if self.rules.is_empty() {
            return "# No complete Unreal rule group".into();
        }
        format!("{}\n{}\n\n{}", self.marker(), tables::cpp(&self.cpp), tables::rules(&self.rules))
    }

    /// Whether the policy can say exactly this.
    pub fn is_valid(&self) -> bool {
        let text = format!("languages = [\"cpp\"]\n{}", self.tables());
        let config = Config::parse(&[(FILES[0].to_owned(), text.into_bytes())].into());
        config.is_ok_and(|config| config.layers().cpp.as_ref() == Some(&self.cpp) && config.rules() == self.rules)
    }

    /// Of each kind a few rows; their number stands in `audits`. What nobody could read is named completely.
    pub fn lines(&self) -> Vec<String> {
        let mut seen = HashMap::<&str, u32>::new();
        let mut lines = vec![];
        for row in &self.notes.reports {
            let count = seen.entry(&row[0]).or_default();
            *count += 1;
            if *count <= 16 || matches!(row[0].as_str(), "incoming" | "portability" | "unread-build" | "unread-source") {
                lines.push(line(row));
            }
        }
        lines
    }
}
