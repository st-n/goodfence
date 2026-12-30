//! The tables in `[layers]` of `config.toml`. Each language checks its own.
pub mod cpp;
pub mod csharp;
pub mod shaders;

use crate::{
    graph::Rule,
    policy_values as values,
    resolvers::wgsl::Wgsl,
    types::FenceResult,
};
use serde::Deserialize;

/// `None` stands for a table that is not there.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Layers {
    pub forbid: Vec<Rule>,
    pub wgsl: Wgsl,
    pub cpp: Option<cpp::CppLayers>,
    pub csharp: Option<csharp::Csharp>,
    pub hlsl: Option<shaders::Hlsl>,
    pub gdshader: Option<shaders::Gdshader>,
}

impl Layers {
    pub(super) fn validate(&self) -> FenceResult<()> {
        self.wgsl.validate()?;
        cpp::validate(self.cpp.as_ref(), &self.forbid)?;
        csharp::validate(self.csharp.as_ref(), &self.forbid)?;
        shaders::validate(self.hlsl.as_ref(), self.gdshader.as_ref())?;
        for (lang, is_there) in [("hlsl", self.hlsl.is_some()), ("gdshader", self.gdshader.is_some())] {
            if is_there && !self.forbid.iter().any(|rule| rule.langs.iter().any(|name| name == lang)) {
                let next = format!("add \"{lang}\" to `langs` of a rule, or remove the table");
                return Err(values::refuse(&format!("layers.{lang}"), format!("is there, but no rule names {lang}"), &next));
            }
        }
        Ok(())
    }

    /// Whether `name` can stand in `to_external` of a rule for `lang`.
    pub(super) fn external(key: &str, lang: &str, name: &str) -> FenceResult<()> {
        match lang {
            "cpp" => values::external(key, lang, name, cpp::is_external(name)),
            "hlsl" => values::external(key, lang, name, shaders::is_external(name)),
            _ => values::package(key, lang, name),
        }
    }

    /// The tables that differ. A change of one of them can hide an import from a rule.
    pub(super) fn changed<'a>(&self, new: &Self) -> impl Iterator<Item = &'a str> {
        [
            ("wgsl", self.wgsl != new.wgsl),
            ("cpp", self.cpp != new.cpp),
            ("csharp", self.csharp != new.csharp),
            ("hlsl", self.hlsl != new.hlsl),
            ("gdshader", self.gdshader != new.gdshader),
        ]
        .into_iter()
        .filter_map(|(name, differs)| differs.then_some(name))
    }
}
