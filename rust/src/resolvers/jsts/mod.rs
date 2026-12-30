//! Imports of TypeScript and JavaScript.
use super::{ctx::{Ctx, Language}, layout::Resolution};
use crate::{graph::Reference, types::FenceResult};

mod configs;
mod json;
mod judge;
mod manifests;
mod reach;
mod resolve;
mod versions;

pub struct Native;

impl Language for Native {
    fn id(&self) -> &'static str {
        "jsts"
    }

    fn layers(&self, ctx: &Ctx<'_>, out: &mut Resolution, _refs: &mut Vec<Reference>) -> FenceResult<()> {
        judge::judge(ctx, out).map(|_| ())
    }
}
