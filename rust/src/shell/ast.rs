#![forbid(unsafe_code)]
//! Shared AST, analyzer state, and tree builder for the Bash/POSIX shell gate scanner.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::shell::edges::{
    Item, SimpleCmd, expected_closer, is_closer, is_opener, is_segment,
};
use crate::shell::lex::{LexResult, ShellLimit};

pub type LexFn = fn(&str, bool) -> Result<(LexResult, Vec<Vec<Item>>), ShellLimit>;

pub const RULE_BYPASS: &str = "goodfence-gate-bypass-added";
pub const RULE_TRAP_WARN: &str = "goodfence-gate-trap-warn";

pub(super) type Env = HashMap<String, Option<String>>;
/// `errexit` and `pipefail`, where a function sets or clears them.
pub(super) type FnFlags = (Option<bool>, Option<bool>);
pub(super) type CallStatus = HashMap<(String, String), (Env, String, bool)>;
pub(super) type CapMap = HashMap<String, (String, u32)>;
pub(super) type VarCacheKey = (String, Vec<(String, bool)>);

#[derive(Clone)]
pub(super) struct AoItem {
    pub(super) op: String,
    pub(super) neg: bool,
    pub(super) pipe: Vec<Node>,
}

#[derive(Clone)]
pub(super) struct Group {
    pub(super) open_tok: String,
    pub(super) close_tok: String,
    pub(super) line: u32,
    pub(super) fn_info: Option<(String, u32)>,
    pub(super) segs: Vec<Vec<Vec<AoItem>>>,
    pub(super) kinds: Vec<String>,
    pub(super) sub: bool,
    pub(super) hdr_parts: Vec<String>,
    pub(super) hdr_subs: Vec<usize>,
    pub(super) hdr_words: Vec<(String, bool)>,
    pub(super) arm_pats: Vec<Vec<(String, bool, bool)>>,
    pub(super) arm_terms: Vec<String>,
}

#[derive(Clone)]
pub(super) enum Node {
    Cmd(SimpleCmd),
    Grp(Rc<Group>),
}

impl Node {
    pub(super) fn line(&self) -> u32 {
        match self {
            Node::Cmd(c) => c.line,
            Node::Grp(g) => g.line,
        }
    }
}

pub(super) struct RawHit {
    pub(super) kind: &'static str,
    pub(super) gate: Option<String>,
    pub(super) line: u32,
    pub(super) fn_name: String,
    pub(super) stmt: String,
    pub(super) rule: &'static str,
}

#[derive(Default)]
pub(super) struct WalkCtx {
    pub(super) out: Vec<RawHit>,
    pub(super) seen: Vec<String>,
    /// Functions so far that do nothing and succeed, with line and text.
    pub(super) idle_fns: HashMap<String, (u32, String)>,
}

impl WalkCtx {
    /// The function does something from here on, or is gone. Others may call it, so they are not idle for sure either.
    pub(super) fn forget_idle(&mut self, name: &str) {
        if self.idle_fns.contains_key(name) {
            self.idle_fns.clear();
        }
    }

    pub(super) fn push(
        &mut self,
        kind: &'static str,
        gate: Option<String>,
        line: u32,
        fn_name: &str,
        stmt: String,
        rule: &'static str,
    ) {
        self.out.push(RawHit {
            kind,
            gate,
            line,
            fn_name: fn_name.to_string(),
            stmt,
            rule,
        });
    }
}

pub(super) struct ShellAnalyzer<'a> {
    pub(super) shebang_e: bool,
    pub(super) lex_res: &'a LexResult,
    pub(super) lex_fn: LexFn,
    pub(super) extra_gates: Vec<Vec<String>>,
    pub(super) vars: HashMap<String, Rc<Vec<Vec<String>>>>,
    pub(super) var_cache: HashMap<VarCacheKey, Option<String>>,
    pub(super) var_evals: usize,
    pub(super) inline_active: HashSet<usize>,
    pub(super) file_scalars: Env,
    pub(super) fnbody: HashMap<String, Rc<Group>>,
    /// For each function the flags that a call of it leaves set.
    pub(super) fn_flags: HashMap<String, FnFlags>,
    /// The status of a call, for the status before it, the variables it was found with, and whether it touched no cycle.
    pub(super) call_status: RefCell<CallStatus>,
    pub(super) trees: Vec<Rc<Group>>,
    pub(super) guard: HashSet<String>,
    pub(super) fn_guard: RefCell<HashMap<String, HashSet<String>>>,
    pub(super) fn_writes: HashMap<String, (HashSet<String>, bool)>,
    pub(super) gatefn: HashSet<String>,
}

struct BuildFrame {
    grp: Group,
    ao: Vec<AoItem>,
    pipe: Vec<Node>,
    op: String,
    neg: bool,
    cont: bool,
    bg: bool,
}

impl BuildFrame {
    fn new(grp: Group) -> Self {
        Self {
            grp,
            ao: Vec::new(),
            pipe: Vec::new(),
            op: String::new(),
            neg: false,
            cont: false,
            bg: false,
        }
    }
    fn end_pipe(&mut self) {
        if !self.pipe.is_empty() {
            let pipe = std::mem::take(&mut self.pipe);
            let op = self.op.clone();
            self.ao.push(AoItem { op, neg: self.neg, pipe });
        }
        self.neg = false;
    }
    fn end_ao(&mut self) {
        self.end_pipe();
        if !self.ao.is_empty() {
            let mut ao = std::mem::take(&mut self.ao);
            if self.bg {
                ao[0].op = "&".to_string();
            }
            self.grp.segs.last_mut().expect("seg").push(ao);
        }
        self.op.clear();
        self.bg = false;
    }
}

pub(super) fn build_tree(
    items: &[Item],
    mut fnbody: Option<&mut HashMap<String, Rc<Group>>>,
) -> Result<Group, ShellLimit> {
    let root = Group {
        open_tok: String::new(),
        close_tok: String::new(),
        line: 1,
        fn_info: None,
        segs: vec![Vec::new()],
        kinds: vec![String::new()],
        sub: false,
        hdr_parts: Vec::new(),
        hdr_subs: Vec::new(),
        hdr_words: Vec::new(),
        arm_pats: vec![Vec::new()],
        arm_terms: vec![String::new()],
    };
    let mut frames = vec![BuildFrame::new(root)];
    for it in items {
        match it {
            Item::Cmd(c) => {
                let top = frames.last_mut().expect("f");
                top.pipe.push(Node::Cmd(c.clone()));
                top.cont = false;
            }
            Item::Mark(mk) => {
                let m = mk.mark.as_str();
                let flen = frames.len();
                let top = frames.last_mut().expect("f");
                if m == "||" || m == "&&" {
                    top.end_pipe();
                    top.op = m.to_string();
                    top.cont = true;
                } else if m == "|" || m == "|&" {
                    top.cont = true;
                } else if m == "!" {
                    top.neg = true;
                } else if m == "coproc" {
                    top.bg = true;
                } else if is_opener(m) {
                    let grp = Group {
                        open_tok: m.to_string(),
                        close_tok: String::new(),
                        line: mk.line,
                        fn_info: mk.fn_info.clone(),
                        segs: vec![Vec::new()],
                        kinds: vec![m.to_string()],
                        sub: false,
                        hdr_parts: mk.hdr_parts.clone(),
                        hdr_subs: mk.hdr_subs.clone(),
                        hdr_words: mk.hdr_words.clone(),
                        arm_pats: vec![Vec::new()],
                        arm_terms: vec![String::new()],
                    };
                    frames.push(BuildFrame::new(grp));
                } else if is_closer(m) {
                    let ok = flen > 1
                        && (expected_closer(&top.grp.open_tok) == Some(m)
                            || (matches!(top.grp.open_tok.as_str(), "for" | "select")
                                && m == "}"));
                    if !ok {
                        return Err(ShellLimit {
                            cause: "shell-unbalanced",
                            line: mk.line,
                        });
                    }
                    top.end_ao();
                    let mut popped = frames.pop().expect("f");
                    popped.grp.close_tok = m.to_string();
                    let rc = Rc::new(popped.grp);
                    if let (Some(fb), Some((fname, _))) =
                        (fnbody.as_deref_mut(), rc.fn_info.as_ref())
                    {
                        fb.insert(fname.clone(), Rc::clone(&rc));
                    }
                    let parent = frames.last_mut().expect("f");
                    parent.pipe.push(Node::Grp(rc));
                    parent.cont = false;
                } else if m == "pat)" {
                    top.cont = false;
                    top.end_ao();
                    *top.grp.arm_pats.last_mut().expect("pats") = mk.pats.clone();
                } else if is_segment(m) || matches!(m, ";;" | ";&" | ";;&") {
                    top.cont = false;
                    top.end_ao();
                    if matches!(m, ";;" | ";&" | ";;&") {
                        *top.grp.arm_terms.last_mut().expect("terms") = m.to_string();
                    }
                    top.grp.segs.push(Vec::new());
                    top.grp.kinds.push(if is_segment(m) {
                        m.to_string()
                    } else {
                        "arm".to_string()
                    });
                    top.grp.arm_pats.push(Vec::new());
                    top.grp.arm_terms.push(String::new());
                } else if matches!(m, ";" | "&") || (m == "\n" && !top.cont) {
                    if m == "&" {
                        top.bg = true;
                    }
                    top.cont = false;
                    top.end_ao();
                }
            }
        }
    }
    frames[0].end_ao();
    Ok(frames.remove(0).grp)
}
