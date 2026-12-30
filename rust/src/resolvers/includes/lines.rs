//! The include lines of one shader. Every branch of a condition counts, because nobody here knows the build.
use crate::{
    borders::is_space,
    python::xid::identifier,
    resolvers::cpp::{scan::{Cursor, scan}, types::{CppOp, Dialect, ScanError}},
};

const MAX_OPERAND_BYTES: usize = 8192;
const MAX_INCLUDES: usize = 1_000_000;
const MAX_CONDITIONS: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Include {
    pub line: u32,
    /// Characters before the line's `#`.
    pub offset: u32,
    /// As written, with its quotes.
    pub operand: String,
    /// `None` if only the build knows it.
    pub name: Option<String>,
    /// `"name"` and not `<name>`.
    pub quoted: bool,
    /// Something stands behind the name. Most compilers open the file anyway.
    pub trailing: bool,
}

/// A fault hides no include. Only a limit ends the reading.
pub(super) type Read = fn(&str) -> (Vec<Include>, Vec<ScanError>);

pub(super) fn is_limit(cause: &str) -> bool {
    cause.ends_with("-cap") || cause == "operand-byte-limit"
}

/// Keeps the first fault, because the others often follow from it. A rule can have no interest in an include that is
/// no include, so such a fault does not stand for one of another kind.
fn note(faults: &mut Vec<ScanError>, fault: ScanError) {
    let is_operand = |fault: &ScanError| fault.cause == "invalid-operand";
    if is_limit(fault.cause) || !faults.iter().any(|known| is_operand(known) == is_operand(&fault)) {
        faults.push(fault);
    }
}

/// The name at the start of an operand, and whether it is all of it.
fn header(operand: &str) -> Option<(&str, bool)> {
    let end = match operand.chars().next()? {
        '"' => '"',
        '<' => '>',
        _ => return None,
    };
    let (name, rest) = operand[1..].split_once(end)?;
    (!name.is_empty()).then_some((name, rest.is_empty()))
}

fn fault<T>(cause: &'static str, line: u32) -> Result<T, ScanError> {
    Err(ScanError { cause, line: Some(line) })
}

pub(super) fn hlsl(text: &str) -> (Vec<Include>, Vec<ScanError>) {
    let (ops, stops) = scan(text, Dialect::Hlsl);
    let mut faults = Vec::new();
    let mut includes = Vec::with_capacity(ops.len());
    for op in ops {
        let trigraph = ["??/", "??="].iter().any(|trigraph| op.operand.contains(trigraph));
        let is_known = op.form == "cpp-include" && op.flags & CppOp::TRIGRAPH_UNCERTAIN == 0 && !trigraph;
        let header = header(&op.operand).filter(|_| is_known);
        let trailing = header.is_some_and(|(_, is_whole)| !is_whole);
        if trailing {
            note(&mut faults, ScanError { cause: "invalid-operand", line: Some(op.line) });
        }
        let name = header.map(|(name, _)| name.to_owned());
        includes.push(Include { line: op.line, offset: op.offset, operand: op.operand, name, quoted: op.delimiter == "quote", trailing });
    }
    let is_cut = stops.iter().any(|stop| !is_limit(stop.cause));
    for stop in stops {
        note(&mut faults, stop);
    }
    if is_cut {
        // The scanner ends at its first fault. A compiler goes on, above all in a branch that it does not take.
        let (all, more) = Lines::default().read(text);
        includes.extend(all);
        includes.sort_by_key(|include| include.offset);
        includes.dedup_by_key(|include| include.offset);
        for fault in more {
            note(&mut faults, fault);
        }
    }
    (includes, faults)
}

pub(super) fn godot(text: &str) -> (Vec<Include>, Vec<ScanError>) {
    Lines { is_godot: true, ..Lines::default() }.read(text)
}

/// A line that starts with `#`.
struct Directive {
    line: u32,
    /// Bytes, until the whole text is read.
    offset: usize,
    /// Empty right behind the `#`.
    name: String,
    /// Whole for an include. Of a condition only the first two tokens, because it is never evaluated.
    operand: String,
    tokens: usize,
    is_godot: bool,
}

impl Directive {
    fn is_include(&self) -> bool {
        let is_hlsl_only = matches!(&*self.name, "include_with_pragmas" | "import" | "include_next" | "embed");
        self.name == "include" || !self.is_godot && is_hlsl_only
    }

    fn add(&mut self, token: &str, gap: bool) -> Result<(), ScanError> {
        if self.name.is_empty() {
            self.name = token.into();
            return Ok(());
        }
        let is_include = self.is_include();
        let is_condition = matches!(&*self.name, "ifdef" | "ifndef" | "if" | "else" | "elif" | "endif");
        if !is_include && !(is_condition && self.tokens < 2) {
            return Ok(());
        }
        if is_include && self.operand.len() + usize::from(gap) + token.len() > MAX_OPERAND_BYTES {
            return fault("layer-operand-cap", self.line);
        }
        if gap {
            self.operand.push(' ');
        }
        self.operand.push_str(token);
        self.tokens += 1;
        Ok(())
    }
}

/// Reads all lines, whatever is wrong with one of them.
#[derive(Default)]
struct Lines {
    is_godot: bool,
    includes: Vec<Include>,
    /// The line of each open condition, and whether its `#else` came. Only for Godot.
    conditions: Vec<(u32, bool)>,
    faults: Vec<ScanError>,
}

impl Lines {
    fn read(mut self, text: &str) -> (Vec<Include>, Vec<ScanError>) {
        if let Err(limit) = self.walk(text) {
            self.faults.push(limit);
        }
        if !text.is_ascii() {
            let (mut at, mut characters) = (0, 0);
            for include in &mut self.includes {
                let end = include.offset as usize;
                characters += text[at..end].chars().count() as u32;
                at = end;
                include.offset = characters;
            }
        }
        (self.includes, self.faults)
    }

    /// Goes on after a fault that is no limit.
    fn settle(&mut self, result: Result<(), ScanError>) -> Result<(), ScanError> {
        match result {
            Err(fault) if !is_limit(fault.cause) => note(&mut self.faults, fault),
            other => return other,
        }
        Ok(())
    }

    /// Ends with an error only at a limit.
    fn walk(&mut self, text: &str) -> Result<(), ScanError> {
        // Strings, comments and continued lines are the same in both languages.
        let mut cursor = Cursor::new(text, Dialect::Hlsl);
        let mut directive: Option<Directive> = None;
        let (mut line_start, mut gap) = (true, false);
        while let Some(ch) = cursor.current() {
            let (line, offset) = (cursor.line, cursor.at);
            if ch == '\n' {
                if let Some(directive) = directive.take() {
                    self.end(directive)?;
                }
                cursor.at += 1;
                cursor.line += 1;
                (line_start, gap) = (true, false);
                continue;
            }
            let has_operand = directive.as_ref().is_some_and(|directive| directive.tokens > 0);
            if is_space(ch) || !self.is_godot && matches!(ch, '\u{feff}' | '\u{180e}') {
                cursor.at += ch.len_utf8();
                gap = has_operand;
                continue;
            }
            let token = match cursor.token(!has_operand && directive.as_ref().is_some_and(Directive::is_include)) {
                Ok(token) => token,
                Err(fault) => {
                    // A comment without an end takes all the rest. A name without one takes its line.
                    let is_last = fault.cause == "cpp-unterminated-comment";
                    self.settle(Err(fault))?;
                    directive = None;
                    if is_last {
                        break;
                    }
                    continue;
                }
            };
            if std::mem::take(&mut cursor.unmatched) {
                let is_include = directive.as_ref().is_some_and(Directive::is_include);
                if self.is_godot || is_include {
                    let cause = if self.is_godot { "gd-unterminated-string" } else { "invalid-operand" };
                    note(&mut self.faults, ScanError { cause, line: Some(line) });
                    directive = None;
                    line_start = false;
                    continue;
                }
            }
            if token == " " {
                gap = has_operand;
                continue;
            }
            if line_start && (token == "#" || !self.is_godot && token == "%:") {
                let (name, operand) = (String::new(), String::new());
                directive = Some(Directive { line, offset, name, operand, tokens: 0, is_godot: self.is_godot });
            } else if let Some(directive) = &mut directive {
                directive.add(&token, gap)?;
                gap = false;
            }
            line_start = false;
        }
        if let Some(directive) = directive {
            self.end(directive)?;
        }
        if let Some(&(line, _)) = self.conditions.last() {
            note(&mut self.faults, ScanError { cause: "gd-unbalanced-conditional", line: Some(line) });
        }
        Ok(())
    }

    fn end(&mut self, directive: Directive) -> Result<(), ScanError> {
        let read = if directive.is_include() {
            self.include(directive)
        } else if self.is_godot {
            self.condition(&directive)
        } else {
            Ok(())
        };
        self.settle(read)
    }

    fn include(&mut self, directive: Directive) -> Result<(), ScanError> {
        let Directive { line, offset, name, operand, is_godot, .. } = directive;
        let header = header(&operand);
        let trailing = header.is_some_and(|(_, is_whole)| !is_whole);
        // Godot refuses the whole shader at such a line, so it never opens the file.
        let is_refused = is_godot && (trailing || operand.starts_with(['<', '\'']) || operand.starts_with('"') && header.is_none());
        if operand.is_empty() || matches!(&*operand, "\"\"" | "<>") || is_refused {
            return fault("invalid-operand", line);
        }
        if self.includes.len() == MAX_INCLUDES {
            return fault(if is_godot { "gd-site-cap" } else { "cpp-site-cap" }, line);
        }
        if trailing {
            note(&mut self.faults, ScanError { cause: "invalid-operand", line: Some(line) });
        }
        let is_known = matches!(&*name, "include" | "include_with_pragmas") && !["??/", "??="].iter().any(|it| operand.contains(it));
        let name = header.filter(|_| is_godot || is_known).map(|(name, _)| name.to_owned());
        let quoted = operand.starts_with('"');
        self.includes.push(Include { line, offset: offset as u32, operand, name, quoted, trailing });
        Ok(())
    }

    fn condition(&mut self, directive: &Directive) -> Result<(), ScanError> {
        let Directive { line, name, operand, .. } = directive;
        let line = *line;
        match &**name {
            "if" | "ifdef" | "ifndef" => {
                if self.conditions.len() == MAX_CONDITIONS {
                    return fault("gd-conditional-cap", line);
                }
                self.conditions.push((line, false));
                if operand.is_empty() || name != "if" && !identifier(operand) {
                    return fault("gd-invalid-conditional", line);
                }
            }
            "else" | "elif" | "endif" => {
                let Some(condition) = self.conditions.last_mut().filter(|(_, ended)| name == "endif" || !ended) else {
                    return fault("gd-unbalanced-conditional", line);
                };
                condition.1 = name == "else";
                if name == "endif" {
                    self.conditions.pop();
                }
                if operand.is_empty() == (name == "elif") {
                    return fault("gd-invalid-conditional", line);
                }
            }
            _ => {}
        }
        Ok(())
    }
}
