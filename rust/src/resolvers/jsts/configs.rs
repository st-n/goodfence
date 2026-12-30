//! Where the configurations of a project lead names, such as `vite.config.ts` and `deno.json`. Many are programs, so only
//! what they spell out counts: `alias: { '$ui': './src/ui' }`, also with one call around the path. What they do not spell
//! out makes the names unknown that it can catch.
use super::{
    json::{Object, Value},
    manifests::below,
};
use crate::resolvers::layout::join;

/// A tool that writes the settings of the compiler itself, so that they are not in the repository.
pub(super) struct Tool {
    pub package: &'static str,
    /// The start of the name of its configuration.
    pub config: &'static str,
    /// How the names of the modules begin that it makes while it builds.
    pub made: &'static [&'static str],
    /// Packages that it installs and makes known, so that a project need not list them.
    brings: &'static [&'static str],
    /// The key that moves the folder marked with a `*`.
    pub moved: &'static str,
    /// Its aliases, each with the folder in the project.
    aliases: &'static [(&'static str, &'static str)],
}

pub(super) const TOOLS: [Tool; 5] = [
    Tool { package: "@docusaurus/core", config: "docusaurus", made: &["@docusaurus", "@generated", "@theme", "@theme-original", "@theme-init"], brings: &[], moved: "", aliases: &[("@site", "")] },
    Tool { package: "@quasar/app-vite", config: "quasar", made: &["#q-app"], brings: &[], moved: "", aliases: &[
        ("src", "src"), ("app", ""), ("components", "src/components"), ("layouts", "src/layouts"), ("pages", "src/pages"),
        ("assets", "src/assets"), ("boot", "src/boot"), ("stores", "src/stores"),
    ] },
    Tool { package: "@sveltejs/kit", config: "svelte", made: &["$app", "$env", "$service-worker"], brings: &[], moved: "lib", aliases: &[("$lib", "*src/lib")] },
    // Its sources are in `app` or beside the configuration.
    Tool { package: "nuxt", config: "nuxt", made: &["#app", "#build", "#components", "#head", "#imports", "#vue-router"], brings: &[
        "@nuxt/schema", "@unhead/vue", "@vue/runtime-core", "consola", "crossws", "defu", "h3", "nitropack", "ofetch", "vue", "vue-router",
    ], moved: "srcDir", aliases: &[
        ("~", "*app"), ("~", "*"), ("@", "*app"), ("@", "*"), ("~~", ""), ("@@", ""), ("#shared", "shared"), ("#server", "server"),
    ] },
    Tool { package: "wxt", config: "wxt", made: &["#imports"], brings: &[], moved: "srcDir", aliases: &[("~", "*"), ("@", "*"), ("~~", ""), ("@@", "")] },
];

impl Tool {
    pub fn makes(&self, operand: &str) -> bool {
        self.made.iter().any(|start| below(start, operand).is_some())
    }

    pub fn brings(&self, package: &str) -> bool {
        self.brings.contains(&package)
    }

    /// The paths in the project that `operand` means without an alias of the user's own.
    pub fn places(&self, operand: &str, config: &Config) -> Vec<String> {
        let place = |&(alias, folder): &(&str, &str)| {
            let rest = below(alias, operand)?;
            let folder = folder.strip_prefix('*').map_or(folder, |usual| config.moved.as_deref().unwrap_or(usual));
            Some(format!("{folder}/{rest}"))
        };
        self.aliases.iter().filter_map(place).collect()
    }
}

#[derive(Debug, PartialEq)]
enum Token<'t> {
    Text(String),
    /// A regular expression and its flags.
    Pattern(&'t str, &'t str),
    Word(&'t str),
    Sign(char),
}
use Token::{Pattern, Sign, Text, Word};

impl Token<'_> {
    fn name(&self) -> Option<&str> {
        match self {
            Text(text) => Some(text),
            Word(word) => Some(word),
            _ => None,
        }
    }
}

/// What stands before the next `quote` without a `\\` before it, and what follows that.
fn until(rest: &str, quote: char) -> Option<(&str, &str)> {
    let mut is_escaped = false;
    let end = rest.find(|c| {
        let is_end = c == quote && !is_escaped;
        is_escaped = c == '\\' && !is_escaped;
        is_end
    })?;
    Some((&rest[..end], &rest[end + quote.len_utf8()..]))
}

/// A text of a script. `None` if a part of it is known only while the script runs.
fn plain(text: &str, quote: char) -> Option<String> {
    let here = ["${__dirname}", "${import.meta.dirname}"].iter().find_map(|here| text.strip_prefix(here)).filter(|_| quote == '`');
    let mut out = String::from(if here.is_some() { "." } else { "" });
    let mut rest = here.unwrap_or(text).chars();
    while let Some(c) = rest.next() {
        out.push(if c == '\\' { rest.next().filter(|c| !c.is_alphanumeric())? } else { c });
    }
    (!out.contains('\n') && !(quote == '`' && out.contains("${"))).then_some(out)
}

/// The words and signs of a script. A text with something to fill in is a sign.
fn tokens(script: &str) -> Vec<Token<'_>> {
    let mut out = Vec::new();
    let mut rest = script.trim_start();
    let is_word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    while let Some(first) = rest.chars().next() {
        let after = &rest[first.len_utf8()..];
        let may_divide = matches!(out.last(), Some(Text(_) | Word(_) | Pattern(..) | Sign(')' | ']' | '}')));
        rest = if let Some(comment) = rest.strip_prefix("//") {
            comment.split_once('\n').map_or("", |(_, after)| after)
        } else if let Some(comment) = rest.strip_prefix("/*") {
            comment.split_once("*/").map_or("", |(_, after)| after)
        } else if matches!(first, '"' | '\'' | '`') {
            let Some((text, after)) = until(after, first) else { return vec![Word(HOOKS[0])] };
            out.push(plain(text, first).map_or(Sign(first), Text));
            after
        } else if let Some((pattern, after)) = until(after, '/').filter(|(pattern, _)| first == '/' && !may_divide && !pattern.contains('\n')) {
            let behind = after.trim_start_matches(char::is_alphabetic);
            out.push(Pattern(pattern, &after[..after.len() - behind.len()]));
            behind
        } else if is_word(first) {
            let (word, after) = rest.split_at(rest.find(|c| !is_word(c)).unwrap_or(rest.len()));
            out.push(Word(word));
            after
        } else {
            out.push(Sign(first));
            after
        }
        .trim_start();
    }
    out
}

/// Functions and plugins that can lead any name to any place.
const HOOKS: [&str; 6] = ["resolveId", "onResolve", "resolveRequest", "NormalModuleReplacementPlugin", "customResolver", "resolvePath"];
/// Lists of folders where names start.
const ROOTS: [&str; 5] = ["modules", "modulePaths", "moduleDirectories", "nodePaths", "root"];

/// Which names an alias catches.
#[derive(Clone, Debug, PartialEq)]
enum Fit {
    /// The name and what follows it after a `/`.
    Start,
    Exact,
    /// Every name that begins so. The rest stays.
    Cut,
    /// The same, but the rest goes where the path says `$1`.
    Group,
    /// At most the names that begin so, by a rule that is not read.
    Below,
    /// At most the names that contain it.
    Part,
    /// At most the names that end with one of these, between which a `|` stands.
    Ending,
}

#[derive(Clone, Debug, PartialEq)]
struct Alias {
    fit: Fit,
    name: String,
    /// The folder where the path starts, and the path. `None` if nobody can read it.
    to: Option<(String, String)>,
    /// `a` means `A` too. Then `name` is in small letters.
    any_case: bool,
}

impl Alias {
    fn new(fit: Fit, name: String, to: Option<(String, String)>) -> Self {
        Self { fit, name, to, any_case: false }
    }

    /// What the flags behind a pattern change. With `v` its classes are others, and outside of ASCII large and small are a
    /// science, so that it may catch every name.
    fn flagged(mut self, flags: &str) -> Self {
        self.any_case = flags.contains('i');
        if flags.contains('v') || self.any_case && !self.name.is_ascii() {
            (self.fit, self.name) = (Fit::Part, String::new());
        }
        if self.any_case {
            self.name.make_ascii_lowercase();
        }
        self
    }

    fn named(name: &str) -> (Fit, String) {
        if let Some(name) = name.strip_suffix('$') {
            return (Fit::Exact, name.into());
        }
        (Fit::Start, name.strip_suffix("/*").unwrap_or(name).trim_end_matches('/').into())
    }

    /// As a regular expression says it. What this does not understand catches more names here than there.
    fn matching(pattern: &str) -> (Fit, String) {
        let (mut runs, mut depth, mut is_choice, mut in_class) = (vec![String::new()], 0, false, false);
        let mut rest = pattern.strip_prefix('^').unwrap_or(pattern).char_indices();
        let mut end = None;
        while let Some((at, c)) = rest.next() {
            let literal = match c {
                '\\' => rest.next().map(|(_, c)| c).filter(|c| !c.is_alphanumeric()),
                _ => Some(c).filter(|c| !"^$.*+?()[]{}|".contains(*c)),
            };
            if let (Some(literal), 0) = (literal, depth) {
                runs.last_mut().unwrap_or(&mut String::new()).push(literal);
                continue;
            }
            end = end.or(Some(at));
            is_choice |= c == '|' && depth == 0;
            // In a class every sign but its end stands for itself.
            depth += match c {
                '[' if !in_class => 1,
                ']' if in_class => -1,
                '(' if !in_class => 1,
                ')' if !in_class => -1,
                _ => 0,
            };
            in_class = c == '[' || in_class && c != ']';
            if matches!(c, '?' | '*' | '{') {
                runs.last_mut().and_then(String::pop);
            }
            runs.push(String::new());
        }
        // The usual way to drop `.js` from relative names catches no other name.
        if !is_choice && pattern.starts_with(r"^(\.{1,2}/.*)\.") {
            return (Fit::Below, ".".into());
        }
        let body = pattern.strip_prefix('^');
        if !is_choice && (body.is_none() || runs[0].is_empty()) && let Some(endings) = Self::endings(pattern) {
            return (Fit::Ending, endings);
        }
        let fit = match body.map(|body| &body[end.unwrap_or(body.len())..]) {
            _ if is_choice => return (Fit::Part, String::new()),
            None => return (Fit::Part, runs.into_iter().max_by_key(String::len).unwrap_or_default()),
            Some("$") => Fit::Exact,
            Some("") => Fit::Cut,
            Some("(.*)$" | "(.*)" | "(.+)$" | "(.+)") => Fit::Group,
            Some(_) => Fit::Below,
        };
        (fit, runs.swap_remove(0))
    }

    /// The endings that a pattern such as `\.(css|s?css)$` asks for. `None` if it may ask for less.
    fn endings(pattern: &str) -> Option<String> {
        let (_, ending) = pattern.rsplit_once("\\.").filter(|(before, _)| !before.ends_with('\\'))?;
        // Whoever writes the flag into the text gets a pattern that catches nothing.
        let choices = ending.strip_suffix("/i").unwrap_or(ending).strip_suffix('$')?;
        let group = choices.strip_prefix('(').and_then(|group| group.strip_suffix(')'));
        let choices = group.map_or(choices, |group| group.strip_prefix("?:").unwrap_or(group));
        let mut out = Vec::new();
        for choice in choices.split('|') {
            let (first, rest) = choice.split_once('?').unwrap_or((choice, ""));
            let is_name = |text: &str| text.chars().all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'));
            if !is_name(first) || !is_name(rest) || first.is_empty() {
                return None;
            }
            out.push(format!(".{first}{rest}"));
            // A letter in front of a `?` may be missing.
            out.extend(first.char_indices().next_back().filter(|_| first.len() < choice.len()).map(|(at, _)| format!(".{}{rest}", &first[..at])));
        }
        Some(out.join("|"))
    }

    /// Where it leads `operand`. The inner `None` means that nobody can tell.
    fn place(&self, operand: &str) -> Option<Option<(&str, String)>> {
        if self.any_case && !operand.is_ascii() {
            return Some(None);
        }
        let small = if self.any_case { operand.to_ascii_lowercase() } else { operand.to_owned() };
        let rest = self.rest(&small)?;
        let rest = &operand[operand.len() - rest.len()..];
        Some(self.to.as_ref().filter(|_| !matches!(self.fit, Fit::Below | Fit::Part | Fit::Ending)).map(|(folder, path)| {
            let path = match self.fit {
                Fit::Start if !rest.is_empty() => format!("{}/{rest}", path.strip_suffix("/*").unwrap_or(path)),
                Fit::Cut => format!("{path}{rest}"),
                Fit::Group => path.replace("$1", rest),
                _ => path.clone(),
            };
            (folder.as_str(), path)
        }))
    }

    /// What follows the name in `operand`, if this alias catches it.
    fn rest<'o>(&self, operand: &'o str) -> Option<&'o str> {
        match self.fit {
            _ if self.name.is_empty() && self.fit == Fit::Start => None,
            Fit::Start => below(&self.name, operand),
            Fit::Exact => operand.strip_prefix(self.name.as_str()).filter(|rest| rest.is_empty()),
            Fit::Part => operand.contains(self.name.as_str()).then_some(""),
            Fit::Ending => self.name.split('|').any(|ending| operand.ends_with(ending)).then_some(""),
            _ => operand.strip_prefix(self.name.as_str()),
        }
    }
}

/// Where a configuration stands, and the folder of its project.
#[derive(Clone, Copy)]
pub(super) struct Spot<'p> {
    pub folder: &'p str,
    pub root: &'p str,
}

/// What the configurations of a project say about names.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Config {
    /// Something may lead any name anywhere, and nobody can read it.
    pub unknown: bool,
    aliases: Vec<Alias>,
    /// Folders where names may start.
    pub roots: Vec<String>,
    /// There are more of these.
    pub has_more_roots: bool,
    moved: Option<String>,
    is_used: bool,
    is_defined: bool,
}

impl Config {
    /// Adds what one configuration says, and returns the modules that it loads. `moved` is the key for the folder of the
    /// sources.
    pub fn read(&mut self, script: &str, moved: &str, spot: Spot<'_>) -> Vec<String> {
        let tokens = tokens(script);
        let mut loads = Vec::new();
        for (at, token) in tokens.iter().enumerate() {
            let Some(name) = token.name() else { continue };
            let next = &tokens[at + 1..];
            let value = match next {
                [Sign(':'), value @ ..] => Some(value),
                [Sign('='), value @ ..] if !matches!(value.first(), Some(Sign('=' | '>'))) => Some(value),
                _ => None,
            };
            match (name, value) {
                ("from" | "import", _) if matches!(next, [Text(_), ..]) => loads.extend(next[0].name().map(str::to_owned)),
                ("require" | "import", _) if matches!(next, [Sign('('), Text(_), ..]) => loads.extend(next[1].name().map(str::to_owned)),
                ("extends" | "preset", Some([Text(module), ..])) => loads.push(module.clone()),
                ("resolver", Some([Text(module), ..])) => self.unknown |= module.starts_with(['.', '<']),
                ("alias", _) => self.alias(&tokens, at, value, spot),
                ("resolveAlias" | "extraNodeModules" | "moduleNameMapper" | "fallback", Some(value)) => {
                    if name != "fallback" || value.first() == Some(&Sign('{')) {
                        self.add(entries(value, name == "moduleNameMapper", spot));
                    }
                }
                (key, Some([Sign('['), folders @ ..])) if ROOTS.contains(&key) && moved != "srcDir" => self.start_in(folders, spot),
                (key, Some(value)) if key == moved => {
                    self.moved = path(&value[..end(value)]).map(|(path, _)| path.trim_start_matches('/').into());
                    self.unknown |= self.moved.is_none();
                }
                (key, _) => self.unknown |= HOOKS.contains(&key),
            }
        }
        loads
    }

    fn add(&mut self, entries: Option<Vec<Alias>>) {
        match entries {
            Some(entries) => self.aliases.extend(entries),
            None => self.unknown = true,
        }
    }

    /// The word `alias`, which stands `at` this place.
    fn alias(&mut self, tokens: &[Token], at: usize, value: Option<&[Token]>, spot: Spot<'_>) {
        let next = &tokens[at + 1..];
        let one = |name: &str, value: &[Token]| {
            let (fit, name) = Alias::named(name);
            Some(vec![Alias::new(fit, name, path(&value[..end(value)]).map(|path| spot.place(path)))])
        };
        let is_again = |value: &[Token]| value.iter().take(end(value)).any(|token| matches!(token, Word("alias")));
        match (next, value) {
            (_, Some(value)) if value.first().is_some_and(|token| matches!(token, Word(_))) && is_again(value) => {}
            (_, Some(value)) => {
                self.is_defined = true;
                self.add(entries(spelled_out(tokens, value), false, spot));
            }
            ([Sign('['), Text(name), Sign(']'), Sign('='), value @ ..], _) if value.first() != Some(&Sign('=')) => self.add(one(name, value)),
            ([Sign('.'), Word(name), Sign('='), value @ ..], _) if value.first() != Some(&Sign('=')) => self.add(one(name, value)),
            ([Sign('('), Sign('{'), Word("entries"), Sign(':'), value @ ..], _) => self.add(entries(spelled_out(tokens, value), false, spot)),
            // The import of a plugin, or a look at the aliases so far.
            ([Word("from"), ..] | [Sign('|' | '?'), ..], _) => {}
            _ if is_spread(&tokens[..at]) => {}
            ([Sign(',' | '}'), ..], _) => self.is_used = true,
            _ => self.unknown = true,
        }
    }

    fn start_in(&mut self, mut folders: &[Token], spot: Spot<'_>) {
        while !matches!(folders.first(), None | Some(Sign(']'))) {
            let end = end(folders);
            match path(&folders[..end]).map(|path| spot.place(path)) {
                Some((_, path)) if path == "node_modules" || path.ends_with("/node_modules") => {}
                Some((folder, path)) => self.roots.extend(join(&folder, &path)),
                None => self.has_more_roots = true,
            }
            folders = folders.get(end..).map_or(&[], |rest| rest.strip_prefix(&[Sign(',')]).unwrap_or(rest));
        }
    }

    /// Adds an import map, or the settings of Deno, and returns the file of the map if it is another one.
    pub fn read_map(&mut self, map: &Object, spot: Spot<'_>) -> Option<String> {
        let scopes = map.get("scopes").and_then(Value::as_object).into_iter().flat_map(|scopes| scopes.iter().filter_map(|(_, names)| names.as_object()));
        for names in map.get("imports").and_then(Value::as_object).into_iter().chain(scopes) {
            self.names(names, spot, |_| true);
        }
        map.get("importMap").and_then(Value::as_str).map(str::to_owned)
    }

    /// Adds what a `package.json` says about names besides its dependencies.
    pub fn read_manifest(&mut self, package: &Object, spot: Spot<'_>) {
        for key in ["alias", "browser"] {
            if let Some(names) = package.get(key).and_then(Value::as_object) {
                self.names(names, spot, |_| true);
            }
        }
        let pnpm = package.get("pnpm").and_then(Value::as_object);
        for names in [package.get("overrides"), package.get("resolutions"), pnpm.and_then(|pnpm| pnpm.get("overrides"))].into_iter().flatten() {
            // A version is no place.
            let is_place = |text: &str| text.starts_with(['.', '/']) || ["file:", "link:", "portal:"].iter().any(|start| text.starts_with(start));
            names.as_object().into_iter().for_each(|names| self.names(names, spot, is_place));
        }
        let jest = package.get("jest").and_then(Value::as_object);
        for (pattern, to) in jest.and_then(|jest| jest.get("moduleNameMapper")?.as_object()).into_iter().flat_map(Object::iter) {
            let (fit, name) = Alias::matching(pattern);
            self.aliases.push(Alias::new(fit, name, to.as_str().map(|to| spot.place((to.into(), true)))));
        }
    }

    fn names(&mut self, names: &Object, spot: Spot<'_>, counts: impl Fn(&str) -> bool) {
        for (name, to) in names.iter().filter(|(name, _)| !name.starts_with('.')) {
            if let Some(to) = to.as_str().filter(|to| counts(to)) {
                let to = ["file:", "link:", "portal:"].iter().find_map(|start| to.strip_prefix(start)).unwrap_or(to);
                let (fit, name) = Alias::named(name);
                self.aliases.push(Alias::new(fit, name, Some(spot.place((to.into(), true)))));
            }
        }
    }

    /// Call it after the last configuration.
    pub fn close(&mut self) {
        self.unknown |= self.is_used && !self.is_defined;
    }

    /// The paths that its aliases give for `operand`, each with the folder where it starts. `None` if an alias catches the
    /// name, but nobody can read where it leads.
    pub fn places<'c>(&'c self, operand: &'c str) -> impl Iterator<Item = Option<(&'c str, String)>> + 'c {
        self.aliases.iter().filter_map(move |alias| alias.place(operand))
    }
}

/// Whether a script names a program that bundles, or a hook of one. Without them, a `build.ts` is a source like any other.
pub(super) fn names_bundler(script: &str) -> bool {
    const BUNDLERS: [&str; 15] = [
        "Bun", "bun", "esbuild", "parcel", "rolldown", "rollup", "rsbuild", "rspack", "tsdown", "tsup", "unbuild", "vite", "webpack", "onResolve", "resolveId",
    ];
    script.split(|c: char| !c.is_alphanumeric()).any(|word| BUNDLERS.contains(&word))
}

impl Spot<'_> {
    /// The folder where a path starts. `is_here` says that the file names its own folder.
    fn place(self, (path, is_here): (String, bool)) -> (String, String) {
        let from_root = path.strip_prefix("<rootDir>").or(path.strip_prefix('/')).map(|path| path.trim_start_matches('/').to_owned());
        let is_here = from_root.is_none() && (is_here || path.starts_with('.'));
        (if is_here { self.folder } else { self.root }.into(), from_root.unwrap_or(path))
    }
}

/// The value that a name has in the same script, if it gets one only once and nothing changes it. A filter only leaves out.
fn spelled_out<'v>(tokens: &'v [Token<'v>], value: &'v [Token<'v>]) -> &'v [Token<'v>] {
    let (Some(Word(name)), Some(Sign(',' | ';' | '}' | '.'))) = (value.first(), value.get(1)) else { return value };
    let mut uses = tokens.iter().enumerate().filter(|(_, token)| **token == Word(name)).map(|(at, _)| &tokens[at + 1..]);
    let is_harmless = |next: &[Token]| matches!(next, [Sign('=' | ':' | ',' | ';' | '}'), ..] | [Sign('.'), Word("filter"), ..]);
    let mut given = uses.clone().filter(|next| next.first() == Some(&Sign('=')));
    match (given.next(), given.next(), uses.all(is_harmless)) {
        (Some(found), None, true) => &found[1..],
        _ => value,
    }
}

/// Whether the words before belong to `...`, which repeats what is there.
fn is_spread(before: &[Token]) -> bool {
    let mut dots = 0;
    before.iter().rev().take_while(|token| matches!(token, Word(_) | Sign('.' | '('))).any(|token| {
        dots = if *token == Sign('.') { dots + 1 } else { 0 };
        dots == 3
    })
}

/// How many words and signs the value has that `rest` begins with. A line may end it without a sign.
fn end(rest: &[Token]) -> usize {
    let mut depth = 0;
    for (at, token) in rest.iter().enumerate() {
        depth += i32::from(matches!(token, Sign('(' | '[' | '{'))) - i32::from(matches!(token, Sign(')' | ']' | '}')));
        let is_new = at > 0 && token.name().is_some() && (rest[at - 1].name().is_some_and(|word| word != "new") || matches!(rest[at - 1], Sign(')' | ']' | '}')));
        if depth < 0 || depth == 0 && (matches!(token, Sign(',' | ';')) || is_new) {
            return at;
        }
    }
    rest.len()
}

/// The path that a value names, and whether it starts in the folder of the script.
fn path(value: &[Token]) -> Option<(String, bool)> {
    let mut texts = value.iter().filter_map(|token| if let Text(text) = token { Some(text) } else { None });
    let text = texts.next().filter(|_| texts.next().is_none())?;
    let is_plain = value.iter().all(|token| !matches!(token, Pattern(..) | Sign('+' | '?' | '|' | '&' | '`' | '\'' | '"' | '{' | '[' | '=')));
    let is_here = value.iter().any(|token| matches!(token, Word("__dirname" | "dirname" | "url")));
    is_plain.then(|| (text.clone(), is_here))
}

/// The entries of an object, or of a list with `find` and `replacement`. `None` if there may be others.
fn entries(value: &[Token], is_pattern: bool, spot: Spot<'_>) -> Option<Vec<Alias>> {
    let is_list = value.first() == Some(&Sign('['));
    let mut rest = value.strip_prefix(&[Sign(if is_list { '[' } else { '{' })])?;
    let mut out = Vec::new();
    loop {
        let end = end(rest);
        match rest {
            [Sign('}' | ']'), ..] => return Some(out),
            [Sign(','), ..] => {}
            [Sign('{'), ..] if is_list => {
                let of = |key: &str| {
                    let at = rest[..end].windows(2).position(|pair| pair[0].name() == Some(key) && pair[1] == Sign(':'))?;
                    Some(&rest[at + 2..at + 2 + self::end(&rest[at + 2..])])
                };
                let (fit, name) = match of("find")? {
                    [Text(name)] => Alias::named(name),
                    [Pattern(pattern, _)] => Alias::matching(pattern),
                    _ => return None,
                };
                let alias = Alias::new(fit, name, of("replacement").and_then(path).map(|path| spot.place(path)));
                let flags = of("find").and_then(|find| if let [Pattern(_, flags)] = find { Some(*flags) } else { None });
                out.push(flags.map_or(alias.clone(), |flags| alias.flagged(flags)));
            }
            // A bundler puts nothing in its place.
            [Word(_) | Text(_), Sign(':'), Word("false"), ..] => {}
            [Word(name), Sign(',' | '}'), ..] => out.push(Alias::new(Fit::Start, (*name).into(), None)),
            [name @ (Word(_) | Text(_)), Sign(':'), ..] => {
                let name = name.name()?;
                let (fit, name) = if is_pattern { Alias::matching(name) } else { Alias::named(name) };
                let to = path(&rest[2..end]).map(|(path, is_here)| spot.place((path.replace("\\1", "$1"), is_here)));
                out.push(Alias::new(fit, name, to));
            }
            [Sign('.'), Sign('.'), Sign('.'), ..] if rest[..end].contains(&Word("alias")) => {}
            // The configuration that this one builds on is read as well, or it is as unknown as with `...config` alone.
            [Sign('.'), Sign('.'), Sign('.'), Word(_), Sign('.'), Word("moduleNameMapper"), ..] if is_pattern && end == 6 => {}
            _ => return None,
        }
        rest = rest.get(end.max(1)..)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(script: &str) -> Config {
        let mut config = Config::default();
        config.read(script, "srcDir", Spot { folder: "conf", root: "" });
        config.close();
        config
    }

    #[test]
    fn an_alias_counts_as_it_is_spelled_out() {
        for (script, operand, found) in [
            ("{ alias: { $ui: 'src/ui', '@': \"/src\" } }", "$ui/a", &[("", "src/ui/a")][..]),
            ("{ alias: { '@': fileURLToPath(new URL('./src', import.meta.url)), } }", "@/a", &[("conf", "./src/a")]),
            ("{ alias: { '@': path.resolve(__dirname, 'src') } }", "@/a", &[("conf", "src/a")]),
            ("{ alias: { '@': `${__dirname}/src` } }", "@/a", &[("conf", "./src/a")]),
            ("{ alias: { '$ui/*': 'src/ui/*' /* } */ } } // alias", "$ui/a", &[("", "src/ui/a")]),
            ("{ alias: { $ui: 'src/ui' } }", "$uix/a", &[]),
            ("{ alias: { a: 'x' } }; { alias: { a: 'y' } }", "a", &[("", "x"), ("", "y")]),
            ("{ alias: { a$: 'x', b: false } }", "a", &[("", "x")]),
            ("{ alias: { a$: 'x' } }", "a/b", &[]),
            ("{ alias: [{ find: 'a', replacement: '/x' }, { find: /^~/, replacement: '/src/' }] }", "~b", &[("", "src/b")]),
            ("{ alias: [{ find: /^~\\/(.*)$/, replacement: '/src/$1' }] }", "~/b", &[("", "src/b")]),
            ("{ alias: [{ find: /^REACT$/i, replacement: '/x' }] }", "react", &[("", "x")]),
            ("{ alias: [{ find: /^@ui\\/(.*)$/i, replacement: '/src/$1' }] }", "@UI/Big", &[("", "src/Big")]),
            ("{ alias: [{ find: /^@ui\\/(.*)$/u, replacement: '/src/$1' }] }", "@UI/Big", &[]),
            // Without the flag `i` a large letter is another one.
            ("{ alias: [{ find: /^React$/, replacement: '/x' }] }", "react", &[]),
            ("{ alias: [{ find: /@UI/, replacement: '/x' }] }", "react/@ui/a", &[]),
            ("{ alias: [{ find: /^@Ui\\/(.*)$/, replacement: '/src/$1' }] }", "@Ui/Big", &[("", "src/Big")]),
            ("{ alias: [{ find: /^@Ui\\/(.*)$/u, replacement: '/src/$1' }] }", "@Ui/Big", &[("", "src/Big")]),
            ("{ alias: [{ find: /^Ui$/, replacement: '/x' }] }", "Ui", &[("", "x")]),
            ("alias({ entries: { a: 'x' } })", "a", &[("", "x")]),
            ("c.resolve.alias['a'] = join('x')\nreturn c", "a", &[("", "x")]),
            ("c.resolve.alias = { ...c.resolve.alias, a: 'x' }", "a", &[("", "x")]),
            ("const alias = { a: 'x' }; run({ alias })", "a", &[("", "x")]),
            ("{ resolveAlias: { a: 'x' } }", "a", &[("", "x")]),
            ("const entries = [{ find: 'a', replacement: '/x' }]; alias({ entries: entries.filter(some) })", "a", &[("", "x")]),
            ("{ moduleNameMapper: { '^a/(.*)$': '<rootDir>/x/$1', '\\\\.(css|less)$': 'y' } }", "a/b", &[("", "x/b")]),
            ("{ moduleNameMapper: { ...base.moduleNameMapper, '^a$': 'x' } }", "a", &[("", "x")]),
        ] {
            let config = read(script);
            let places: Vec<_> = config.places(operand).map(Option::unwrap).collect();
            let places: Vec<_> = places.iter().map(|(folder, path)| (*folder, path.as_str())).collect();
            assert_eq!((places.as_slice(), config.unknown), (found, false), "{script}");
        }
    }

    #[test]
    fn an_alias_that_a_program_makes_is_unknown() {
        for script in [
            "{ alias }", "{ alias: made }", "{ alias: { ...made } }", "{ alias: { [name]: './x' } }", "alias.push(made)", "const all = { a: 'x' }; all.b = made; run({ alias: all })", "{ alias: [made] }",
            "{ alias: [{ find: made, replacement: './x' }] }", "{ alias: { a: 'b'", "{ srcDir: folder }", "'", "{ resolveId(name) { return made } }",
            "build.onResolve({ filter: /x/ }, made)", "{ resolver: './own.js' }", "{ moduleNameMapper: { ...base.made } }",
            "{ moduleNameMapper: { ...made(base.moduleNameMapper) } }", "{ moduleNameMapper: { ...base.moduleNameMapper.made } }",
        ] {
            assert!(read(script).unknown, "{script}");
        }
        assert_eq!(read("{ aliases: 1, plugins: [vue()] }"), Config::default());
    }

    /// The other names stay what they are.
    #[test]
    fn an_alias_with_an_unreadable_path_holds_its_own_names_only() {
        for (script, held, free) in [
            ("{ alias: { a: `${b}/x` } }", "a/b", "b"),
            ("{ alias: { a: made } }", "a", "ab"),
            ("{ alias: { a: join('b', 'c') } }", "a", "b"),
            ("{ alias: { a: 'b' + c } }", "a", "b"),
            ("{ alias: { a } }", "a", "b"),
            ("{ alias: [{ find: 'a', replacement: made }] }", "a", "b"),
            ("{ alias: [{ find: /^a[bc]/, replacement: './x' }] }", "ab", "b"),
            ("{ moduleNameMapper: { '\\\\.(css|less)$': 'y' } }", "a.css", "react"),
            ("{ moduleNameMapper: { '.*\\\\.svg$': 'y' } }", "a.svg", "react"),
            ("{ moduleNameMapper: { '^a$|^b$': 'y' } }", "b", ""),
            ("{ moduleNameMapper: { '^.+\\\\.(css|s[ac]ss)$': 'y' } }", "fs", ""),
            ("{ moduleNameMapper: { '^.+\\\\.(?:css|s?css)$': 'y' } }", "a.scss", "fs"),
            ("{ moduleNameMapper: { '^.+\\\\.(css|scss)$': 'y' } }", "a.css", "chart.js"),
            ("{ moduleNameMapper: { '^.+\\\\.(png|svg)$/i': 'y' } }", "a.svg", "path"),
            // These catch a name without an ending too.
            ("{ moduleNameMapper: { '^[^)]+|^.+\\.css$': 'y' } }", "react", ""),
            ("{ moduleNameMapper: { '^[^(]+|^.+\\.css$': 'y' } }", "react", ""),
            ("{ moduleNameMapper: { '[x\\.css$]': 'y' } }", "react", ""),
            ("{ moduleNameMapper: { '[^\\.css$]+$': 'y' } }", "react", ""),
            // A flag can make `a` mean `A`.
            ("{ alias: [{ find: /^.+\\.(png|svg)$/i, replacement: './x' }] }", "a.SVG", "react"),
            ("{ alias: [{ find: /^RE[[a]]CT$/v, replacement: './x' }] }", "react", ""),
            ("{ alias: [{ find: /^@UI\\/[a-z]/i, replacement: './x' }] }", "@ui/a", "react"),
            ("{ alias: [{ find: /^ui$/iu, replacement: './x' }] }", "\u{212a}", ""),
            ("{ alias: [{ find: /^[^)]+\\.svg$/, replacement: './x' }] }", "a.svg", "react"),
            ("{ moduleNameMapper: { '^.+\\\\.?(css|act)$': 'y' } }", "react", ""),
            ("{ moduleNameMapper: { '^(\\\\.{1,2}/.*)\\\\.js$': '$1' } }", "./a.js", "sdk/a.js"),
            ("{ moduleNameMapper: { '^(\\\\.{1,2}/.*)?\\\\.js$': '$1' } }", "sdk/a.js", ""),
            ("{ moduleNameMapper: { '^(\\\\.{1,2}/.*)\\\\.js$|^sdk': '$1' } }", "sdk/a.js", ""),
            ("{ moduleNameMapper: { '^.+(react|\\\\.css$)': 'y' } }", "a/react", ""),
            ("{ moduleNameMapper: { '^.+\\\\.(css|)$': 'y' } }", "a.", ""),
        ] {
            let config = read(script);
            assert_eq!((config.places(held).collect::<Vec<_>>(), config.unknown), (vec![None], false), "{script}");
            assert!(free.is_empty() || config.places(free).next().is_none(), "{script}");
        }
    }

    #[test]
    fn folders_where_names_start_and_modules_that_a_configuration_loads() {
        let mut config = Config::default();
        let spot = Spot { folder: "conf", root: "" };
        let loads = config.read("import a from './a'; const b = require('b'); x({ modules: [resolve(__dirname, 'src'), 'lib', 'node_modules'] })", "", spot);
        assert_eq!(loads, ["./a", "b"]);
        assert_eq!((config.roots.as_slice(), config.has_more_roots), (&["conf/src".to_owned(), "lib".into()][..], false));
        config.read("{ modules: [made] }", "", spot);
        assert!(config.has_more_roots);
    }

    #[test]
    fn a_tool_brings_its_aliases_along() {
        let tool = |package: &str| TOOLS.iter().find(|tool| tool.package == package).unwrap();
        let (kit, nuxt, plain) = (tool("@sveltejs/kit"), tool("nuxt"), Config::default());
        assert_eq!(kit.places("$lib/a", &plain), ["src/lib/a"]);
        assert_eq!(nuxt.places("~/a", &plain), ["app/a", "/a"]);
        assert_eq!(nuxt.places("~/a", &read("{ srcDir: 'client/' }")), ["client//a", "client//a"]);
        assert_eq!(nuxt.places("vue", &plain), Vec::<String>::new());
        assert!(kit.makes("$app/state") && !kit.makes("$apple"));
    }
}
