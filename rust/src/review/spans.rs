//! Finds texts that look like secrets: the known forms of keys and tokens, and random values under a telling name.
use super::chars::{
    Class, Span, after, alnum, base64, blank, random_looking, run, run_back, run_of, skip_one, space, token, trim, trim_end, upper_digit, word,
};
use super::armor;
use super::unfold::{decoded, forms};
use std::collections::HashSet;

/// Every rule that `find` can give.
pub(super) const RULES: [&str; 32] = [
    "age", "anthropic", "assignment", "auth", "aws", "aws-secret", "aws-session", "azure", "b64-gh", "b64-pem", "github",
    "gitlab", "google", "hf", "hook", "jwt", "npm", "npm-auth", "oauth", "oauth-secret", "openai", "openrouter", "pct-pem",
    "pem", "ppk", "pypi", "pypirc", "slack", "stripe", "stripe-hook", "url-cred", "wide-pem",
];

/// Keys with a fixed beginning: the beginnings, and what follows them at least so many times.
type Keys = (&'static [&'static [u8]], Class, usize);

/// `:` stands for `-` here. With the dashes, the beginnings would look like one long key where the finished program has
/// them side by side.
pub(super) const PREFIXED: &[(&str, &[Keys])] = &[
    ("aws", &[(&[b"AKIA", b"ASIA"], upper_digit, 16)]),
    ("google", &[(&[b"AIza"], token, 35)]),
    ("oauth", &[(&[b"ya29.c.", b"ya29."], token, 16)]),
    ("age", &[(&[b"AGE:SECRET:KEY:1"], upper_digit, 58)]),
    ("github", &[(&[b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_"], alnum, 36), (&[b"github_pat_"], word, 22)]),
    ("anthropic", &[(&[b"sk:ant:"], token, 20)]),
    ("openai", &[(&[b"sk:proj:", b"sk:svcacct:", b"sk:admin:"], token, 20), (&[BARE_KEY], alnum, 32)]),
    ("stripe", &[(&[b"sk_live_", b"sk_test_", b"rk_live_", b"rk_test_"], alnum, 16)]),
    ("stripe-hook", &[(&[b"whsec_"], token, 16)]),
    ("slack", &[(&[b"xoxa:", b"xoxb:", b"xoxo:", b"xoxp:", b"xoxr:", b"xoxs:", b"xoxe:", b"xapp:"], token, 10)]),
    ("gitlab", &[(&[b"glpat:"], token, 20)]),
    ("npm", &[(&[b"npm_"], alnum, 36)]),
    ("hf", &[(&[b"hf_"], alnum, 20)]),
    ("pypi", &[(&[b"pypi:AgE"], token, 32)]),
    ("openrouter", &[(&[b"sk:or:v1:"], token, 32)]),
];
/// So short that it counts only where no word runs into it, as in `task-`.
const BARE_KEY: &[u8] = b"sk:";

/// A value behind a name: the rule, the name in small letters, and how the value goes on.
type Named = (&'static str, &'static [u8], fn(&[u8], usize) -> Option<usize>);

const NAMED: &[Named] = &[
    ("auth", b"authorization", |data, at| {
        let word = |name: &[u8]| {
            let end = at + name.len();
            data.get(at..end).filter(|word| word.eq_ignore_ascii_case(name)).and_then(|_| run_of(data, end, blank, 1))
        };
        if let Some(value) = word(b"bearer") {
            return secret_run(data, value, bearer, 8);
        }
        let value = word(b"basic")?;
        // A user and a password, or a key that somebody sends in their place. `Basic auth` is neither.
        padded(data, value, base64, 4).filter(|_| words_of_a_name(&data[value..run(data, value, bearer)], false) == 0)
    }),
    ("aws-secret", b"aws_secret_access_key", |data, at| padded(data, at, base64, 40)),
    ("aws-session", b"aws_session_token", |data, at| secret_run(data, at, base64, 16).map(|end| run(data, end, |b| b == b'='))),
    ("oauth-secret", b"client_secret", |data, at| {
        secret_run(data, at, |b| base64(b) || matches!(b, b'_' | b'~' | b'-'), 16).map(|end| run(data, end, |b| b == b'='))
    }),
    ("azure", b"accountkey", |data, at| padded(data, at, base64, 16)),
    ("npm-auth", b"_authtoken", |data, at| secret_run(data, at, bearer, 8)),
];

fn bearer(b: u8) -> bool {
    base64(b) || matches!(b, b'.' | b'_' | b'~' | b'=' | b'-')
}

/// A run of `class` and the `=` behind it.
fn padded(data: &[u8], at: usize, class: Class, min: usize) -> Option<usize> {
    Some(run(data, run_of(data, at, class, min)?, |b| b == b'='))
}

/// A run of `class` that is not the name of a secret.
fn secret_run(data: &[u8], at: usize, class: Class, min: usize) -> Option<usize> {
    let end = run_of(data, at, class, min)?;
    // Code has no quote before a name. What stands behind `Bearer` is no code.
    let in_code = data[..run_back(data, at, blank)].last().is_some_and(|b| b"=:,".contains(b));
    let value = &data[at..end];
    (random_looking(value) || is_hex_key(value) || words_of_a_name(value, in_code) < 2).then_some(end)
}

/// The words in names of secrets and in what stands for one in an example.
const ABOUT_SECRETS: &str = "access admin an api apikey app application arg args auth authentication authorization aws bearer \
    change char chars client code config credential credentials data env example fake from get here id insert key load me my name npm null oauth of \
    param params password placeholder process provider realm refresh replace request response sample secret secrets self session settings \
    store string test the this token type undefined uri url user value with your";

/// `clientSecretFromStore`, `store.oauth2Token`, `your_token_here`: at most one short number, and each word is one
/// about secrets. In code, a name that ends with one is enough: `github_client_secret`. 0: it may be a secret.
fn words_of_a_name(value: &[u8], in_code: bool) -> usize {
    let value = &value[..run_back(value, value.len(), |b| b == b'.')];
    let mut numbers = value.split(|b| !b.is_ascii_digit()).filter(|number| !number.is_empty());
    let number = numbers.next().is_none_or(|number| number.len() <= 2) && numbers.next().is_none();
    let ends = [value.first(), value.last()].into_iter().flatten().all(u8::is_ascii_alphabetic);
    if !number || !ends || !value.iter().all(|&b| word(b) || b == b'.') {
        return 0;
    }
    let words = value.split(|b| !b.is_ascii_alphabetic()).flat_map(|word| word.chunk_by(|a, b| a.is_ascii_uppercase() || b.is_ascii_lowercase()));
    let words: Vec<_> = words.map(<[u8]>::to_ascii_lowercase).collect();
    // Nobody writes `Correct_Horse_Token` in code.
    let title = value.windows(3).any(|three| three[0] == b'_' && three[1].is_ascii_uppercase() && three[2].is_ascii_lowercase());
    let last = words.last().is_some_and(|word| [&b"token"[..], b"secret", b"key", b"apikey", b"password"].contains(&&word[..]));
    let known = |word: &Vec<u8>| ABOUT_SECRETS.split_ascii_whitespace().any(|name| name.as_bytes() == word);
    if (in_code && last && !title) || words.iter().all(known) { words.len() } else { 0 }
}

/// All spans. First those of the text as it is, rule by rule and within a rule in the order of the text, then those
/// that only show when its wrapping is off. All places are those of the text as it is. `None`: it has too many
/// wrappings, so nobody knows what is in it.
pub(super) fn find(data: &[u8]) -> Option<Vec<Span>> {
    let mut out: Vec<Span> = Vec::new();
    let all = forms(data, |view| {
        let mut found = read(&view.text);
        for span in &mut found {
            (span.start, span.end) = view.origin(span.start, span.end);
            if span.rule == "pem" {
                span.rule = pem_rule(&data[span.start..]);
            }
        }
        // A span inside a known one says nothing new: whoever allows the known one has seen each of its bytes.
        let mut known: Vec<(usize, usize)> = out.iter().map(|span| (span.start, span.end)).collect();
        known.sort_unstable();
        let mut reach = 0;
        known.iter_mut().for_each(|(_, end)| {
            reach = reach.max(*end);
            *end = reach;
        });
        // All keys in one coded text have its place. To read it once for each of them would take too long.
        let mut places = HashSet::new();
        out.extend(found.into_iter().filter(|span| {
            let before = known.partition_point(|&(start, _)| start <= span.start);
            (before == 0 || known[before - 1].1 < span.end) && places.insert((span.rule, span.start, span.end, span.nameless))
        }));
    });
    all.then_some(out)
}

/// The name says how the head of the key is written.
fn pem_rule(key: &[u8]) -> &'static str {
    match &key[..key.len().min("-----BEGIN ".len())] {
        head if head.contains(&0) => "wide-pem",
        head if head.iter().any(|b| b"%+".contains(b)) => "pct-pem",
        _ => "pem",
    }
}

fn read(data: &[u8]) -> Vec<Span> {
    let mut out = Vec::new();
    prefixed(data, &mut out);
    let folded = data.to_ascii_lowercase();
    refresh_tokens(&folded, &mut out);
    named(data, &folded, &mut out);
    web_hooks(&folded, &mut out);
    json_web_tokens(data, &mut out);
    urls(data, &mut out);
    armor::pem(data, &mut out);
    armor::putty(data, &mut out);
    assignments(data, &folded, &mut out);
    encoded(data, &mut out);
    out
}

/// The end of the beginning of a key at `at`.
fn begins(data: &[u8], at: usize, prefix: &[u8]) -> Option<usize> {
    let text = data.get(at..at + prefix.len())?;
    text.iter().zip(prefix).all(|(&b, &sign)| b == if sign == b':' { b'-' } else { sign }).then_some(at + prefix.len())
}

/// The end of one of `keys` at `at`.
fn key_at(keys: &[Keys], data: &[u8], at: usize) -> Option<usize> {
    keys.iter().find_map(|&(prefixes, class, min)| {
        let value = prefixes.iter().find_map(|prefix| begins(data, at, prefix))?;
        if prefixes == [BARE_KEY] && at > 0 && token(data[at - 1]) {
            return None;
        }
        run_of(data, value, class, min)
    })
}

fn prefixed(data: &[u8], out: &mut Vec<Span>) {
    let mut first = [false; 256];
    let prefixes = PREFIXED.iter().flat_map(|(_, keys)| *keys).flat_map(|keys| keys.0);
    prefixes.for_each(|prefix| first[usize::from(prefix[0])] = true);
    // The key of one rule may start inside the key of another, so each rule has its own place to go on.
    let mut next = [0; PREFIXED.len()];
    for at in (0..data.len()).filter(|&at| first[usize::from(data[at])]) {
        for (&(rule, keys), next) in PREFIXED.iter().zip(&mut next) {
            if at >= *next && let Some(end) = key_at(keys, data, at) {
                *next = end;
                out.push(Span::new(rule, at, end));
            }
        }
    }
}

/// The end of what may stand between a name and its value: `": "`, ` = '`, `, "`.
fn separator(data: &[u8], at: usize) -> Option<usize> {
    let sign = run(data, skip_one(data, at, b"'\""), blank);
    data.get(sign).filter(|b| b":=,".contains(b))?;
    let quote = run(data, sign + 1, blank);
    Some(run(data, skip_one(data, quote, b"'\"`"), blank))
}

fn refresh_tokens(folded: &[u8], out: &mut Vec<Span>) {
    for at in memchr::memmem::find_iter(folded, b"1//0") {
        // `v1//0` and `https://host:1//0` are paths, but `refresh_token:1//0` is a value.
        let free = match folded[..at].split_last() {
            Some((b':', name)) => {
                let name = &name[..run_back(name, name.len(), blank)];
                let name = name.strip_suffix(b"'").or_else(|| name.strip_suffix(b"\"")).unwrap_or(name);
                name.strip_suffix(b"refresh_token").is_some_and(|rest| !rest.last().is_some_and(|&b| word(b)))
            }
            Some((&before, _)) => !base64(before) && before != b'-',
            None => true,
        };
        if free && let Some(end) = run_of(folded, at + 4, token, 40) {
            out.push(Span::new("oauth", at, end));
        }
    }
}

fn named(data: &[u8], folded: &[u8], out: &mut Vec<Span>) {
    for &(rule, name, value) in NAMED {
        let mut next = 0;
        for at in memchr::memmem::find_iter(folded, name) {
            if at < next || (at > 0 && word(folded[at - 1])) {
                continue;
            }
            let Some(start) = separator(folded, at + name.len()) else { continue };
            if let Some(end) = value(data, start) {
                next = end;
                out.push(Span::new(rule, start, end));
            }
        }
    }
}

fn web_hooks(folded: &[u8], out: &mut Vec<Span>) {
    let host = b"hooks.slack.com/services/";
    for at in memchr::memmem::find_iter(folded, host) {
        let Some(scheme) = [&b"https://"[..], b"http://"].into_iter().find(|scheme| folded[..at].ends_with(scheme)) else {
            continue;
        };
        let part = |start, min| run_of(folded, start, token, min);
        let slash = |end| after(folded, end, b"/");
        let path = part(at + host.len(), 2).and_then(slash).and_then(|start| part(start, 2)).and_then(slash);
        if let Some(end) = path.and_then(|start| part(start, 12)) {
            out.push(Span::new("hook", at - scheme.len(), end));
        }
    }
}

fn json_web_tokens(data: &[u8], out: &mut Vec<Span>) {
    let mut next = 0;
    for at in memchr::memmem::find_iter(data, b"eyJ") {
        if at < next || (at > 0 && word(data[at - 1])) {
            continue;
        }
        let head = run(data, at + 3, token);
        // What starts later in the same run ends with it too, so it cannot fare better.
        next = head;
        if head - at < 3 + 8 {
            continue;
        }
        let Some(claims) = after(data, head, b".eyJ") else { continue };
        let mut end = run(data, claims, token);
        let unsigned = end;
        while let Some(part) = after(data, end, b".") {
            end = run(data, part, token);
        }
        if end > unsigned {
            next = end;
            out.push(Span::new("jwt", at, end));
        }
    }
}

/// `://`, also with the slashes escaped as JSON may have them.
fn slashes(data: &[u8], colon: usize) -> Option<usize> {
    let slash = |at| after(data, skip_one(data, at, b"\\"), b"/");
    slash(colon + 1).and_then(slash)
}

/// Whether the whole text is a place to fill in: `${NAME}`, `{name}`, `$NAME`, `%s`, `<name>`, `[name]`.
fn is_template(text: &[u8]) -> bool {
    let between = |open: &[u8], close: u8| {
        text.strip_prefix(open).and_then(|rest| rest.split_last()).is_some_and(|(last, name)| *last == close && !name.contains(&close))
    };
    text == b"%s"
        || between(b"${", b'}')
        || between(b"{", b'}')
        || between(b"<", b'>')
        || between(b"[", b']')
        || text.strip_prefix(b"$").is_some_and(is_identifier)
}

fn is_identifier(text: &[u8]) -> bool {
    text.first().is_some_and(|&b| word(b) && !b.is_ascii_digit()) && text.iter().all(|&b| word(b))
}

fn login_byte(b: u8) -> bool {
    !space(b) && !matches!(b, b'/' | b'?' | b'#' | b'@' | b'"' | b'\'' | b'\\')
}

/// User and password in a URL. The span takes the host in, so that an exception holds for this host only.
fn urls(data: &[u8], out: &mut Vec<Span>) {
    let mut next = 0;
    for colon in memchr::memchr_iter(b':', data) {
        let Some(start) = slashes(data, colon) else { continue };
        let first = run_back(data, colon, |b| alnum(b) || matches!(b, b'+' | b'.' | b'-'));
        // A sign before it belongs to a diff or a list.
        let scheme = run(&data[..colon], first, |b| !b.is_ascii_alphabetic());
        if first < next || scheme == colon {
            continue;
        }
        let at = run(data, start, login_byte);
        let login = &data[start..at];
        let (user, password) = match memchr::memchr(b':', login) {
            Some(colon) => (&login[..colon], Some(&login[colon + 1..])),
            None => (login, None),
        };
        // The version and the checksum of an image in `docker://` are no login.
        let image = after(data, at, b"@sha256:").is_some_and(|sum| run(data, sum, |b| b.is_ascii_hexdigit()) == sum + 64);
        if user.is_empty() || password == Some(b"") || data.get(at) != Some(&b'@') || image {
            continue;
        }
        let Some(end) = host(data, at + 1) else { continue };
        // Two of them may overlap if the first one stands behind a sign.
        next = if scheme == first { end } else { at };
        let whole_key = || PREFIXED.iter().any(|(_, keys)| key_at(keys, user, 0) == Some(user.len()));
        let secret = password.is_some_and(|text| !is_template(text))
            || (user.len() >= 16 && !is_template(user) && (random_looking(user) || whole_key()));
        let local: [&[u8]; 3] = [b"localhost", b"127.0.0.1", b"[::1]"];
        if secret && !local.iter().any(|name| data[at + 1..end].eq_ignore_ascii_case(name)) {
            out.push(Span::new("url-cred", scheme, end));
        }
    }
}

fn host(data: &[u8], start: usize) -> Option<usize> {
    if let Some(address) = after(data, start, b"[") {
        return after(data, run_of(data, address, |b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'), 1)?, b"]");
    }
    let mut end = start;
    loop {
        end = run(data, end, |b| token(b) || b == b'.' || b >= 0x80);
        let escape = data.get(end..end + 3).is_some_and(|e| e[0] == b'%' && e[1..].iter().all(u8::is_ascii_hexdigit));
        if !escape {
            return (end > start).then_some(end);
        }
        end += 3;
    }
}

/// Whether the name says that its value is a secret: `password`, `db.api-key`, `github_token_key`.
fn telling(name: &[u8]) -> bool {
    let separator = |b: &u8| !alnum(*b);
    let ends = |name: &[u8]| {
        let words: [&[u8]; 7] = [b"password", b"passwd", b"secret", b"apikey", b"api_key", b"api-key", b"token"];
        words.iter().filter_map(|end| name.strip_suffix(*end)).any(|before| {
            // Before it stand whole words, each with one separator behind it.
            before.split_last().is_none_or(|(last, words)| separator(last) && words.split(separator).all(|word| !word.is_empty()))
        })
    };
    ends(name) || [&b"_key"[..], b"-key"].iter().filter_map(|end| name.strip_suffix(*end)).any(ends)
}

/// The name in `[name]` at the end of a line, and whether the line is nothing but the name of a section.
fn section(line: &[u8]) -> Option<(&[u8], bool)> {
    let head = trim(line).strip_suffix(b"]")?;
    let start = run_back(head, head.len(), |b| !matches!(b, b'[' | b']' | b'\r'));
    let before = head[..start].strip_suffix(b"[")?;
    let name = trim(&head[start..]);
    (start < head.len()).then(|| (name, trim(before).is_empty() && name.iter().all(|&b| token(b) || blank(b) || b == b'.')))
}

/// The content of a quoted text at `at`, and whether the quote that ends it is missing on this line. The letters of
/// `r"…"`, `b'…'` or `br#"…"#` may stand before it.
fn quoted(line: &[u8], at: usize) -> Option<(usize, usize, bool)> {
    let at = (at..at + 4).find(|&at| line.get(at).is_none_or(|b| !b"rRbBuUfFL@$#".contains(b)))?;
    let quote = *line.get(at).filter(|b| b"'\"`".contains(b))?;
    let mut end = at + 1;
    loop {
        end = run(line, end, |b| !matches!(b, b'\'' | b'"' | b'`' | b'\\' | b'\r'));
        match line.get(end) {
            Some(b) if *b == quote => return Some((at + 1, end, false)),
            Some(b'\\') if line.get(end + 1).is_some_and(|&b| b != b'\r') => end += 2,
            None | Some(b'\r') => return Some((at + 1, end, true)),
            Some(_) => end += 1,
        }
    }
}

fn plain(b: u8) -> bool {
    !space(b) && !matches!(b, b'\'' | b'"')
}

/// The end of a value without quotes that reaches to the end of its line. Only a password file has blanks in it.
fn unquoted(line: &[u8], start: usize, with_blanks: bool) -> Option<usize> {
    let mut end = run_of(line, start, plain, 1)?;
    let word = |end| run_of(line, end, blank, 1).and_then(|next| run_of(line, next, plain, 1));
    while with_blanks && let Some(more) = word(end) {
        end = more;
    }
    // A command of a shell may go on in the next line.
    let next = run(line, end, blank);
    if next > end && line.get(next) == Some(&b'#') {
        return Some(end);
    }
    let rest = skip_one(line, next, b"\\");
    // The quote belongs to a text that has this line in it, as JSON has a file.
    let in_text = line.get(end).is_some_and(|b| b"'\"".contains(b));
    (in_text || skip_one(line, rest, b"\r") == line.len()).then_some(end)
}

fn setting(line: &[u8]) -> bool {
    let line = &line[run(line, 0, |b| blank(b) || b"+->".contains(&b))..];
    let name = run(line, 0, |b| token(b) || b == b'.');
    trim(line).is_empty() || line[0] == b'#' || (name > 0 && line.get(run(line, name, blank)).is_some_and(|b| b"=:".contains(b)))
}

fn assignments(data: &[u8], folded: &[u8], out: &mut Vec<Span>) {
    let mut password_file = false;
    // The file may stand in a string, with something before its first line. Then it ends with its settings.
    let mut in_string = false;
    let mut start = 0;
    let mut block = false;
    for line in folded.split(|&b| b == b'\n') {
        let value = trim(&data[start..start + line.len()]);
        if std::mem::replace(&mut block, opens_block(line)) && !value.iter().any(|&b| blank(b)) && !is_code(value) && !is_address(value) && is_secret(value) {
            let from = start + run(line, 0, space);
            out.push(Span::new("assignment", from, from + value.len()));
        }
        in_string &= setting(line);
        let head = section(line);
        let known = head.is_some_and(|(name, _)| [&b"pypi"[..], b"testpypi", b"distutils", b"server-login"].contains(&name));
        let alone = head.is_some_and(|(_, alone)| alone);
        if alone {
            (password_file, in_string) = (known, false);
        }
        let found = values(&data[start..start + line.len()], line, password_file, in_string);
        in_string |= known && !alone;
        out.extend(found.into_iter().map(|span| Span { start: start + span.start, end: start + span.end, ..span }));
        start += line.len() + 1;
    }
}

/// Whether the value of a telling name is the next line, as in `api_key: |` of YAML.
fn opens_block(folded: &[u8]) -> bool {
    let line = trim(folded);
    let sign = run_back(line, line.len(), |b| b.is_ascii_digit() || b"+-".contains(&b));
    let Some(name) = line[..sign].strip_suffix(b"|").or_else(|| line[..sign].strip_suffix(b">")) else { return false };
    let Some(name) = trim(name).strip_suffix(b":") else { return false };
    let end = name.len() - usize::from(name.last().is_some_and(|b| b"'\"".contains(b)));
    let start = run_back(name, end, |b| token(b) || b == b'.');
    telling(&name[start..end])
}

/// The start of the value in `API_KEY: &str = "…"` or `token := "…"`, if `at` is behind the colon. Else `at`.
fn value_behind_type(line: &[u8], at: usize) -> usize {
    let sign = run(line, at, |b| word(b) || b"&<>[]|?*.' ".contains(&b));
    let value = after(line, sign, b"=").map(|end| run(line, end, blank));
    value.filter(|&value| quoted(line, at).is_none() && quoted(line, value).is_some()).unwrap_or(at)
}

/// The quotes that end a text, if the first one of the line begins one.
fn closing_quotes(line: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut open = None;
    let mut at = 0;
    while let Some(&b) = line.get(at) {
        match open {
            _ if b == b'\\' => at += 1,
            None if b"'\"`".contains(&b) => open = Some(b),
            Some(quote) if quote == b => {
                out.push(at);
                open = None;
            }
            _ => {}
        }
        at += 1;
    }
    out
}

/// Whether code goes on as behind a text, `, name=` or ` + name`, with no key in it. The line may begin inside of a text,
/// so the quote alone does not say it.
fn goes_on(text: &[u8]) -> bool {
    text.get(run(text, 0, blank)).is_none_or(|b| b",;)]}+.:|&?%".contains(b))
        && !text.split(|&b| b == b'=' || !bearer(b)).any(is_secret)
}

/// The secrets behind the names of one line. `folded` is the line in small letters.
fn values(line: &[u8], folded: &[u8], password_file: bool, in_string: bool) -> Vec<Span> {
    let mut out = Vec::new();
    // How far a value without quotes was read, and whether it was the rest of the line. Nothing begins inside of it.
    let (mut read_to, mut whole) = (0, false);
    let closing = std::cell::LazyCell::new(|| closing_quotes(line));
    let indent = run(line, 0, space);
    for sign in memchr::memchr2_iter(b'=', b':', folded) {
        let end = run_back(folded, sign, blank);
        let end = end - usize::from(folded[..end].last().is_some_and(|b| b"'\"".contains(b)));
        let start = run_back(folded, end, |b| token(b) || b == b'.');
        // The sign of a diff, of a list or of an argument.
        let start = run(folded, start, |b| b == b'-').min(end);
        let name = &folded[start..end];
        // A name in a value counts too: where a value seems to end depends on quotes that may belong to other texts.
        if !telling(name) {
            continue;
        }
        // Without quotes only `name = value` on a line of its own, in a comment or in another text is a value. Elsewhere it is code.
        let before = trim_end(&folded[indent..start]);
        let alone = sign >= read_to && (before == b"export" || before.last().is_none_or(|b| b"-+>#/*='\"".contains(b)));
        let password = !whole && (password_file || in_string) && name.starts_with(b"password") && folded[sign] == b'=';
        let at = value_behind_type(folded, run(folded, sign + 1, blank));
        // A command of a shell stands in the same signs as a text of JavaScript.
        let code = |from: usize, to: usize, open| {
            line[from - 1] == b'`' && (open || line[from..to].iter().any(|&b| blank(b)) || is_member(&line[from..to]))
        };
        let in_quotes = quoted(line, at).filter(|&(from, to, open)| !code(from, to, open));
        // `"Password: ", check=` has the name inside of a text and code behind it.
        if in_quotes.is_some_and(|(from, to, _)| goes_on(&line[from..to]) && closing.binary_search(&(from - 1)).is_ok()) {
            continue;
        }
        let bare = if alone && in_quotes.is_none() {
            (read_to, whole) = (run(line, at, plain), whole || password);
            unquoted(line, at, password)
        } else {
            None
        };
        let Some((from, to, nameless)) = in_quotes.or_else(|| Some((at, bare?, false))) else { continue };
        let value = &line[from..to];
        // A string with a letter before it may be raw. Then a backslash in it may be one of a path or of a pattern, and where
        // the escapes were read, a control sign or the end of the line may stand for it.
        let cut = |b: &u8| *b == b'\\' || *b < b' ';
        let raw = in_quotes.is_some() && from > at + 1 && (nameless || value.iter().any(cut));
        let secret = || match in_quotes {
            Some(_) if raw => value.split(cut).map(literal).any(|part| is_secret(&part) && !is_file_name(&part)),
            Some(_) => is_secret(&literal(value)),
            None => !is_code(value) && is_secret(value),
        };
        // Code that writes such a file has names and signs there, and an example has `<token>`. `$ecret` may be a password.
        let example = || {
            let lower = value.iter().any(u8::is_ascii_lowercase);
            is_template(value) && !value.iter().any(u8::is_ascii_digit) && value[0] != b'[' && !(value[0] == b'$' && lower && value[1] != b'{')
        };
        // `password = os.getenv("P")` is code below such an example. The value ends at the quote.
        let call = || {
            let name = value.strip_suffix(b"(").or_else(|| value.strip_suffix(b"["));
            in_quotes.is_none() && line.get(to).is_some_and(|b| b"'\"".contains(b)) && name.is_some_and(|name| name.split(|&b| b == b'.').all(is_identifier))
        };
        let real = || !call() && if password_file { !example() } else { value.iter().any(|&b| alnum(b)) && !is_template(value) };
        if password && !value.is_empty() && real() {
            out.push(Span { nameless, ..Span::new("pypirc", from, to) });
        } else if secret() && !is_address(value) {
            out.push(Span { nameless, ..Span::new("assignment", from, to) });
        }
    }
    out
}

fn is_address(value: &[u8]) -> bool {
    let begins = |text: &[u8]| value.get(..text.len()).is_some_and(|head| head.eq_ignore_ascii_case(text));
    begins(b"/") || begins(b"http://") || begins(b"https://") || begins(b"arn:")
}

/// Whether a value under a telling name is a random one, and no number of a record.
fn is_secret(value: &[u8]) -> bool {
    if value.len() < 16 || is_uuid(value) || is_checksum(value) || is_sentence(value) {
        return false;
    }
    is_hex_key(value) || random_looking(value)
}

fn is_hex_key(value: &[u8]) -> bool {
    let mut digits = [false; 256];
    value.iter().for_each(|b| digits[usize::from(b.to_ascii_lowercase())] = true);
    value.iter().all(u8::is_ascii_hexdigit) && digits.iter().filter(|&&seen| seen).count() >= 8
}

/// The text without `${NAME}`, `$NAME`, `{name}`, `(name)`, `<name>` and `[name]`. A sign that opens nothing stays.
fn literal(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let pairs: [(u8, Class); 4] = [(b'{', |b| b != b'}'), (b'(', |b| b != b')'), (b'<', |b| b != b'>'), (b'[', |b| b != b']')];
    // Behind the last closing sign nothing is closed. A search for each opening one would take too long.
    let pairs = pairs.map(|(open, inside)| (open, inside, run_back(text, text.len(), inside)));
    let mut at = 0;
    while let Some(&b) = text.get(at) {
        let inner = at + usize::from(b == b'$');
        if let Some(&(_, inside, last)) = pairs.iter().find(|(open, ..)| text.get(inner) == Some(open)) {
            if inner < last {
                at = run(text, inner, inside) + 1;
                continue;
            }
            if inner > at {
                // A quote inside `$(call "name")` ends the text here. The rest is code.
                break;
            }
        }
        if inner > at && text.get(inner).is_some_and(|&b| word(b) && !b.is_ascii_digit()) {
            at = run(text, inner, word);
        } else {
            out.push(b);
            at += 1;
        }
    }
    out
}

/// `sha512-…` in base64 or `sha256:…` in hex, as lock files have them.
fn is_checksum(value: &[u8]) -> bool {
    let sums = [(&b"sha1"[..], 20_usize), (b"sha256", 32), (b"sha384", 48), (b"sha512", 64)];
    sums.iter().filter_map(|&(name, bytes)| Some((value.strip_prefix(name)?.split_first()?, bytes))).any(|((sign, sum), bytes)| match sign {
        b'-' => sum.len() == bytes.div_ceil(3) * 4 && run(sum, 0, base64) == (bytes * 4).div_ceil(3),
        b':' => sum.len() == bytes * 2 && sum.iter().all(u8::is_ascii_hexdigit),
        _ => false,
    })
}

/// The words that people use to say how a password has to be.
const ABOUT_PASSWORDS: &str = "a an and are at auth be between by can case char character characters chars contain contains digit digits enter \
    for have in invalid is it least length letter letters long longer lower lowercase max maximum min minimum more must no not number numbers \
    of one or password passwords provided required should special symbol symbols than the to token upper uppercase use valid with your zeichen";
/// The same in Chinese, Japanese and Korean, which have no blanks between words.
const ABOUT_PASSWORDS_ASIAN: [&str; 37] = [
    "密码", "密碼", "长度", "長度", "至少", "最少", "必须", "必須", "需要", "字符", "字元", "字母", "数字", "數字", "以上", "以内", "以下", "为", "个", "個", "位",
    "パスワード", "文字", "入力", "してください", "は", "で", "を", "비밀번호", "최소", "이상", "이하", "는", "은", "자", "，", "。",
];

/// A text that only says how a password has to be. One other word, a long number or a row of capitalized words, and it
/// may be a password that somebody remembers.
fn is_sentence(value: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(value) else { return false };
    let latin = ABOUT_PASSWORDS_ASIAN.iter().fold(text.to_owned(), |text, word| text.replace(word, " "));
    let words: Vec<&str> = latin.split(|c: char| !c.is_ascii_alphanumeric()).filter(|word| !word.is_empty()).collect();
    let (numbers, names): (Vec<&str>, Vec<_>) = words.iter().partition(|word| word.bytes().all(|b| b.is_ascii_digit()));
    let known = |word: &&str| ABOUT_PASSWORDS.split_ascii_whitespace().any(|name| name.eq_ignore_ascii_case(word));
    let capitals = |three: &[&str]| three.iter().all(|word| word.starts_with(|c: char| c.is_ascii_uppercase()));
    let signs = latin.chars().filter(|c| !c.is_ascii_alphanumeric() && *c != ' ').count();
    names.iter().all(known) && !words.windows(3).any(capitals) && numbers.concat().len() <= 6
        && signs <= words.len() && latin.is_ascii() && (latin != text || !names.is_empty())
}

/// `data_files_of_bundle_2026v1`: more than half of it are plain words, and the others are short.
fn is_file_name(text: &[u8]) -> bool {
    let plain = |word: &[u8]| word.iter().skip(1).all(u8::is_ascii_lowercase) && word[0].is_ascii_alphabetic();
    let words: Vec<&[u8]> = text.split(|&b| !alnum(b)).filter(|word| !word.is_empty()).collect();
    words.iter().filter(|word| plain(word)).count() * 2 > words.len() && words.iter().all(|word| plain(word) || word.len() <= 8)
}

fn is_uuid(value: &[u8]) -> bool {
    value.len() == 36
        && value.iter().enumerate().all(|(at, b)| if matches!(at, 8 | 13 | 18 | 23) { *b == b'-' } else { b.is_ascii_hexdigit() })
}

/// `settings.SECRET_KEY`, or anything with a call or an index.
fn is_code(value: &[u8]) -> bool {
    value.iter().any(|b| b"([{<$".contains(b)) || (value.contains(&b'.') && value.split(|&b| b == b'.').all(is_identifier))
}

/// `process.env.API_KEY_2`, but not a key with something before a dot.
fn is_member(value: &[u8]) -> bool {
    value.contains(&b'.') && value.split(|&b| b == b'.').all(|part| is_identifier(part) && !random_looking(part))
}

/// Keys in base64 on one line, whatever else is coded with them. The other forms come out with the wrapping.
fn encoded(data: &[u8], out: &mut Vec<Span>) {
    let mut at = 0;
    while at < data.len() {
        let end = run(data, at, base64);
        if end - at >= 48 && let Some(rule) = encoded_rule(&data[at..end]) {
            out.push(Span::new(rule, at, skip_one(data, skip_one(data, end, b"="), b"=")));
        }
        at = end + 1;
    }
}

fn encoded_rule(text: &[u8]) -> Option<&'static str> {
    let mut text = decoded(text);
    text.retain(|b| !matches!(b, b'\r' | b'\n'));
    if memchr::memmem::find(&text, b"PRIVATE KEY-----").is_some() {
        return Some("b64-pem");
    }
    let mut keys = Vec::new();
    prefixed(&text, &mut keys);
    (!keys.is_empty()).then_some("b64-gh")
}
