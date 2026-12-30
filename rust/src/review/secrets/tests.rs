//! Every secret here is made up. They are put together from parts, so that no search for secrets stops at this file.
use super::*;
use crate::review::chars::LOOKED_AT;

const FILL: &str = "q7Zx9KpL2mNv8RtY3wBc5DfG6hJk1MnP4sQrTuVw";
const UNSIGNED: &str = concat!("eyJhbGciOiJub25l", ".eyJzdWIiOiIxIn0.");

fn key() -> String {
    format!("ghp_{}", &FILL[..36])
}

/// A key in armour with `end` as line break.
fn pem(end: &str) -> String {
    ["-----BEGIN RSA PRIVATE ", "KEY-----", end, "MIIEsynthetic", FILL, end, "-----END RSA PRIVATE ", "KEY-----"].concat()
}

fn wide(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Plain base64 without padding.
fn encode(text: &[u8]) -> String {
    let letters: Vec<u8> = (b'A'..=b'Z').chain(b'a'..=b'z').chain(b'0'..=b'9').chain(*b"+/").collect();
    let letter = |four: usize, bits: u32| char::from(letters[(bits >> (18 - 6 * four)) as usize & 63]);
    text.chunks(3)
        .flat_map(|three| {
            let bits = (0..3).fold(0, |bits, at| bits << 8 | u32::from(three.get(at).copied().unwrap_or(0)));
            (0..=three.len()).map(move |four| (four, bits))
        })
        .map(|(four, bits)| letter(four, bits))
        .collect()
}

fn found(data: impl AsRef<[u8]>) -> Vec<(&'static str, String)> {
    let data = data.as_ref();
    let text = |span: &Span| String::from_utf8_lossy(&data[span.start..span.end]).into_owned();
    spans::find(data).unwrap().iter().map(|span| (span.rule, text(span))).collect()
}

fn refusal(data: impl AsRef<[u8]>, place: impl Into<Place>) -> String {
    let error = clear(data.as_ref(), place, &BTreeSet::new()).unwrap_err();
    assert_eq!(error.code, REFUSED);
    error.message
}

/// A rule, the text before its secret, the secret and the text behind it.
fn samples() -> Vec<(&'static str, String, String, &'static str)> {
    let long = FILL.repeat(2);
    let upper = FILL.to_uppercase();
    let mut out = Vec::new();
    let mut add = |rule, before: &str, secret: String, after| out.push((rule, before.to_owned(), secret, after));
    for (rule, prefix) in [
        ("github", "ghp_"), ("github", "gho_"), ("github", "ghu_"), ("github", "ghs_"), ("github", "ghr_"), ("github", "github_pat_"),
        ("anthropic", "sk-ant-"), ("openai", "sk-proj-"), ("openai", "sk-svcacct-"), ("openai", "sk-admin-"), ("google", "AIza"),
        ("stripe", "sk_live_"), ("stripe", "sk_test_"), ("stripe", "rk_live_"), ("stripe", "rk_test_"), ("stripe-hook", "whsec_"),
        ("slack", "xoxa-"), ("slack", "xoxb-"), ("slack", "xoxo-"), ("slack", "xoxp-"), ("slack", "xoxr-"), ("slack", "xoxs-"),
        ("slack", "xoxe-"), ("slack", "xapp-"), ("pypi", "pypi-AgE"), ("gitlab", "glpat-"), ("npm", "npm_"), ("hf", "hf_"), ("openrouter", "sk-or-v1-"),
        ("oauth", "ya29."),
    ] {
        add(rule, "left_", format!("{prefix}{FILL}"), "!");
    }
    add("aws", "left_", format!("AKIA{upper}"), "!");
    add("aws", "left_", format!("ASIA{upper}"), "!");
    add("age", "left_", format!("AGE-SECRET-KEY-1{}", "X".repeat(58)), "!");
    add("openai", "k=", format!("sk-{FILL}"), "!");
    add("oauth", "k=", format!("1//0{FILL}x"), "!");
    add("oauth", "refresh_token:", format!("1//0{FILL}x"), "!");
    add("auth", "Authorization: ", format!("Bearer {FILL}"), "\n");
    add("auth", ".header(\"Authorization\", \"", format!("Basic {}", encode(b"admin:synthetic")), "\")");
    add("aws-secret", "aws_secret_access_key = ", FILL.into(), "\n");
    add("aws-session", "AWS_SESSION_TOKEN=", FILL.into(), "\n");
    add("oauth-secret", "CLIENT_SECRET=", FILL.into(), "\n");
    add("azure", "AccountKey=", format!("{long}=="), ";");
    add("npm-auth", "//r/:_authToken=", FILL.into(), "\n");
    add("hook", "url: ", format!("https://hooks.slack.com/services/T00000000/B00000000/{FILL}"), "\"");
    add("jwt", "t=", format!("{UNSIGNED}sig{FILL}.extra"), " ");
    add("jwt", "t=", UNSIGNED.into(), " ");
    add("url-cred", "dsn=", format!("postgres://svc:{FILL}@db.internal"), ":5432/x");
    add("url-cred", "", format!("https://{FILL}@git.internal"), "/r.git");
    add("url-cred", "{\"url\":\"", ["https:\\/\\/user:", "password@h%C3%A4st"].concat(), "/v1\"}");
    add("pem", "k = \"", pem("\n"), "\"");
    add("pem", "k = \"", pem("\r\n"), "\"");
    add("pem", "k = \"", pem("\\n"), "\"");
    add("pct-pem", "k=", pem("%0A").replace(' ', "%20"), "&");
    add("pct-pem", "k=", pem("%0d%0a").replace(' ', "+"), "&");
    add("ppk", "PuTTY-User-Key-File-3: ssh-ed25519\n", format!("Private-Lines: 1\n{FILL}"), "\nPrivate-MAC: 1");
    add("b64-gh", "data: ", encode(format!("x-access-token:{}", key()).as_bytes()), "=\n");
    add("b64-pem", "data: ", encode(pem("\n").as_bytes()), "\n");
    for name in ["password", "db.passwd", "SECRET", "api_key", "x-api-key", "apikey", "github_token", "token_key"] {
        add("assignment", &format!("{{\"{name}\" : '"), FILL.into(), "'}");
        add("assignment", &format!("a: 1\n  export {name}="), FILL.into(), " \r\nb: 2");
    }
    add("assignment", "- password: ", "00112233445566778899aabbccddeeff".into(), "");
    add("assignment", "token='", "0123456700000000".into(), "'");
    add("assignment", "token='", ["Tr0ub4dor&3", "-synthetic"].concat(), "'");
    add("pypirc", "[pypi]\nusername = u\npassword = ", "plain value".into(), "\r\n");
    add("pypirc", " [ TestPyPI ] \nPassword=\"", "plain".into(), "\"");
    out
}

#[test]
fn finds_each_kind_of_secret_and_exactly_its_text() {
    for (rule, before, secret, after) in samples() {
        let text = [&before, &secret, after].concat();
        // The padding belongs to the text that an exception names.
        let secret = if rule == "b64-gh" { secret + "=" } else { secret };
        assert!(found(&text).contains(&(rule, secret.clone())), "{rule}: {text}\n{:?}", found(&text));
        let message = refusal(&text, "entry");
        assert!(message.contains(&format!("{rule} in entry:")) && !message.contains(&secret), "{message}");
        assert!(!message.contains(&sha256(secret.as_bytes())), "a plain digest lets others try out passwords");
        let allowed = names(text.as_bytes()).unwrap();
        assert!(allowed.contains(&format!("{rule}:{}", sha256(secret.as_bytes()))));
        clear(text.as_bytes(), "entry", &allowed).unwrap();
    }
    let rules: BTreeSet<_> = samples().iter().map(|sample| sample.0).chain(["wide-pem"]).collect();
    assert_eq!(rules, BTreeSet::from(spans::RULES), "a rule without a sample, or one that the allowlist does not know");
}

#[test]
fn lets_code_templates_and_examples_pass() {
    let short = |prefix: &str, count: usize| format!("{prefix}{}!", "a".repeat(count));
    let mut texts: Vec<String> = [
        "token = os.getenv(\"API_TOKEN_V2\")", "password = os.environ[\"DB_PASS_1\"]", "token: Uint8Array<ArrayBuffer>",
        "token = settings.SECRET_KEY_9Ab.Zz", "token = \"550e8400-e29b-41d4-a716-446655440000\"", "password=${DB_PASSWORD_1x}",
        "token = \"https://oauth2.googleapis.com/token\"", "token = \"arn:aws:secretsmanager:us-east-1:123456789012:x\"",
        "[service]\npassword = plain value", "PuTTY-User-Key-File-3: ssh-ed25519", "ssh://claude-agent-deploy@host/repo",
        "keyJsonSchema.properties.id", "https://user:{PASS}@host/repo", "https://user:${PASS}@host", "https://user:$VAR@host",
        "https://user:%s@host", "https://user:<password>@host", "https://user:[password]@host", "http://user:x@[::1]/",
    ]
    .map(String::from)
    .into();
    for (prefix, least) in [
        ("ghp_", 36), ("github_pat_", 22), ("sk-ant-", 20), ("sk-proj-", 20), ("k=sk-", 32), ("AIza", 35), ("sk_test_", 16),
        ("xoxb-", 10), ("glpat-", 20), ("npm_", 36), ("hf_", 20), ("sk-or-v1-", 32), ("whsec_", 16), ("ya29.", 16), ("1//0", 40),
        ("Authorization: Bearer ", 8), ("client_secret=", 16), ("_authToken=", 8),
    ] {
        texts.push(short(prefix, least - 1));
        assert!(!found(short(prefix, least)).is_empty(), "{prefix} with {least}: the sample above proves nothing");
    }
    texts.push(format!("x_sk-{FILL}"));
    texts.push(format!("v1//0{FILL}x https://h:1//0{FILL}x"));
    texts.push(format!("https://user:{FILL}@LOCALHOST/repo"));
    texts.push(format!("password_hash={FILL} mypassword='{FILL}' f(token={FILL})"));
    texts.push(format!("a__token='{FILL}' _token='{FILL}' token='A1aaaaaaA1aaaaaa'"));
    texts.push(format!("Private-Lines: 1\n{FILL}"));
    texts.push(pem("\n").replace("PRIVATE", "PUBLIC"));
    for text in &texts {
        assert_eq!(found(text), [], "{text}");
    }
    for own in [include_str!("tests.rs"), include_str!("../secrets.rs"), include_str!("../spans.rs"), include_str!("../armor.rs"), include_str!("../unfold.rs"), include_str!("forms.txt")] {
        assert_eq!(found(own), []);
    }
}

#[test]
fn an_exception_holds_for_the_whole_secret_only() {
    let cut = |text: &str| text.rsplit_once('\n').unwrap().0.to_owned();
    let other = FILL.replace("Vw", "Vx");
    for (rule, one, two) in [
        ("pem", pem("\n"), pem("\n").replace(FILL, &other)),
        ("url-cred", format!("https://u:{FILL}@one"), format!("https://u:{FILL}@two")),
        ("github", format!("ghp_{FILL}"), format!("ghp_{other}")),
    ] {
        let allowed = names(one.as_bytes()).unwrap();
        clear(one.as_bytes(), "one", &allowed).unwrap();
        assert!(clear(two.as_bytes(), "two", &allowed).unwrap_err().message.contains(rule));
    }
    let allowed = names(&wide(&pem("\r\n"))).unwrap();
    assert!(allowed.iter().all(|name| name.starts_with("wide-pem:")) && allowed.len() == 1, "{allowed:?}");
    clear(&wide(&pem("\r\n")), "wide", &allowed).unwrap();

    // What is left of a key says nothing about the rest, so no exception can name it.
    let putty = format!("PuTTY-User-Key-File-3: x\nPrivate-Lines: 2\n{FILL}");
    let big_endian: Vec<u8> = cut(&pem("\n")).encode_utf16().flat_map(u16::to_be_bytes).collect();
    let quote = format!("password=\"{FILL}");
    for text in [cut(&pem("\n")).into(), cut(&cut(&pem("\n"))).into(), wide(&cut(&pem("\n"))), big_endian, putty.into(), quote.into()] {
        assert_eq!(names(&text).unwrap(), BTreeSet::new(), "{}", text.escape_ascii());
        refusal(&text, "cut");
    }
    let head = cut(&cut(&pem("\n")));
    let allowed = BTreeSet::from([format!("pem:{}", sha256(head.as_bytes()))]);
    assert!(clear(head.as_bytes(), "head", &allowed).is_err());
    // The first lines of a wrapped key are those of many keys, and an escape may hide that a token goes on.
    let coded = encode(pem("\n").as_bytes());
    let (one, two) = (format!("{}\n{}", &coded[..64], &coded[64..]), format!("{}\n{}Q", &coded[..64], &coded[64..]));
    assert!(clear(two.as_bytes(), "two", &names(one.as_bytes()).unwrap()).is_err());
    let longer = format!("{}\\u0041", key());
    assert!(clear(longer.as_bytes(), "longer", &names(key().as_bytes()).unwrap()).is_err());
    let wrong_rule = BTreeSet::from([format!("aws:{}", sha256(key().as_bytes()))]);
    assert!(clear(key().as_bytes(), "key", &wrong_rule).is_err());
}

#[test]
fn a_key_that_was_cut_off_goes_as_far_as_its_lines() {
    let head = ["-----BEGIN RSA PRIVATE ", "KEY-----"].concat();
    let body = format!("{head} \t\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\n\tQUJDREVGRw== \t\n  SElaS0w=");
    assert_eq!(found(format!("{body} \n\nnot a key")), [("pem", body.clone() + " ")]);
    let percent = format!("{}%0d%0a%09QUJD%2bREVG%3d%3D", head.replace(' ', "%20"));
    assert_eq!(found(format!("k={percent}%20%0A&x")), [("pct-pem", percent + "%20")]);
    let text = format!("{head}\r\n QUJD=");
    let hits = spans::find(&wide(&format!("{text}\n\n-"))).unwrap();
    assert_eq!(hits, [Span::cut("wide-pem", 0, 2 * text.len())]);
    // The end of another key does not close this one.
    let two = pem("\n").replace(FILL, &["\n-----END EC PRIVATE ", "KEY-----\n"].concat());
    assert_eq!(found(&two), [("pem", two.clone())]);
    // Markers may share their dashes.
    let close = format!("-----END EC PRIVATE KEY{}", pem("\n"));
    assert_eq!(found(&close), [("pem", pem("\n"))]);
    // A new key begins before the first one ends.
    assert_eq!(found(format!("{body}\n{}", pem("\n"))), [("pem", body.clone()), ("pem", pem("\n"))]);
    let many = format!("PuTTY-User-Key-File-2: x\nPrivate-Lines: 00000000\n{FILL}\n{FILL}\n");
    assert_eq!(found(&many).len(), 1);
    assert_eq!(found(many.replace("00000000", "0")), []);
}

#[test]
fn wrong_padding_does_not_hide_a_key() {
    let texts = ["xx", "x", ""].map(|before| encode(format!("{before}{}", key()).as_bytes()));
    for text in texts {
        for padding in ["", "=", "==", "==="] {
            assert_eq!(found(format!("'{text}{padding}'")).first().map(|hit| hit.0), Some("b64-gh"), "{text}{padding}");
        }
    }
}

#[test]
fn names_the_lines_in_order_and_stops_after_some_of_one_rule() {
    let text = format!("{}sk-ant-{FILL}", (key() + "\n").repeat(20));
    let message = refusal(&text, "many");
    let lines: Vec<&str> = message.strip_prefix("secret detected: ").unwrap().split("; ").collect();
    let mut expected: Vec<String> = (1..=16).map(|line| format!("github in many:{line} (sha256=")).collect();
    expected.push("anthropic in many:21 (sha256=".into());
    assert!(lines.len() == 17 && lines.iter().zip(&expected).all(|(line, start)| line.starts_with(start)), "{message}");
    let digests: BTreeSet<&str> = lines.iter().map(|line| line.split('=').next_back().unwrap()).collect();
    assert_eq!(digests.len(), 2, "one secret shows as one within a run");
    let message = refusal(format!("client_secret={FILL}\n{}", key()), "two");
    assert!(message.contains("; oauth-secret in two:1 ") && message.contains("; github in two:2 "), "{message}");
}

#[test]
fn refuses_a_text_that_is_too_long_to_search() {
    let mut text = vec![b'a'; MAX_BYTES];
    clear(&text, "x", &BTreeSet::new()).unwrap();
    text.push(b'a');
    assert!(refusal(&text, "x").contains("8388608 byte limit"));
}

#[test]
fn finds_a_value_of_the_environment_in_each_form() {
    let leak = |data: &str, value: &str| check_no_env_leak(data.as_bytes(), &[b"1234567".to_vec(), value.into()], "report");
    let canary = "CANARY-9f8e7d6c5b";
    let message = leak(&format!("line\nleaked: {canary}"), canary).unwrap_err().message;
    assert!(message.starts_with("secret detected: env-leak in report:2 (sha256=") && !message.contains(canary), "{message}");
    assert!(leak("has CANARY-TRIM here", " \u{b}CANARY-TRIM\n").is_err());
    let hard = "CANARY-\"Q\"\\B\nä\u{1f511}\u{7f}";
    let value = |text: &str| text.to_owned();
    assert!(leak(&value(r#"{"x":"CANARY-\"Q\"\\B\nä🔑"#).replace("🔑", "\u{1f511}\u{7f}"), hard).is_err());
    assert!(leak(r#"{"x":"CANARY-\"Q\"\\B\n\u00e4\ud83d\udd11\u007f"}"#, hard).is_err());
    leak("1234567 and abc stand here", "   abc   ").unwrap();
    let raw = [b"\xff\xfe".as_slice(), canary.as_bytes()].concat();
    assert!(check_no_env_leak(&raw, std::slice::from_ref(&raw), "report").is_err());
}

#[test]
fn the_keyed_digest_is_hmac_sha256() {
    // RFC 4231, case 1, with its key of 20 bytes filled up as HMAC does.
    let mut key = [0; 32];
    key[..20].fill(0x0b);
    assert_eq!(hmac(&key, &[b"Hi ", b"There"]), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
}

#[test]
fn the_work_grows_with_the_length_of_the_text_only() {
    let mut atoms: Vec<Vec<u8>> = [
        "AKIA", "AKIA!", "ghp_", "sk-ant-", "sk-", "xoxb-", "1//0", "eyJ", "eyJ-", "-eyJabcdefgh", ".eyJabcdefgh", "a://", "a:", "://a:b@c ",
        "https:\\/\\/u", "a@b:", "http://u:p", "%41", "-----BEGIN ", "-----BEGIN A", "-----BEGIN%20", "-----BEGIN PRIVATE KEY#\n",
        "-----BEGIN PRIVATE KEY#\nMIIE", "PuTTY-User-Key-File-3:\nPrivate-Lines: 9999999\nQUJD\n", "password", "a_", "a.", "password=",
        "password='", "password=\"\\", "token=\"a' ", "token = ", "token=a ", "[pypi]\n", "[", "authorization: bearer ", "client_secret=",
        "aws_session_token \t", "refresh_token:", "hooks.slack.com/services/", "=", " ", "'", "\n", "A", "0",
        "\\u0041", "\\\\n+ ", "%41", "A\0", "+ -> ", "QUJD\n", "QUJDQUJDQUJD\n", "4142434445\n", "/QUJD", "\r", "\\\r-", "token=\"A1$", "(<[{$a",
    ]
    .map(|atom| atom.replace('#', "-----").into_bytes())
    .into();
    atoms.push(wide("-----BEGIN A"));
    atoms.push(wide(&pem("\n")));
    let work = |start: &str, atom: &[u8], bytes: usize| {
        LOOKED_AT.set(0);
        let text: Vec<u8> = start.bytes().chain(atom.iter().copied().cycle().take(bytes)).collect();
        let _ = spans::find(&text);
        LOOKED_AT.get()
    };
    for atom in atoms {
        for start in ["", "token=\""] {
            let (short, long) = (work(start, &atom, 16 << 10), work(start, &atom, 64 << 10));
            assert!(long <= 5 * short + 1000, "{start}{:?}: {short} for a quarter, {long} for all", String::from_utf8_lossy(&atom));
        }
    }
}

/// Bytes that a search looks at in a line of `bytes` that repeats `piece`, the first half of it `before` instead.
fn work(before: &[u8], piece: &[u8], bytes: usize) -> usize {
    let half = |part: &[u8]| part.iter().copied().cycle().take(bytes / 2).collect::<Vec<_>>();
    LOOKED_AT.set(0);
    let _ = spans::find(&[half(before), half(piece)].concat());
    LOOKED_AT.get()
}

#[test]
fn no_sign_that_repeats_makes_the_work_for_a_long_line_grow() {
    let grows = |before: &[u8], piece: &[u8], sizes: &[usize]| {
        let work: Vec<_> = sizes.iter().map(|&size| work(before, piece, size)).collect();
        let shown = [before, piece].map(String::from_utf8_lossy);
        assert!(work.windows(2).all(|two| two[1] <= 5 * two[0] + 1000), "{shown:?}: {work:?} for {sizes:?}");
    };
    let signs = b"+-/=\\%\"'`:.,@#>*<|&$ \t\r\n\0{[(_A0x\xff";
    for a in signs {
        grows(&[*a], &[*a], &[2 << 10, 8 << 10, 32 << 10]);
        for b in signs {
            grows(&[*a, *b], &[*a, *b], &[2 << 10, 8 << 10]);
        }
    }
    let pieces = ["A+++++++", "QUJDQUJDQUJDQUJD+++++++Q", "+++++++/", "-+/", "0://", "token=", "\"QUJD\"+", "QU\"\nr"];
    for piece in pieces {
        for before in [piece, " ", "+", "-", "/", "A"] {
            grows(before.as_bytes(), piece.as_bytes(), &[2 << 10, 8 << 10, 32 << 10]);
        }
    }
}

#[test]
fn a_row_of_plus_signs_hides_no_coded_key() {
    let code = encode(["AK", "IA", "QWERTYUIOPASDFGH"].concat().as_bytes());
    // Of a longer line, another rule reads the whole row.
    for count in 0..=10 {
        let row = "+".repeat(count);
        let long = "+".repeat(count.max(7));
        for (before, shown) in [
            (format!("# {row}"), ""),
            (format!("\"{row}"), ""),
            // Behind other letters of base64, only a long row says that something new begins.
            (format!("x{long}"), ""),
            (format!("# +++++++ab{long}"), ""),
            (format!("-x{long}"), ""),
            // Dashes at the start of a line take the first place. Then the text begins where the row is long enough.
            (format!("-----x{long}/"), &format!("{}/", &long[7..])),
            // A path before the key belongs to its place.
            (format!("# a{row}/"), &format!("a{row}/")),
            (format!("# {row}a/"), &format!("{row}a/")),
        ] {
            let text = format!("{before}{code} ");
            assert!(found(&text).contains(&("aws", format!("{shown}{code}"))), "{text}: {:?}", found(&text));
        }
    }
}

#[test]
fn many_keys_in_one_coded_text_are_one_place() {
    let coded = |lines: usize| -> String { format!("{}\n", key()).repeat(lines).bytes().map(|b| format!("{b:02x}")).collect() };
    for lines in [1, 4, 64] {
        assert_eq!(found(coded(lines)), [("github", coded(lines))]);
    }
}

#[cfg(unix)]
#[test]
fn takes_exceptions_only_from_a_private_file() {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
    let home = std::env::temp_dir().join(format!("gf-allowlist-{}", std::process::id()));
    let dir = home.join(".config/goodfence");
    let file = dir.join(ALLOWLIST);
    let mode = |path: &Path, mode| std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    std::fs::DirBuilder::new().mode(0o700).create(&home).unwrap();
    assert_eq!(allowed_in(&home).unwrap(), BTreeSet::new());
    std::fs::DirBuilder::new().mode(0o700).recursive(true).create(&dir).unwrap();
    assert_eq!(allowed_in(&home).unwrap(), BTreeSet::new());

    let name = names(key().as_bytes()).unwrap().pop_first().unwrap();
    std::fs::write(&file, format!("# a made-up key\n\n{} # why\r\n", name.to_uppercase().replace("GITHUB", "github"))).unwrap();
    mode(&file, 0o600);
    assert_eq!(allowed_in(&home).unwrap(), BTreeSet::from([name.clone()]));
    let link = home.join("moved");
    symlink(&home, &link).unwrap();
    assert_eq!(allowed_in(&link).unwrap(), BTreeSet::from([name.clone()]), "a home folder that is a link");
    mode(&file, 0o644);
    assert!(allowed_in(&home).is_err() && allowed_in(&link).is_err(), "others can read the file");
    mode(&file, 0o600);
    mode(&dir, 0o770);
    assert!(allowed_in(&home).is_err(), "others can replace the file");
    mode(&dir, 0o700);
    let target = dir.join("target");
    std::fs::rename(&file, &target).unwrap();
    symlink(&target, &file).unwrap();
    assert!(allowed_in(&home).is_err(), "a link");
    std::fs::remove_dir_all(&home).unwrap();
}

#[cfg(unix)]
#[test]
fn refuses_allowlist_through_world_writable_home_link_and_allows_linked_parent() {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
    let us = sys::current_euid();
    let other = if us == 999 { 998 } else { 999 };
    let stat = |uid, mode| sys::PosixStatInfo { mode, uid, gid: uid, dev: 1, ino: 1, has_list: false };
    assert!(crate::custody::acl::trusted_home_ancestor(&stat(us, 0o040755), us));
    assert!(crate::custody::acl::trusted_home_ancestor(&stat(us, 0o042775), us));
    assert!(crate::custody::acl::trusted_home_ancestor(&stat(0, 0o041777), us));
    assert!(!crate::custody::acl::trusted_home_ancestor(&stat(us, 0o040777), us));
    assert!(!crate::custody::acl::trusted_home_ancestor(&stat(other, 0o040755), us));
    assert!(!crate::custody::acl::trusted_home_ancestor(&stat(other, 0o041777), us));

    let base = std::env::temp_dir().canonicalize().unwrap().join(format!("gf-allowlist-link-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let real = base.join("var_home/alice");
    let cfg = real.join(".config/goodfence");
    std::fs::DirBuilder::new().mode(0o700).recursive(true).create(&cfg).unwrap();
    let file = cfg.join(ALLOWLIST);
    let name = names(key().as_bytes()).unwrap().pop_first().unwrap();
    std::fs::write(&file, format!("{name}\n")).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();

    // Parent is a safe link (/home -> /var/home).
    symlink(base.join("var_home"), base.join("home")).unwrap();
    assert_eq!(allowed_in(&base.join("home/alice")).unwrap(), BTreeSet::from([name.clone()]));

    // Link through a world-writable folder is refused.
    let open = base.join("open");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    symlink(&real, open.join("alice")).unwrap();
    let err = allowed_in(&open.join("alice")).unwrap_err();
    assert_eq!((err.kind, err.code), (ErrorKind::UnsafeAcl, "goodfence-review-allowlist"));
    assert!(err.message.contains(&open.display().to_string()), "{}", err.message);

    // Group-writable (non-world-writable) ancestor above HOME is allowed as in 0.18.0.
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o2775)).unwrap();
    assert_eq!(allowed_in(&open.join("alice")).unwrap(), BTreeSet::from([name]));

    std::fs::remove_dir_all(&base).unwrap();
}

#[test]
fn an_exception_needs_a_known_rule_and_a_whole_digest() {
    let digest = sha256(b"x");
    for wrong in [digest.clone(), format!("typo:{digest}"), format!("github:{}", &digest[1..]), format!("github:{digest}0")] {
        assert!(parse(&format!("# one\n\n{wrong}")).unwrap_err().message.contains("line 3:"), "{wrong}");
    }
}

/// Each way to wrap a text that a file, a patch or a report brings along.
fn wrapped(text: &str) -> Vec<(&'static str, Vec<u8>)> {
    let margin = |sign: &str| sign.to_owned() + &text.replace('\n', &format!("\n{sign}"));
    let json = |text: &str| serde_json::to_string(text).unwrap();
    let units: String = text.encode_utf16().map(|unit| format!("\\u{unit:04x}")).collect();
    let wide_be: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
    vec![
        ("diff +", margin("+").into()),
        ("diff -", margin("-").into()),
        ("quotation", margin("> ").into()),
        ("yaml", format!("k: |\n{}", margin("  ")).into()),
        ("json", json(text).into()),
        ("json in json", json(&json(text)).into()),
        ("json three times", json(&json(&json(text))).into()),
        ("json with units", format!("\"{units}\"").into()),
        ("diff in json", json(&margin("+")).into()),
        ("json in a diff", format!("+  {}", json(text)).into()),
        ("hex", text.bytes().map(|b| format!("\\x{b:02x}")).collect::<String>().into()),
        ("percent twice", text.bytes().map(|b| format!("%25{b:02x}")).collect::<String>().into()),
        ("percent", text.bytes().map(|b| format!("%{b:02X}")).collect::<String>().into()),
        ("utf-16", wide(text)),
        ("utf-16 be", wide_be),
    ]
}

#[test]
fn no_wrapping_hides_a_secret() {
    for (rule, before, secret, after) in samples() {
        let text = [&before, &secret, after].concat();
        for (wrapping, data) in wrapped(&text) {
            let hits = spans::find(&data).unwrap();
            assert!(!hits.is_empty(), "{rule} in {wrapping}: {}", data.escape_ascii());
            assert!(hits.iter().all(|span| span.start < span.end && span.end <= data.len()));
        }
    }
    for (wrapping, data) in wrapped("one\nuse plain-words-of-mine here") {
        let message = check_no_env_leak(&data, &[b"plain-words-of-mine".to_vec()], "report").unwrap_err().message;
        assert!(message.contains("env-leak in report:"), "{wrapping}: {message}");
    }
}

#[test]
fn a_place_is_one_of_the_text_as_it_is() {
    let text = format!("a\\nb\n{{\"k\":\"\\u0067{}\"}}", &key()[1..]);
    assert_eq!(found(&text), [("github", format!("\\u0067{}", &key()[1..]))]);
    assert!(refusal(&text, "x").contains("github in x:2 "));
    let text = format!("+[pypi]\n+username = u\n+password = {}\n+x", "plain value");
    assert_eq!(found(&text), [("pypirc", "plain value".to_owned())]);
    assert_eq!(found(format!("x\0\\u0073k-{FILL}")), [("openai", format!("\\u0073k-{FILL}"))]);
    let text = format!("password=\"it token='{FILL}'");
    assert!(found(&text).contains(&("assignment", FILL.to_owned())), "a quote without its end hides the next value");
    let text = format!("{}\\\n{}", &key()[..20], &key()[20..]);
    assert_eq!(found(&text), [("github", text.clone())]);
    let coded = encode(format!("x{}", key()).as_bytes());
    let text = format!("the words\n  {}\n  {}==\n", &coded[..32], &coded[32..]);
    assert_eq!(found(&text), [("github", format!("{}\n  {}==", &coded[..32], &coded[32..]))]);
}

#[test]
fn a_sign_of_a_template_does_not_excuse_the_rest_of_a_password() {
    for text in [format!("{FILL}$"), format!("{FILL}<"), format!("({FILL}"), format!("{FILL}${{X}}"), format!("{FILL}[a]{{")] {
        assert_eq!(found(format!("password = \"{text}\"")), [("assignment", text.clone())]);
    }
    for text in ["${DB_PASSWORD_1x}", "$DB_PASSWORD_1xYz", "{token_1}-<Your-Name-2>", "[A-Za-z0-9_-]{20,40}", "$(cat /run/Secret1)", "$(curl --proto '=https' --Tlsv1.2 -fsS "] {
        assert_eq!(found(format!("password = \"{text}\"")), [], "{text}");
    }
}

/// The name of a file may be a key, also a wrapped one. So a message cannot even be asked to show it.
#[test]
fn a_message_has_the_number_of_a_file_its_line_and_the_rule() {
    let message = refusal(format!("a\r\nb\rc\n{}", key()), Place::Side(3, "head"));
    assert!(message.starts_with("secret detected: github in E0003:head:4 (sha256="), "{message}");
    assert!(refusal(key(), Place::Path(12)).starts_with("secret detected: github in path:E0012:1 (sha256="));
    let wide = wide(&format!("a\r\nb\n{}", key()));
    assert!(refusal(&wide, "patch").contains(" in patch:3 "));
}

/// `docs/REVIEW.md` promises these forms.
#[test]
fn each_form_is_found_as_a_real_program_writes_it() {
    let forms = include_str!("forms.txt").replace('~', "");
    let forms: Vec<_> = forms.split("== ").skip(1).map(|form| form.split_once('\n').unwrap()).collect();
    assert_eq!(forms.len(), 19);
    for (program, output) in forms {
        for line_end in ["\n", "\r\n", "\r"] {
            let text = output.replace('\n', line_end);
            assert!(!found(&text).is_empty(), "{program}: {text:?}");
            // As PowerShell writes it into a file, with the mark of UTF-16.
            assert!(!found(wide(&format!("\u{feff}{text}"))).is_empty(), "{program} in UTF-16");
        }
    }
}

#[test]
fn no_kind_of_line_end_hides_a_key() {
    for line_end in ["\\\n", "\\\r\n", "\\\r"] {
        for margin in ["", "+", "    "] {
            let text = format!("credential = \"{}{line_end}{margin}{}\"", &key()[..2], &key()[2..]);
            assert_eq!(found(&text).len(), 1, "{text:?}");
        }
    }
}

#[test]
fn the_mark_at_the_start_of_a_file_hides_no_key() {
    let file = format!("\u{feff}API_KEY={FILL}\nB=1\n");
    assert_eq!(found(&file), [("assignment", FILL.to_owned())]);
    let wide_be: Vec<u8> = file.encode_utf16().flat_map(u16::to_be_bytes).collect();
    for bytes in [file.clone().into_bytes(), wide(&file), wide_be] {
        assert!(!found(&bytes).is_empty(), "{}", bytes.escape_ascii());
        assert!(!found([b"+", &bytes[..]].concat()).is_empty(), "in a diff: {}", bytes.escape_ascii());
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        for text in [format!("env: {}", encode(&bytes)), format!("env: {hex}\n")] {
            assert!(!found(&text).is_empty(), "{text}");
        }
    }
    assert!(!found(serde_json::to_string(&file).unwrap()).is_empty());
    assert_eq!(found(format!("\u{feff}API_KEY=${{KEY}}\nenv: {}", encode("\u{feff}A=1\nname\n".as_bytes()))), []);
}

/// A file in base64 as the text of a program: each line is a string with its line end, and the key goes over two of them.
#[test]
fn base64_in_the_strings_of_a_program_is_one_text() {
    let ways = [("    \"", "\\n\""), ("'", "\\n' +"), ("\"", "\\n\" ."), ("  \"", "\\r\\n\""), ("+\"", "\\n\" \\"), ("", "\\n\\"), ("b'", "\\n'")];
    for before in 0..12 {
        let file = format!("{}{}\nand more text behind the key, for a third line\n", "x ".repeat(14) + &"y".repeat(before), key());
        for (open, close) in ways {
            let lines = encode(file.as_bytes()).as_bytes().chunks(64).map(|line| format!("{open}{}{close}\n", String::from_utf8_lossy(line))).collect::<String>();
            for text in [format!("blob =\n{lines}"), serde_json::to_string(&lines).unwrap()] {
                assert!(!found(&text).is_empty(), "{before}: {text}");
            }
        }
    }
    // Two values of a list are two texts.
    let value = |text: &str| encode(format!("{text:<33}").as_bytes());
    let list = format!("[\"{}\",\n \"{}\"]", value("some notes about nothing"), value(&format!("sk-{}", &FILL[..30])));
    assert_eq!(found(&list).len(), 0, "a short key: {list}");
    let list = format!("[\"{}\",\n \"{}\"]", encode(format!("{:<36}", "some notes").as_bytes()), encode(format!("sk-{}", &FILL[..33]).as_bytes()));
    assert_eq!(found(&list).len(), 1, "{list}");
    let code = "puts(\n  \"usage: tool file\\n\"\n  \"  --token NAME  a name\\n\"\n  \"  --help\\n\");\n";
    assert_eq!(found(code), []);
}

/// Only a program that runs could join the entries of a list. For the reader they are texts of their own.
#[test]
fn base64_in_the_entries_of_a_list_is_no_common_text() {
    let list = |name: &str, value: &str, between: &str| {
        let [name, value] = [name, value].map(|text| encode(text.as_bytes()));
        format!("static const char *const parts[] = {{\n    \"{name}\\n\"{between}\"{value}\\n\"\n}};\n")
    };
    let (name, value) = ("         password=", &FILL[..18]);
    for between in [",\n    ", ", ", "\n    ,", "\n    , ", ",\n\n    ", " ,\n    \"\",\n    "] {
        let text = list(name, value, between);
        assert_eq!(found(&text), [], "{text}");
        let text = list("some notes, more ", &format!("password={}", &FILL[..18]), between);
        assert_eq!(found(&text).len(), 1, "a key in one entry: {text}");
    }
    // The keys and the values of a table are texts of their own too.
    assert_eq!(found(list(name, value, "\n    :")), []);
    for between in ["\n    ", " ", " \\\n    ", " +\n    ", "\n    +", "\n    .", "\n    \"\"\n    ", "\n    L", "\n    $"] {
        let text = list(name, value, between);
        assert_eq!(found(&text).len(), 1, "one text: {text}");
    }
}

#[test]
fn different_wrappings_beside_each_other_are_not_deep() {
    let beside = format!("a = '{}'; b = '%252520'; c = '{}'\n", "\\".repeat(8), encode(b"some honest words"));
    let after_cut = |line: &str| format!("a \\\n{line}\n");
    for text in [beside, after_cut(&"+".repeat(70)), after_cut(&"> ".repeat(40)), after_cut(&"+-".repeat(40)), after_cut(&"-".repeat(40))] {
        clear(text.as_bytes(), "x", &BTreeSet::new()).unwrap();
        assert!(!found(format!("{text}{}", encode(key().as_bytes()))).is_empty(), "{text}");
    }
}

#[test]
fn words_of_code_behind_a_telling_name_are_no_secret() {
    for text in [
        "f(client_secret, secret_arg_16chars)", "f(client_secret=clientSecretFromStore)", "client_secret=application_client_secret",
        "[client_secret, authorization_code]", "\"client_secret\": \"your_client_secret_here\"", "_authToken=config.npmToken",
        "_authToken=process.env.NPM_TOKEN", "Authorization: Basic auth", "(\"Authorization\", \"Basic authentication\")",
        "Authorization: Bearer your_token_here", "{Authorization: Bearer token.value}",
    ] {
        assert_eq!(found(text), [], "{text}");
    }
    let (basic, human, short) = (encode(b"a:b"), "correcthorsebattery", "0f0f-1234");
    for text in [
        format!("client_secret,{FILL}"), format!("f(client_secret, \"{FILL}\")"), format!("f(client_secret={FILL})"), format!("client_secret={human}"),
        format!("\"client_secret\": \"{human}\""), format!("client_secret={}_{human}", 7), format!("AUTHORIZATION: BASIC {basic}"),
        format!("authorization: basic {FILL}"), format!("Authorization: Bearer {}.{}_x", &FILL[..20], &FILL[20..]), format!("_authToken={short}"),
    ] {
        assert_eq!(found(&text).len(), 1, "{text}");
    }
}

#[test]
fn a_sentence_or_a_checksum_is_no_password() {
    let sum = |name: &str, bytes: usize| {
        let bytes: Vec<u8> = (0..bytes).map(|at| (at * 37 + 11) as u8).collect();
        let text = encode(&bytes);
        format!("{name}-{text}{}", "=".repeat((4 - text.len() % 4) % 4))
    };
    let hex = "0123456789abcdef".repeat(4);
    for value in [
        "must be 8 chars, 1 digit, 1 upper-case".into(), "密码至少需要8个字符".into(), "パスワードは8文字以上で入力してください".into(),
        sum("sha512", 64), sum("sha384", 48), sum("sha256", 32), sum("sha1", 20), format!("sha256:{hex}"),
    ] {
        for text in [format!("\"password\": \"{value}\""), format!("password: \"{value}\"\n"), format!("token: {value}\n")] {
            assert_eq!(found(&text), [], "{text}");
        }
    }
    assert_eq!(found(format!("uses: docker://{}@sha256:{hex}", "alpine:3.19")), []);
    for value in [
        format!("密码{FILL}"), "p\u{e4}sswort-1234567".into(), format!("the key is {}", &FILL[..20]), "Correct7horse battery staple 99".into(),
        sum("sha512", 32), format!("sha256-{FILL}"),
    ] {
        assert_eq!(found(format!("password = \"{value}\"")).len(), 1, "{value}");
    }
    assert_eq!(found(format!("docker://svc:{FILL}@{}:5000/x", "sha256")).len(), 1);
}

#[test]
fn a_value_is_found_beside_a_remark_in_a_block_and_in_each_kind_of_string() {
    for text in [
        format!("API_KEY={FILL} # the key"), format!("api_key: {FILL}\t# prod"), format!("api_key: |\n  {FILL}\n"), format!("  \"api_key\": >-\n    {FILL}"),
        format!("+  token: |2-  \n+      {FILL}\n+  b: 1"), format!("api_key = r\"{FILL}\""), format!("let api_key = br#\"{FILL}\"#;"),
        format!("f(api_key=b'{FILL}')"), format!("const apiKey = `{FILL}`;"),
    ] {
        assert_eq!(found(&text), [("assignment", FILL.to_owned())], "{text}");
    }
    for text in [
        format!("note: |\n  {FILL}"), format!("api_key: |\n  the words\n  {FILL}"), format!("a | b\n{FILL}"), "api_key: |\n\n".into(),
        "token = r\"\\b\\d{4}-\\w+Zz09\\.[a-z]+\\s*Qx7k\"".into(), "TOKEN=`curl -fsS https://h.example/Run1?x=9Zk`".into(), "token = name # Tr0ub4dor&3-synthetic".into(),
        "api_key: |\n  settings.SECRET_KEY_9Ab.Zz\n".into(),
    ] {
        assert_eq!(found(&text), [], "{text}");
    }
}

#[test]
fn a_token_of_a_service_account_has_two_parts_before_it() {
    assert_eq!(found(format!("ya29.c.{FILL}")), [("oauth", format!("ya29.c.{FILL}"))]);
}

#[test]
fn a_comment_hides_no_wrapped_key() {
    let lines = |open: &str, close: &str| {
        let file = encode(format!("{}{} and more words behind it", "x".repeat(20), key()).as_bytes());
        file.as_bytes().chunks(32).map(|line| format!("{open}{}{close}\n", String::from_utf8_lossy(line))).collect::<String>()
    };
    let putty = format!("PuTTY-User-Key-File-3: ssh-ed25519\nPrivate-Lines: 1\n{FILL}\n");
    let settings = ["[py", "pi]\npassword = plain value\n"].concat();
    for sign in ["#", "# ", "//", "// ", "+// ", "  # "] {
        // Without a blank behind them, the slashes may be letters of base64.
        for text in [&settings, &putty, &lines("", "")].into_iter().take(if sign == "//" { 1 } else { 3 }) {
            let text: String = text.lines().map(|line| format!("{sign}{line}\n")).collect();
            assert!(!found(&text).is_empty(), "{text}");
        }
    }
    // A program joins strings that stand side by side, also without a line end in them.
    for (open, close) in [("  \"", "\""), ("'", "' \\"), ("b'", "'")] {
        assert_eq!(found(lines(open, close)).len(), 1, "{}", lines(open, close));
    }
    assert_eq!(found(lines("  \"", "\",")), []);
}

#[test]
fn a_path_or_other_letters_before_a_key_hide_it_not() {
    let coded = encode(format!("GITHUB={}", key()).as_bytes());
    let hex: String = key().bytes().map(|b| format!("{b:02x}")).collect();
    for text in [format!("//{coded}"), format!("x //{hex}"), format!("https://h.example/x/{coded}?a"), format!("/a/{hex}")] {
        assert_eq!(found(&text).len(), 1, "{text}");
    }
    let file = format!("# 数据库的密码在这里\nAPI_KEY={FILL}\n# 数据库的密码在这里, 数据库的密码在这里\n");
    let coded = encode(file.as_bytes());
    for width in [56, 60, 64, coded.len()] {
        let lines: String = coded.as_bytes().chunks(width).map(|line| String::from_utf8_lossy(line) + "\n").collect();
        assert!(!found(&lines).is_empty(), "{lines}");
    }
}

#[test]
fn an_exception_for_a_file_holds_for_its_patch() {
    let files = |fill: &str| {
        let key = pem("\n").replace(FILL, fill) + "\n";
        [format!("a: 1\nkey: {}\n", encode(key.as_bytes())), format!("API_KEY={fill}\n"), key]
    };
    for (file, other) in files(FILL).into_iter().zip(files(&FILL.replace("Tu", "Tv"))) {
        let allowed = names(file.as_bytes()).unwrap();
        for sign in ["", "+", "-", " "] {
            let patch = |file: &str| "@@ -1 +1 @@\n".to_owned() + &file.lines().map(|line| format!("{sign}{line}\n")).collect::<String>();
            clear(patch(&file).as_bytes(), "patch", &allowed).unwrap();
            assert!(clear(patch(&other).as_bytes(), "patch", &allowed).is_err(), "another key: {other}");
        }
    }
}

#[test]
fn words_that_people_remember_are_a_password() {
    let phrase = |rest: &str| ["Maple ", "Velvet Falcon ", rest].concat();
    for value in [
        phrase("4829"), phrase("207 Charlie"), phrase("Orchid Quartz"), format!("the {}", phrase("4829")), format!("测试密码{}", &FILL[..10]), "正确马电池订书钉4829".into(),
        format!("{} has 8 characters", &FILL[..10]),
    ] {
        for text in [format!("password=\"{value}\""), format!("{{\"password\": \"{value}\"}}")] {
            assert_eq!(found(&text).len(), 1, "{text}");
        }
    }
    for value in ["must be 8 to 16 characters, 1 upper-case", "密码长度为8-16位", "비밀번호는 8자 이상"] {
        assert_eq!(found(format!("password: \"{value}\"")), [], "{value}");
    }
}

#[test]
fn a_value_in_a_list_is_no_name_of_code() {
    let hex = "a1b2c3d4e5f0".repeat(2) + "a1b2c3d4";
    let list = |value: &str| [format!("x:{{client_secret: {value}, id: 1}}"), format!("x: {{id: 1, client_secret: {value}}}"), format!("a=1;client_secret={value};b=2")];
    for value in [&hex, "correcthorsebattery", "aB1cD2eFaB1cD2eF", "summer_falcon_24", "abcd1234abcd1234"] {
        for text in list(value) {
            assert_eq!(found(&text).len(), 1, "{text}");
        }
    }
    assert_eq!(found(format!("f(client_secret={hex})")).len(), 1);
    for value in ["clientSecretFromStore", "app.oauth2Token", "store_oauth2_token"] {
        for text in list(value) {
            assert_eq!(found(&text), [], "{text}");
        }
    }
    let text = "x={client_secret:clientSecretFromStore,_authToken:c.oauth2Token,aws_session_token:awsSessionTokenValue}";
    assert_eq!(found(text), []);
    assert!(found(format!("aws_session_token={FILL}==,")).contains(&("aws-session", format!("{FILL}=="))));
}

#[test]
fn a_path_or_a_member_in_a_string_is_no_key() {
    let env = "process.env.STRIPE_API_KEY_2";
    for text in [
        r#"secret=r"data\temp\files\bundle_2026_v1""#.into(), r#"secret = r"data_files_of_bundle_2026v1\new\x""#.into(), format!("x={{api_key:`{env}`}}"),
    ] {
        assert_eq!(found(&text), [], "{text}");
        assert_eq!(found(serde_json::to_string(&text).unwrap()), [], "in JSON: {text}");
    }
    for text in [format!("secret=r\"{FILL}\""), format!("api_key = b\"{FILL}\\n\""), format!("x={{api_key:`v1.{FILL}`}}"), format!("x={{api_key:`{FILL}`}}")] {
        assert_eq!(found(&text).len(), 1, "{text}");
    }
}

#[test]
fn an_example_of_a_password_file_has_no_password() {
    let file = |sign: &str, password: &str| format!("{sign}{}\n{sign}password = {password}\n", ["[py", "pi]"].concat());
    for sign in ["", "# ", "// "] {
        for place in ["<token>", "${PYPI_TOKEN}", "${token}", "$PYPI_TOKEN", "{token}", "%s"] {
            assert_eq!(found(file(sign, place)), [], "{sign}{place}");
        }
        for password in ["plain value", "$ecret", "{hunter2}", "[secret]", "<abc", "a<b>"] {
            assert_eq!(found(file(sign, password)), [("pypirc", password.to_owned())], "{sign}{password}");
        }
    }
}

#[test]
fn an_exception_for_a_file_in_base64_holds_for_its_patch() {
    let file = |fill: &str| {
        let coded = encode((pem("\n").replace(FILL, &fill.repeat(4)) + "\n").as_bytes());
        coded.as_bytes().chunks(64).map(|line| String::from_utf8_lossy(line) + "\n").collect::<String>()
    };
    let patch = |sign: &str, file: &str| "@@ -1 +1 @@\n".to_owned() + &file.lines().map(|line| format!("{sign}{line}\n")).collect::<String>();
    let (one, other) = (file(FILL), file(&FILL.replace("Tu", "Tv")));
    let allowed = names(one.as_bytes()).unwrap();
    clear(one.as_bytes(), "file", &allowed).unwrap();
    for sign in ["+", "-", " "] {
        clear(patch(sign, &one).as_bytes(), "patch", &allowed).unwrap();
        assert!(clear(patch(sign, &other).as_bytes(), "patch", &allowed).is_err(), "another key behind {sign:?}");
    }
}

#[test]
fn only_known_words_about_passwords_are_a_sentence() {
    let phrase = |before: &str, after: &str| [before, "Maple ", "Velvet Falcon", after].concat();
    for value in [
        phrase("The ", " Orchid Quartz"), phrase("", " 8 characters"), phrase("The password is ", " Quartz"), phrase("the token must be ", " 4829"),
        format!("The password is {}", "qZxKpLmNvRtYwBcD"), "正确马电池订书钉8位".into(), format!("密码为{}", &FILL[..14]), "The Password Must Be Long, 8 Characters".into(),
        "the token is 482 917 203 118".into(), "The Password must be 8 %&!?#*+=;:~^@".into(), "Token Number 48 Of The Password".into(),
    ] {
        assert_eq!(found(format!("password=\"{value}\"")).len(), 1, "{value}");
    }
    for value in ["Password must contain at least 1 uppercase letter", "At least 8 characters long, 1 digit and 1 symbol", "密码必须为8个字符以上，至少1个数字。"] {
        assert_eq!(found(format!("{{\"password\":\"{value}\"}}")), [], "{value}");
    }
}

#[test]
fn an_escape_in_a_raw_string_hides_no_key() {
    let hex = "a1b2c3d4e5f0".repeat(2);
    for key in [FILL.to_owned(), format!("{}_{}_{}", &FILL[..8], &FILL[8..16], &FILL[16..24]), FILL.to_lowercase(), hex] {
        for (open, close) in [("r#\"", "\\n\"#"), ("r\"", "\\d\""), ("b\"", "\\0\""), ("@\"", "\\n\""), ("r\"\\t", "\""), ("r'dir\\", "'")] {
            let text = format!("api_key = {open}{key}{close};");
            assert!(!found(&text).is_empty(), "{text}");
        }
    }
    for text in [r#"secret=@"data\temp\files\bundle_2026_v1""#, r#"secret = $@"C:\new\data_files_of_bundle_2026v1\x""#] {
        assert_eq!(found(text), [], "{text}");
        assert_eq!(found(serde_json::to_string(text).unwrap()), [], "in JSON: {text}");
    }
}

#[test]
fn a_type_between_a_name_and_its_value_hides_no_key() {
    for before in ["const API_KEY:&str=", "static API_KEY: &'static str = ", "api_key: Optional[str] = ", "const token: string | null = ", "token := ", "f(token: str="] {
        assert_eq!(found(format!("{before}\"{FILL}\";")), [("assignment", FILL.to_owned())], "{before}");
        assert!(!found(format!("{before}r#\"{FILL}\\n\"#;")).is_empty(), "{before}");
        assert_eq!(found(format!("{before}\"plain words of a text\";")), [], "{before}");
    }
    for text in [format!("x = token ? a : b; y = \"{FILL}\""), format!("{{token: a, other = \"{FILL}\"}}"), format!("token: a == \"{FILL}\"")] {
        assert_eq!(found(&text), [], "{text}");
    }
}

#[test]
fn code_below_an_example_of_a_password_file_is_no_password() {
    let head = ["[py", "pi]"].concat();
    for value in ["os.getenv(\"P\")", "os.environ['P']", "getpass(\"Password: \")"] {
        for between in ["import os\n", "", "\n"] {
            let text = format!("# {head}\n# password = <token>\n{between}password = {value}\n");
            assert_eq!(found(&text), [], "{text}");
        }
    }
    for value in ["hunter(2)", "hunter2(", "my.pass(word)", "a.b", "a$b(\"c\")"] {
        for between in ["import os\n", "; a remark\n", ""] {
            let text = format!("{head}\n{between}password = {value}\n");
            assert_eq!(found(&text).len(), 1, "{text}");
        }
    }
}

/// Each quote belongs to a text of its own, whatever a search from the middle of the line makes of them.
#[test]
fn a_text_beside_a_key_does_not_hide_it() {
    let name = ["api", "_key"].concat();
    for (open, close) in [('"', '"'), ('\'', '\''), ('`', '`')] {
        let key = format!("{open}{FILL}{close}");
        for text in ["token: #", "token:", "token = ", "token: b", "token: r", "token: x=", "a password= $", "\\\"token:\\\"", "it's the token:", "password: `", "secret:\\\\"] {
            for quote in ['"', '\'', '`'] {
                let text = format!("{quote}{}{quote}", text.replace(quote, ""));
                for line in [
                    format!("login(msg={text}, {name}={key})"), format!("e={text};{name}={key};"), format!("{{{text}: 1, \"{name}\": {key}}}"),
                    format!("f({text} + b, {{{name}: {key}}}) # {text}"), format!("x = [{text}, {text}, {text}]; {name} = {key} // {text}"),
                    format!("say {text} && {name}={key} run"), format!("const {name}: &str = {key}; log({text});"), format!("{text}\n{name} = {key}\n{text}"),
                ] {
                    assert!(!found(&line).is_empty(), "{line}");
                    assert!(!found(serde_json::to_string(&line).unwrap()).is_empty(), "in JSON: {line}");
                }
            }
        }
    }
    for line in ["login(msg=\"token: #\", name=\"a plain name of 1 person\")", "{\"token\": \"password:\", \"b\": \"secret: x\"}", "print(\"Enter token: \" + name + \", please\")"] {
        assert_eq!(found(line), [], "{line}");
    }
}

#[test]
fn words_that_do_not_speak_of_secrets_are_no_name_of_one() {
    let title = ["Prod_Falcon", "_Secret"].concat();
    for value in [
        "k9m2p7x4q1w8k9m2", "Secret_Prod_Key_Alpha", "secret_prod_key_alpha", "correct_horse_battery", "CORRECT_HORSE_BATTERY",
        "summer_falcon_winter_2", "amberStoneCopperRiver", "prod-falcon-token-key", &title,
    ] {
        for text in [
            format!("(Authorization: Bearer {value})"), format!("{{Authorization: Bearer {value}, a: 1}}"), format!("f(\"authorization\", \"bearer {value}\")"),
            format!("{{\"client_secret\":\"{value}\"}}"), format!("f(client_secret={value})"), format!("client_secret={value};"), format!("[client_secret, {value}]"),
            format!("{{client_secret: `{value}`}}"), format!("//r/:_authToken={value}"),
        ] {
            assert!(!found(&text).is_empty(), "{text}");
        }
    }
    // A name of code is one only where code stands, and a word before a dot says nothing of what is behind it.
    let name = "prod_falcon_token";
    for text in [format!("\"client_secret\": \"{name}\""), format!("Authorization: Bearer {name}"), format!("(Authorization: Basic token.{})", &FILL[..12]), format!("authorization: basic {}", "amber"), format!("Authorization: Basic {}", "Zm9v-YmFy"), format!("Authorization: Bearer {}", "Correct.Horse.Battery")] {
        assert!(!found(&text).is_empty(), "{text}");
    }
    for text in [
        "client_secret=github_client_secret", "f(client_secret, githubClientSecret)", "x = {client_secret: self.app.prod_api_key}", "Use Authorization: Basic authentication.",
        "(Authorization: Basic Auth)", "(Authorization: Bearer YOUR_ACCESS_TOKEN)", "Authorization: Bearer your.token.here.", "client_secret: `your_client_secret`",
    ] {
        assert_eq!(found(text), [], "{text}");
    }
}

#[test]
fn a_quote_that_ends_a_text_begins_no_value() {
    for quote in ['"', '\'', '`'] {
        for text in [
            "Field(password=~Password: ~, validator=checkStrengthOfInput, label=~Login~)", "ask(~Token: ~ + nameOfTheUserToShow + ~, please~)",
            "f(~it is \\~x\\~, password: ~, TheNameOfAnotherField, ~b~)", "[~Password:~, ~The Name Of Another Field~]",
        ] {
            let text = text.replace('~', &quote.to_string());
            assert_eq!(found(&text), [], "{text}");
        }
    }
    // The line may begin inside of a text, or a quote may be a sign of a word. Then the key seems to stand behind a text.
    for text in [
        format!("the name\", api_key=\"{FILL}\", b=\""), format!("it's api_key: '{FILL}'"), format!("5\" wide, token = \"{FILL}\""), format!("e=\"password:\"; passwd={FILL}\""),
        format!("x=\"token: \", {FILL}, \"b\""), format!("e='password:'; passwd=`{}.{}`'", &FILL[..9], &FILL[9..18]),
    ] {
        assert!(!found(&text).is_empty(), "{text}");
    }
}

#[test]
fn an_empty_value_hides_no_key_behind_it() {
    let name = ["api", "_key"].concat();
    for text in [
        format!("token=\"\" # {name}: {FILL}"), format!("password: '' // {name}={FILL}"), format!("token= # {name} = {FILL}"), format!("secret: plain words /* {name}: {FILL}"),
        format!("run token= --{name}={FILL}"),
    ] {
        assert!(!found(&text).is_empty(), "{text}");
    }
    for text in ["self.token = token = make_a_new_token()", "token = secret = plain", "token: a # token: b # the token: of Somebody"] {
        assert_eq!(found(text), [], "{text}");
    }
}

#[test]
fn only_a_line_with_nothing_but_a_name_is_a_section() {
    let name = ["api", "_key"].concat();
    for text in [
        format!("[Client(ApiKey = \"{FILL}\")]"), format!("[<Client(ApiKey=\"{FILL}\")>]"), format!("  [Row(\"a\", token: '{FILL}')]\r"), format!("[@C({{{name}:\"{FILL}\"}})]"),
        format!("#\n[client({name} = \"{FILL}\")]"), format!("[{{\"{name}\":\"{FILL}\"}}]"), format!("[{name}: \"{FILL}\"]"), format!("[c.\"{name}={FILL}\"]"), format!("[c {name}=\"{FILL}\"]"),
    ] {
        assert!(!found(&text).is_empty(), "{text}");
        assert!(!found(format!("a\n{text}\nb")).is_empty(), "{text}");
    }
    let head = ["[py", "pi]"].concat();
    for (line, count) in [("[\"x\"]", 1), ("[f(a)]", 1), ("[a = 1]", 1), ("[service]", 0), ("  [my.other service-2]  ", 0)] {
        assert_eq!(found(format!("{head}\n{line}\npassword = plain value\n")).len(), count, "{line}");
    }
    for text in ["[tool.token]", "[api_key \"prod\"]", "[token]\nname = \"The Name Of 1 Service\""] {
        assert_eq!(found(text), [], "{text}");
    }
}

#[test]
fn a_password_file_in_a_string_ends_with_its_settings() {
    let rules = |text: &str| found(text).into_iter().map(|(rule, text)| format!("{rule} {text}")).collect::<Vec<_>>();
    // In parts, so that this file has none of them in it.
    let head = ["[py", "pi]"].concat();
    assert_eq!(rules(&format!("x = '{head}\npassword = plain value\n'")), ["pypirc plain value"]);
    let twice = format!("{head}\npassword = plain {head}\npassword={head}\n");
    assert_eq!(rules(&twice), [format!("pypirc plain {head}"), format!("pypirc {head}")]);
    assert_eq!(rules(&format!("x = '{head}\nother line\npassword = plain value\n'")), [""; 0]);
    assert_eq!(rules(&format!("x = '{head}\npassword = {{text}}'")), [""; 0]);
    let putty = |line| format!("x = 'PuTTY-User-Key-File-3: a\n{line}\nPrivate-Lines: 1\nMIIEsynthetickey12345'");
    assert_eq!((rules(&putty("Comment: a")).len(), rules(&putty("other line")).len()), (1, 0));
    let signs = format!("text: +postgres://svc:{FILL}@db.internal\n--password={FILL}\n// token={FILL}");
    assert_eq!(rules(&signs).len(), 3, "{signs}");
}

#[test]
fn what_stands_around_a_wrapping_does_not_hide_a_secret() {
    let hex = "00112233445566778899aabbccddeeff";
    for text in [
        format!("+glpat\\\n+-{FILL}"),
        pem("\n").replacen("---", "---\\\n", 1).lines().map(|line| format!("+-{line}\n")).collect(),
        format!("API_KEY={FILL} \\\n  python run.py"),
        // The second line of an old Mac is empty here.
        ["[py", "pi]\\\r\rpassword = plain value\r"].concat(),
        format!("\tglpat\\\n\t-{FILL}"),
        pem("\n").replace("PRIVATE", "PRIVA\\\nTE").lines().map(|line| format!("  {line}\n")).collect(),
        (encode(key().as_bytes()) + "==").as_bytes().chunks(20).map(|line| String::from_utf8_lossy(line) + "\r\r\n").collect(),
        format!("data {}", encode(format!("password: {hex}").as_bytes())),
        // Read as one text, the letters of the second line would be shifted.
        format!("{}\n{}", encode(b"some notes."), encode(format!("+password='{FILL}'").as_bytes())),
    ] {
        assert!(!found(&text).is_empty(), "{text}");
    }
}

#[test]
fn what_is_wrapped_too_often_is_refused() {
    let depth = |times: usize| (1..times).fold("%21".to_owned(), |text, _| text.replace('%', "%25"));
    let allowed = BTreeSet::new();
    clear(depth(6).as_bytes(), "x", &allowed).unwrap();
    assert_eq!(refusal(depth(7), "x"), "x is wrapped too many times to search it for secrets");
    assert_eq!(check_no_env_leak(depth(7).as_bytes(), &[], "x").unwrap_err().code, REFUSED);
    assert!(names(depth(7).as_bytes()).is_err());
    // Not deep, but the signs before its lines may go at each depth, and all the forms do not fit into the budget.
    let wide = |depth: usize| (0..depth).fold("\n+".to_owned(), |text, _| text.replace('\\', "\\\\").replace('\n', "\\n") + "\n+");
    let long = wide(5) + &"!".repeat(400) + "\n";
    clear(long.as_bytes(), "x", &allowed).unwrap();
    assert!(refusal(long.repeat(MAX_BYTES / long.len()), "x").contains("too many times"));
}

/// Numbers that look random and are the same in each run.
struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % sides as u64) as usize
    }

    /// Puts `text` into one more form of the list in `docs/REVIEW.md`.
    fn wrap(&mut self, text: &str, left: &mut usize) -> String {
        *left -= 1;
        let line_end = ["\n", "\r\n", "\r"][self.roll(3)];
        let lines = |text: &str, width: usize| {
            let lines: Vec<_> = text.as_bytes().chunks(width).map(String::from_utf8_lossy).collect();
            lines.join(line_end)
        };
        let some = |dice: &mut Self, write: &dyn Fn(char) -> String| -> String {
            let odds = [1, 3][dice.roll(2)];
            text.chars().map(|c| if dice.roll(odds) == 0 || matches!(c, '\\' | '%' | '\r' | '\n') { write(c) } else { c.to_string() }).collect()
        };
        match self.roll(10) {
            0 | 1 => some(self, &|c| format!("%{:02x}", c as u32)),
            2 => some(self, &|c| format!("\\u{:04X}", c as u32)),
            3 => some(self, &|c| format!("\\x{:02x}", c as u32)),
            4 => serde_json::to_string(text).unwrap(),
            5 | 6 => {
                let margin = ["+", "-", " ", "> ", "    ", "\t"][self.roll(6)];
                text.split('\n').map(|line| format!("{margin}{line}")).collect::<Vec<_>>().join("\n")
            }
            7 => {
                let in_utf_16 = *left > 0 && self.roll(3) == 0;
                *left -= usize::from(in_utf_16);
                let text = if in_utf_16 { wide(&format!("\u{feff}{text}")) } else { text.into() };
                let padding = ["", "==", "="][text.len() % 3];
                lines(&(encode(&text) + padding), [64, 76, usize::MAX][self.roll(3)])
            }
            8 => lines(&text.bytes().map(|b| format!("{b:02x}")).collect::<String>(), [32, 60, usize::MAX][self.roll(3)]),
            _ => {
                // Not inside another escape: there it would be another text.
                if text.contains('\\') || text.contains('%') { return text.to_owned(); }
                let at = (1..text.len()).cycle().skip(self.roll(text.len())).find(|&at| text.is_char_boundary(at));
                // Not inside a line end of Windows either.
                let Some(at) = at.filter(|&at| !text[at..].starts_with('\n')) else { return text.to_owned() };
                format!("{}\\{line_end}{}", &text[..at], &text[at..])
            }
        }
    }
}

#[test]
fn no_mixture_of_wrappings_lets_a_secret_out() {
    let mut dice = Dice(0x9e37_79b9_7f4a_7c15);
    let samples = samples();
    for _ in 0..CASES {
        let (rule, before, secret, after) = &samples[dice.roll(samples.len())];
        let mut data = [before, secret, *after].concat();
        let mut forms = vec![data.clone()];
        // Some of the samples are wrapped once already, and the last form may be UTF-16.
        let mut left = 1 + dice.roll(4);
        while left > 0 && data.len() < 20_000 {
            data = dice.wrap(&data, &mut left);
            forms.push(data.clone());
        }
        let around = ["", "one\n", "x = ", "// "][dice.roll(4)];
        let bytes = if dice.roll(6) == 0 { wide(&data) } else { format!("{around}{data}\nend").into() };
        let error = clear(&bytes, "x", &BTreeSet::new()).expect_err(&format!("{rule} gets out: {forms:#?}"));
        assert!(error.message.starts_with("secret detected: "), "{}: {forms:#?}", error.message);
    }
}
const CASES: usize = 1500;

#[test]
fn the_finished_program_holds_nothing_that_looks_like_a_key() {
    // The linker puts the beginnings side by side, in any order. With a dash in them they would read as one key.
    let beginnings = spans::PREFIXED.iter().flat_map(|(_, keys)| *keys).flat_map(|keys| keys.0);
    beginnings.for_each(|text| assert!(!text.contains(&b'-'), "{}", String::from_utf8_lossy(text)));
}
