//! The order in which the parts of the law decide.
use super::{
    Judged, Scanner,
    approval::{Bound, Card, LINES, Sorted, UNREAD, printable, sort, subject},
    ignores,
    policy2::{self, Rules},
    returns, takes, tests, totals,
};
use crate::{
    authority::{self, words, CompareScans, Config, DiffLines, EvalExtras, FILES, Finding, Outcome, Policy, Scan},
    check::{render::rules::{self, Yes}, report::Channel},
    facts_types::{DirectiveFact, FileFacts, ParseErrorFact, RUNS_ON_SOME, TestFact, source_text, snapshot::{DirectiveFact as Skipped, member_sig}},
    gate_configs::{is_not_compared, is_workflow_path, requests::{OWN, always_judges, is_update, own_version}},
    graph::sha256,
    resolvers::{Sources, classify_source, ctx::Ctx, hides_imports, language, links::{End, Links}},
    types::{FenceResult, Problem},
};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};

/// Rules of the policy with a baseline. The law answers their question in another way, or it stores nothing that they
/// could look at. Every other rule stays, so that a new one is not forgotten here.
const REPLACED: [&str; 15] = [
    "goodfence-bare-cr",
    "goodfence-baseline-invalid",
    "goodfence-clone-grown",
    "goodfence-clone-new",
    "goodfence-cycle-new",
    "goodfence-cycle-report",
    "goodfence-file-size-limit",
    "goodfence-file-size-warn",
    "goodfence-layer-debt-stale",
    "goodfence-layer-forbidden",
    "goodfence-layer-unresolved",
    "goodfence-parse-skipped",
    "goodfence-script-suppression-widened",
    "goodfence-suppression-grown",
    "goodfence-test-surface-dropped",
];

/// `None` if both sides have the policy with a baseline.
pub fn judge(judged: &Judged<'_>, scan: &Scanner<'_>) -> FenceResult<Option<Outcome>> {
    let mut policies = [sources(judged.b, judged.raw_b)?, sources(judged.c, judged.raw_c)?];
    if judged.raw_b.is_none() {
        policies[0] = policy2::without_settings(judged.b.read.read(&FILES[1..])?);
    }
    if !policies.iter().any(takes) {
        return Ok(None);
    }
    let mut notices = Vec::new();
    let (rules, mut findings, loosened) = read_policies(&policies, &mut notices)?;
    let block_removed = rules.iter().any(|rules| rules.block_removed);
    let (mut numbers, mut removed) = (Vec::new(), Vec::new());
    let mut outcome = Outcome::of("team", vec![]);
    let older = if takes(&policies[0]) { None } else { policy2::with_exceptions(&policies[0]).ok() };
    for rules in &rules {
        let pass = Pass::new(judged, rules, older.as_ref(), scan)?;
        add_stricter(&mut numbers, pass.numbers);
        add_new(&mut findings, pass.findings);
        add_new(&mut removed, pass.removed);
        for notice in pass.outcome.notices.iter().filter(|notice| !notices.contains(notice)).cloned().collect::<Vec<_>>() {
            notices.push(notice);
        }
        outcome = pass.outcome;
    }
    findings.append(&mut numbers);
    findings.extend(returns::findings(judged.returns)?);
    findings.extend(own_workflows(judged, policies[0].is_empty())?);
    // Version 2 asks less of what is there already.
    let is_change = judged.changed.contains(FILES[0]) && !judged.is_step;
    let is_move = is_change && !policies[0].is_empty() && !takes(&policies[0]) && takes(&policies[1]);
    if is_move && !authority::is_policy_only(judged.changed) {
        findings.push(policy_finding("policy-mixed", "schema", "version 2 without other changes", "together with other changes", words::ALONE.into()));
    }
    if !block_removed {
        removed = removed.into_iter().map(as_warning).collect();
    }
    findings.append(&mut removed);
    // With version 1 the Stop hook names each change of the policy, so the move away from it hides no loosening.
    if stops_loosening(judged.channel) || is_move && judged.channel == Channel::Stop {
        findings.extend(loosened);
    } else {
        let told = |f: Finding| {
            let way = if f.actual == REMOVED { format!("; {}", f.detail) } else { String::new() };
            format!("{OWNER_REVIEW} this loosening has no effect until an owner approves it: {} {}{way}", f.symbol, f.actual)
        };
        notices.extend(loosened.into_iter().map(told));
    }
    hold_change(judged, &mut findings)?;
    for finding in findings.iter_mut().filter(|f| f.hard() && f.subject != UNREAD && authority::words::names_owner(&f.rule, &f.detail)) {
        finding.detail += authority::words::APPROVABLE;
    }
    let (mut findings, approved, lines) = approve(judged, findings, &mut notices);
    let mut for_ci = vec![];
    if judged.channel == (Channel::PrePush { to_target: false }) && findings.iter().any(Finding::hard) && target_checks(judged)? {
        let (hard, rest): (Vec<_>, Vec<_>) = findings.into_iter().partition(Finding::hard);
        notices.extend(hard.iter().map(|f| format!("{CI_DECIDES} {} {}:{} {}", f.rule, printable(&f.file), f.line, printable(&f.symbol))));
        (findings, for_ci) = (rest, hard);
    } else if matches!(judged.channel, Channel::PrePush { .. }) && findings.iter().any(Finding::hard) {
        // Without a fetched branch nobody could accept anything.
        notices.push(if judged.branch.is_some() { NO_WAY_AROUND } else { NOTHING_FETCHED }.into());
    }
    findings.sort_by(|a, b| (&a.rule, &a.file, a.line, &a.symbol, &a.anchor).cmp(&(&b.rule, &b.file, b.line, &b.symbol, &b.anchor)));
    outcome.findings.clear();
    outcome.policy_digest = sha256(judged.raw_c.or(judged.raw_b).unwrap_or_default());
    outcome.waived = lines;
    outcome.approved = approved;
    outcome.for_ci = for_ci;
    outcome.notices = notices;
    outcome.is_short = true;
    outcome.include(findings);
    Ok(Some(outcome))
}

const OWN_WORKFLOW: &str = "goodfence-own-workflow";

/// The workflows that ask for the owner's yes run as the target has them. So whoever changes them, or brings one with another
/// text, changes who may say it or what starts the check, which may write. Before the first policy there is no owner to ask.
fn own_workflows(judged: &Judged<'_>, is_first: bool) -> FenceResult<Vec<Finding>> {
    let paths = OWN.map(|(path, _)| path);
    let (old, new) = (judged.b.read.read(&paths)?, judged.c.read.read(&paths)?);
    let changed = OWN.iter().zip(old.into_iter().zip(new)).filter(|((path, own), (old, new))| {
        let is_known = match (old, new) {
            // Whether it can be executed says nothing, because GitHub only reads it.
            (Some(old), Some(new)) => old == new || is_update(own, [old, new]),
            (None, Some(new)) => is_first || own_version(new, own).is_some(),
            _ => false,
        };
        judged.changed.contains(*path) && !is_known
    });
    Ok(changed.map(|((path, _), (old, new))| Finding::of(Problem {
        blocks: true,
        rule: OWN_WORKFLOW.into(),
        file: (*path).into(),
        line: 1,
        symbol: (*path).into(),
        expected: if old.is_some() { "the file of the target branch" } else { "the file that goodfence writes" }.into(),
        actual: new.map_or_else(|| REMOVED.into(), |raw| format!("changed to {}", &sha256(&raw)[..12])),
        // No command: which one works depends on the clone, and an approval has to fit in each clone.
        detail: format!("This changes the check itself. An owner must approve it. To take it back, {}; then commit what changed", if old.is_some() {
            "give the file the content that it has on the target branch"
        } else {
            "delete the file"
        }),
        anchor: (*path).into(),
    })).collect())
}

/// What an approval of a finding is for. Of a rule that nobody listed, nobody knows it.
fn yes_to(rule: &str) -> Yes {
    rules::find(rule).map_or(Yes::Settings, |rule| rule.yes)
}

/// What an approval holds on to that is for the whole change. Where the content is out of reach, nobody can say yes.
fn hold_change(judged: &Judged<'_>, findings: &mut [Finding]) -> FenceResult<()> {
    for finding in findings.iter_mut().filter(|f| f.hard() && yes_to(&f.rule) != Yes::Finding) {
        let Bound { words, subject: named } = Bound::of(finding);
        finding.subject = if yes_to(&finding.rule) != Yes::Settings || is_in_reach(judged.c, &finding.file)? { subject([&*named, judged.change.as_bytes()]) } else { UNREAD.into() };
        finding.words = words;
    }
    Ok(())
}

/// Whether what is at this path lies in this repository, also behind links, and can be read. A file that is gone hides nothing.
fn is_in_reach(side: &Ctx<'_>, path: &str) -> FenceResult<bool> {
    let End::Inside(real) = Links::new(&side.listing.links).end(path) else { return Ok(false) };
    let is_blocked = real.match_indices('/').map(|(at, _)| &real[..at]).chain([&*real]).any(|path| side.listing.blocked.contains_key(path));
    Ok(!is_blocked && (!side.listing.files.contains_key(&real) || side.read.read(&[&real])?.pop().flatten().is_some()))
}

fn sources(side: &Ctx<'_>, config: Option<&[u8]>) -> FenceResult<Sources> {
    let mut out = Sources::new();
    let Some(config) = config else { return Ok(out) };
    let rest = side.read.read(&FILES[1..])?;
    out.extend(FILES[1..].iter().zip(rest).filter_map(|(path, raw)| Some(((*path).to_owned(), raw?))));
    out.insert(FILES[0].into(), config.to_vec());
    Ok(out)
}

/// Where a loosening is a finding. Elsewhere it is told, and has no effect either.
fn stops_loosening(channel: Channel) -> bool {
    matches!(channel, Channel::Ci | Channel::PrePush { to_target: true })
}

const REMOVED: &str = "removed";

fn policy_finding(rule: &str, symbol: &str, expected: &str, actual: &str, detail: String) -> Finding {
    Finding::of(Problem {
        blocks: true,
        rule: format!("goodfence-{rule}"),
        file: FILES[0].into(),
        line: 1,
        symbol: symbol.into(),
        expected: expected.into(),
        actual: actual.into(),
        detail,
        anchor: format!("{symbol} {actual}"),
    })
}

/// The policies that judge, that of the target first, then what is wrong with that of the change, and what it loosens.
fn read_policies(policies: &[Sources; 2], notices: &mut Vec<String>) -> FenceResult<(Vec<Rules>, Vec<Finding>, Vec<Finding>)> {
    let (mut findings, mut loosened) = (vec![], vec![]);
    let [target, change] = policies;
    let target = match policy2::read_compatible(target) {
        // Without this nobody could ever repair it.
        Err(err) if Policy::is_wrong(&err) => {
            let detail = format!("{}. So only the policy of the change judges, and an owner has to look at all of it", err.message);
            loosened.push(policy_finding("policy-loosened", "policy", "a target with a policy that can be read", "unreadable on the target", detail));
            None
        }
        found => found?,
    };
    let change = match policy2::read(change) {
        Err(err) if Policy::is_wrong(&err) => {
            findings.push(policy_finding("policy-invalid", "policy", "a policy that can be read", "invalid", err.message));
            None
        }
        found => {
            let found = found?;
            if let (None, Some(target)) = (&found, &target) {
                let branch = target.config.target.as_deref().unwrap_or("TARGET");
                let detail = format!("the change removes the policy, bring it back from the target branch: git checkout {branch} -- {}", FILES[0]);
                loosened.push(policy_finding("policy-loosened", "policy", "as strict as on the target", REMOVED, detail));
            }
            found
        }
    };
    if policies.iter().any(takes) && takes(&policies[1]) {
        let unread: Vec<_> = FILES[1..].iter().filter(|path| policies[1].contains_key(**path)).copied().collect();
        if !unread.is_empty() {
            notices.push(format!("[NOT READ] `schema = 2` stores no exceptions, so nothing reads these files: {}", unread.join(", ")));
        }
    }
    let rules = match (target, change) {
        (Some(target), Some(change)) => {
            loosened.extend(policy2::loosened(&target, &change)?);
            let same = target.config == change.config && target.block_removed == change.block_removed;
            if same { vec![change] } else { vec![target, change] }
        }
        (None, Some(change)) if loosened.is_empty() => {
            let settings = policy2::render(&change)?;
            let settings: Vec<_> = settings.lines().filter(|line| !line.is_empty()).collect();
            notices.push(format!("[FIRST POLICY] the target has none, so this one judges both sides: {}", settings.join("; ")));
            vec![change]
        }
        (target, change) => target.into_iter().chain(change).collect(),
    };
    Ok((rules, findings, loosened))
}

/// Adds what is not there yet. Two policies find the same thing with other totals, and the anchor has no totals.
fn add_new(all: &mut Vec<Finding>, more: Vec<Finding>) {
    let key = |f: &Finding| (f.hard(), f.rule.clone(), f.file.clone(), f.symbol.clone(), f.anchor.clone());
    let known: BTreeSet<_> = all.iter().map(key).collect();
    all.extend(more.into_iter().filter(|f| !known.contains(&key(f))));
}

/// Adds what the policy of the change counts. Where both count the same thing in a file, only what the stricter one found
/// stays, and no warning stays beside a stop. The change can swap one rule for another, so what goes is named if it differs.
fn add_stricter(all: &mut Vec<Finding>, more: Vec<Finding>) {
    // One of them may only report the circle at which the other one stops.
    let thing = |f: &Finding| (f.rule.replace("cycle-report", "cycle-new"), f.file.clone(), f.symbol.clone());
    let number = |text: &str| text.trim_start_matches("<= ").split(' ').next().and_then(|word| word.parse::<i64>().ok()).unwrap_or(0);
    let most = |findings: &[Finding]| {
        let mut out = BTreeMap::new();
        for f in findings {
            let beyond = (f.hard(), number(&f.actual) - number(&f.expected));
            out.entry(thing(f)).and_modify(|most| *most = beyond.max(*most)).or_insert(beyond);
        }
        out
    };
    let place = |f: &Finding| (thing(f), f.line, f.expected.clone(), f.actual.clone());
    let (old, new, told) = (most(all), most(&more), all.iter().map(place).collect::<BTreeSet<_>>());
    all.retain(|f| old.get(&thing(f)) >= new.get(&thing(f)) && f.hard() == old[&thing(f)].0);
    for f in more.into_iter().filter(|f| f.hard() == new[&thing(f)].0) {
        if new.get(&thing(&f)) > old.get(&thing(&f)) {
            all.push(f);
        } else if f.hard() && !told.contains(&place(&f)) && let Some(kept) = all.iter_mut().find(|kept| thing(kept) == thing(&f)) {
            kept.detail += &format!("; the rules of this change find {} at line {}, expected {}", f.actual, f.line, f.expected);
        }
    }
}

fn as_warning(finding: Finding) -> Finding {
    Finding { severity: "WARN".into(), ..finding }
}

/// The findings that are left, those that an owner let through, and one line for each of these.
fn approve(judged: &Judged<'_>, findings: Vec<Finding>, notices: &mut Vec<String>) -> (Vec<Finding>, Vec<Finding>, Vec<String>) {
    let Some(place) = judged.place else { return (findings, vec![], vec![]) };
    let Sorted { mut open, approved, others } = sort(findings, judged.approvals, place);
    for card in open.iter().filter(|card| card.is_of_whole_change()) {
        let named = |line: &'_ str| line.rsplit_once(" [").map(|(named, _)| named.to_owned());
        if let Some(named) = named(&card.line).filter(|name| judged.approvals.iter().any(|a| named(a.line()).as_ref() == Some(name))) {
            notices.push(format!("[APPROVAL ENDED] {named}: this yes was for another state of the change or of the owners, so an owner looks again"));
        }
    }
    if judged.channel == Channel::Ci && !open.is_empty() {
        notices.push("[TO APPROVE] an owner writes a comment that has nothing but the lines that they approve:".into());
        notices.extend(open.iter().take(LINES).map(|card| card.line.clone()));
        if open.iter().take(LINES).any(Card::is_of_whole_change) {
            notices.push(SAY_LAST.into());
        }
        if open.len() > LINES {
            notices.push(format!("{} more follow", open.len() - LINES));
        }
        // Only now, because an approval holds on to the text of a finding.
        let printed = open.iter_mut().take(LINES).flat_map(|card| &mut card.findings);
        printed.filter(|f| f.detail.ends_with(authority::words::APPROVABLE)).for_each(|f| f.detail += authority::words::BY_LINE);
    }
    // The line of the approval comes last: whoever notes its use looks for it there.
    let line = |f: &Finding| {
        let by = judged.approvals.iter().find(|a| !sort(vec![f.clone()], std::slice::from_ref(*a), place).approved.is_empty());
        format!("[APPROVED] {} {}:{} {} by: {}", f.rule, printable(&f.file), f.line, printable(&f.symbol), by.map_or("", |a| a.line()))
    };
    let lines = approved.iter().map(line).collect();
    (open.into_iter().flat_map(|card| card.findings).chain(others).collect(), approved, lines)
}

/// Beside the line of such a finding.
pub(crate) const SAY_LAST: &str = "Say yes last to settings, a weaker check, an empty test, stored answers or what nobody could read: each further change ends it.";

impl Card {
    pub(crate) fn is_of_whole_change(&self) -> bool {
        self.findings.iter().any(|finding| yes_to(&finding.rule) != Yes::Finding)
    }
}

/// Both sides under one policy.
struct Pass {
    numbers: Vec<Finding>,
    findings: Vec<Finding>,
    removed: Vec<Finding>,
    outcome: Outcome,
}

impl Pass {
    fn new(judged: &Judged<'_>, rules: &Rules, older: Option<&Policy>, scan: &Scanner<'_>) -> FenceResult<Self> {
        let mut before = scan(judged.b, &rules.config)?;
        let mut other = if judged.is_same { None } else { Some(scan(judged.c, &rules.config)?) };
        if ignores::is_pyright_off(judged.b)? {
            ignores::without_pyright_modes(judged, [Some(&mut before), other.as_mut()])?;
        }
        without_reasons(&mut before, false);
        if let Some(other) = &mut other {
            without_reasons(other, true);
        }
        let before = &before;
        let after = other.as_ref().unwrap_or(before);
        let mut numbers = totals::rises(before, after, rules)?;
        bind(&mut numbers, judged, after)?;
        let mut findings = Vec::new();
        let tested = tests::compare(before, after)?;
        unread(before, after, judged, &mut findings)?;
        let mut outcome = without_debt(judged, rules, before, after)?;
        drop_told(&mut outcome.findings, &tested.findings, after);
        findings.append(&mut outcome.findings);
        findings.extend(tested.findings);
        tell_guarded(&mut findings, tested.new, after);
        findings.extend(older.map(|older| authority::no_longer_excepted(older, [before, after], judged.changed, judged.day)).unwrap_or_default());
        Ok(Self { numbers, findings, removed: tested.removed, outcome })
    }
}

/// How a skip in the body of a test looks. Only a mark makes a test a skipped one, so each of these is a skip of its own.
const IN_BODY: [&str; 8] = ["pytest.skip()", "pytest.xfail()", "unittest.SkipTest", "this.skip()", "Assert.Ignore/", "Catch2 SKIP", "GTEST_SKIP (", "XCTSkip"];

/// The rules for skips and empty bodies look at places, the law at tests. What both found stays once. A test takes only the
/// nearest mark between the test before it and itself, so that any other skip is still told. An explained mark is no place,
/// so that test takes none.
fn drop_told(places: &mut Vec<Finding>, tests: &[Finding], after: &Scan) {
    for test in tests {
        let file = after.files.iter().find(|file| file.raw_path == test.file);
        let facts = || file.iter().flat_map(|file| &file.test_integrity.tests);
        // In a call of several lines the place is the line of the edit, and the mark begins above it.
        let skip_at = |place: &Finding| {
            let calls = file.iter().flat_map(|file| &file.directives).filter(|skip| (skip.line..=skip.end_line.max(skip.line)).contains(&place.line));
            let same = calls.filter(|skip| crate::graph::skip(&test.file, skip) == (place.rule.as_str(), place.symbol.as_str(), place.actual.as_str()));
            same.max_by_key(|skip| skip.line)
        };
        let mark = |place: &Finding| skip_at(place).map_or(place.line, |skip| skip.line);
        // A mark with a reason above a class knows the names of what it covers. If that is more than tests, nothing else tells
        // that they do not run.
        let covers = |place: &Finding| skip_at(place).filter(|skip| skip.line <= test.line).is_some_and(|skip| {
            let covered: BTreeSet<_> = Skipped::read(skip).identity.iter().filter_map(|key| Some(key.split_once('\t')?.1.to_owned())).collect();
            let name = |fact: &TestFact| member_sig(fact.name.rsplit('.').next().unwrap_or_default(), false);
            let (names, own) = (facts().map(name).collect(), facts().filter(|fact| fact.line == test.line).map(name).next());
            own.is_some_and(|own| covered.contains(&own)) && covered.is_subset(&names)
        });
        let previous = facts().map(|fact| fact.line).filter(|line| *line < test.line).max().unwrap_or(0);
        let is_explained = facts().any(|fact| fact.line == test.line && fact.explained && !fact.no_reason);
        let is_own_mark = |place: &Finding| ((previous + 1..=test.line).contains(&mark(place)) || covers(place)) && !is_explained && !IN_BODY.iter().any(|call| place.symbol.contains(call) || place.actual.contains(call));
        let same = |place: &Finding| match place.rule.as_str() {
            // That a check always holds says more than how many are gone.
            "goodfence-test-gutted" => place.symbol == test.symbol && place.actual == "empty",
            "goodfence-test-skip-added" => place.rule == test.rule && place.file == test.file && is_own_mark(place),
            _ => false,
        };
        let nearest = places.iter().enumerate().filter(|(_, place)| same(place)).min_by_key(|(_, place)| mark(place).abs_diff(test.line));
        if let Some((at, _)) = nearest {
            places.remove(at);
        }
    }
    // At these places no reason counts.
    for place in places.iter_mut().filter(|place| place.rule == "goodfence-test-skip-added") {
        let has_marks = !["JS/TS ", "C/C++ ", "C++ "].iter().any(|language| place.symbol.starts_with(language));
        place.expected = "active test".into();
        place.detail = if has_marks { tests::DOES_NOT_RUN_THERE } else { tests::DOES_NOT_RUN }.into();
    }
}

/// A reason counts only in the mark above a test that `tests::compare` judges. Each other skip with one is a skip like any other.
fn without_reasons(scan: &mut Scan, is_change: bool) {
    for file in &mut scan.files {
        let is_exempt = |skip: &&mut DirectiveFact| skip.rule == "goodfence-test-skip-exempt";
        let mut at: BTreeMap<u32, usize> = BTreeMap::new();
        file.directives.iter_mut().filter(is_exempt).for_each(|skip| *at.entry(skip.line).or_default() += 1);
        let mut judged: BTreeMap<u32, usize> = BTreeMap::new();
        file.test_integrity.marks.iter().filter(|_| is_change).for_each(|line| *judged.entry(*line).or_default() += 1);
        // One skip more on a line than marks could be the one of another test.
        let is_free = |line: &u32| judged.get(line).is_some_and(|marks| at[line] <= *marks);
        for skip in file.directives.iter_mut().filter(is_exempt).filter(|skip| !is_free(&skip.line)) {
            let mut fact = Skipped::read(skip);
            fact.leave_shared_lines();
            skip.rule = "goodfence-test-skip-added".into();
            skip.detail = Skipped::split(skip).1.to_owned();
            fact.attach(skip);
        }
    }
}

/// A new test of a script that a plain condition keeps off one system takes nothing away. In Python any other file can give
/// `os` or `pytest` another meaning there, so each skip stops.
fn tell_guarded(findings: &mut [Finding], mut new: BTreeSet<(String, u32)>, after: &Scan) {
    for finding in findings.iter_mut().filter(|f| f.hard() && f.rule == "goodfence-test-skip-added") {
        let place = (finding.file.clone(), finding.line);
        let Some(file) = after.files.iter().find(|file| new.contains(&place) && file.raw_path == finding.file) else { continue };
        // The reader of scripts has judged the condition itself. A second skip beside it stays a finding.
        if file.test_integrity.tests.iter().any(|test| test.line == finding.line && test.guarded) && new.remove(&place) {
            finding.severity = "WARN".into();
            finding.detail = format!("{}: one system is left out. No script test of the target is gone, so {}", RUNS_ON_SOME, words::ONCE);
        }
    }
}

fn file_language(path: &str, after: &Scan) -> Option<&'static str> {
    let script = after.scripts.iter().find(|file| file.path == path).map(|file| file.lang);
    script.or_else(|| classify_source(path).map(|(dialect, _)| language(dialect)))
}

/// What an approval of a number that rose holds on to: the amount, and everything of that language that the change has
/// touched. The totals of the target may move.
fn bind(findings: &mut [Finding], judged: &Judged<'_>, after: &Scan) -> FenceResult<()> {
    let digests: BTreeMap<&str, &str> = after
        .files
        .iter()
        .map(|file| (file.raw_path.as_str(), file.content_sha256.as_str()))
        .chain(after.scripts.iter().map(|file| (file.path.as_str(), file.digest.as_str())))
        .collect();
    let changed: Vec<_> = judged.changed.iter().map(|path| (path.as_str(), file_language(path, after))).collect();
    // A manifest can lead an import to another place without any change of the file that imports.
    let others: Vec<&str> = changed.iter().filter(|(path, lang)| lang.is_none() && !FILES.contains(path)).map(|(path, _)| *path).collect();
    let mut manifests = None;
    for finding in findings.iter_mut().filter(|finding| finding.hard() && finding.subject.is_empty()) {
        let lang = file_language(&finding.file, after);
        let mut parts = vec![finding.anchor.clone().into_bytes()];
        for (path, _) in changed.iter().filter(|(_, other)| other.is_some() && *other == lang) {
            parts.extend([path.as_bytes().to_vec(), digests.get(path).copied().unwrap_or_default().into()]);
        }
        if matches!(finding.rule.as_str(), "goodfence-layer-forbidden" | "goodfence-layer-unresolved") {
            if manifests.is_none() {
                let texts = judged.c.read.read(&others)?;
                manifests = Some(others.iter().zip(texts).flat_map(|(path, raw)| [path.as_bytes().to_vec(), sha256(&raw.unwrap_or_default()).into()]).collect::<Vec<_>>());
            }
            parts.extend(manifests.iter().flatten().cloned());
        }
        finding.words = format!("{} in {}", finding.anchor.replace('\0', " "), finding.file);
        finding.subject = subject(parts.iter().map(Vec::as_slice));
    }
    Ok(())
}

/// A file that nobody could read in full. The errors behind which only an import may hide belong to the rules for layers.
/// The same mistake in the same line stopped its author, and nobody else.
fn unread(before: &Scan, after: &Scan, judged: &Judged<'_>, out: &mut Vec<Finding>) -> FenceResult<()> {
    let is_syntax = |error: &&ParseErrorFact| error.rule.is_empty() && (error.cause == "python-syntax" || !hides_imports(&error.cause));
    let known: BTreeMap<&str, &FileFacts> = before.files.iter().map(|file| (file.raw_path.as_str(), file)).collect();
    for file in &after.files {
        let path = &file.raw_path;
        let mut errors: Vec<_> = file.errors.iter().filter(is_syntax).collect();
        let Some(mut error) = errors.first().copied() else { continue };
        let was = known.get(path.as_str());
        let mut old = was.is_some();
        if let Some(was) = was.filter(|_| judged.changed.contains(path)) {
            let mistakes = |side: &Ctx<'_>, errors: &[&ParseErrorFact]| -> FenceResult<Vec<_>> {
                let raw = side.read.read(&[path])?.pop().flatten().unwrap_or_default();
                let lines: Vec<&[u8]> = raw.split(|byte| *byte == b'\n').collect();
                let text = |error: &ParseErrorFact| (error.line as usize).checked_sub(1).and_then(|at| lines.get(at)).map_or(Vec::new(), |line| line.trim_ascii().to_vec());
                Ok(errors.iter().map(|error| (error.cause.clone(), error.detail.clone(), text(error))).collect())
            };
            let mut left = BTreeMap::new();
            mistakes(judged.b, &was.errors.iter().filter(is_syntax).collect::<Vec<_>>())?.into_iter().for_each(|one| *left.entry(one).or_insert(0) += 1);
            let mut now = mistakes(judged.c, &errors)?.into_iter();
            // Each one of the target stands for one.
            errors.retain(|_| now.next().is_none_or(|one| left.get_mut(&one).filter(|n| **n > 0).map(|n| *n -= 1).is_none()));
            error = errors.first().copied().unwrap_or(error);
            old = errors.is_empty();
        }
        let why = if old { "nobody can judge this file, and it was there before this change" } else { "nobody can judge what is behind the mistake" };
        let detail = if error.detail.is_empty() { why.into() } else { format!("{}: {why}", error.detail) };
        out.push(Finding::of(Problem {
            blocks: !old,
            rule: "goodfence-parse-skipped".into(),
            file: path.clone(),
            line: error.line.max(1),
            symbol: path.clone(),
            expected: "a file that can be read in full".into(),
            actual: error.cause.clone(),
            detail,
            anchor: format!("{path}\0{}", error.cause),
        }));
    }
    Ok(())
}

/// Everything that the rules find about which the law says nothing. They get a policy that has stored nothing.
fn without_debt(judged: &Judged<'_>, rules: &Rules, before: &Scan, after: &Scan) -> FenceResult<Outcome> {
    let policy = nothing_stored(&rules.config)?;
    let paths = after.files.iter().filter(|file| judged.changed.contains(&file.raw_path)).map(|file| file.raw_path.as_str()).collect::<Vec<_>>();
    // The lines of the readers: other line ends or a byte order mark add none.
    let text = |path: &str, raw: Vec<u8>| classify_source(path).map(|(dialect, _)| source_text(&raw, dialect).into_owned()).unwrap_or(raw);
    let texts = |side: &Ctx<'_>| -> FenceResult<BTreeMap<&str, Vec<u8>>> {
        Ok(paths.iter().copied().zip(side.read.read(&paths)?).filter_map(|(path, raw)| Some((path, text(path, raw?)))).collect())
    };
    let (old, new) = (texts(judged.b)?, texts(judged.c)?);
    let is_old = |path: &str| judged.b.listing.files.contains_key(path);
    let added = authority::added_lines_for(
        after.files.iter(),
        judged.changed,
        is_old,
        |path| old.get(path).map(Vec::as_slice),
        |path| new.get(path).map(Vec::as_slice),
    );
    let branches = protected_names(judged, &policy.config);
    let compare = |after: &Scan, diff: DiffLines<'_>, enforce_junit| {
        let extras = EvalExtras { skips: None, junit: judged.junit, enforce_junit, branches: Some(&branches) };
        let scans = CompareScans { before, after, under_target: after };
        authority::compare_with_skips_and_junit(&policy, &policy, scans, diff, extras, NO_DAY)
    };
    let enforce_junit = !matches!(judged.channel, Channel::PrePush { .. });
    let mut outcome = compare(after, DiffLines { changed: judged.changed, added: &added }, enforce_junit)?;
    outcome.findings.retain(|finding| !REPLACED.contains(&finding.rule.as_str()));
    // Whoever made it unreadable was stopped then. A check that is known to go is a finding of its own.
    for finding in outcome.findings.iter_mut().filter(|finding| is_not_compared(&finding.rule, &finding.symbol, &finding.detail)) {
        let what = if is_workflow_path(&finding.file) { "workflow" } else { "file" };
        finding.expected = format!("a {what} that goodfence could read on the target");
        finding.settle_as_known();
    }
    // What the target has too is not the work of this change.
    let (none, nothing_added) = (BTreeSet::new(), BTreeMap::new());
    let mut known = match outcome.findings.is_empty() {
        true => vec![],
        false => compare(before, DiffLines { changed: &none, added: &nothing_added }, false)?.findings,
    };
    let printed = |f: &Finding| [&f.rule, &f.file, &f.symbol, &f.expected, &f.actual, &f.detail].map(String::clone);
    let (old, new): (Vec<_>, Vec<_>) = std::mem::take(&mut outcome.findings).into_iter().partition(|finding| {
        let edited = authority::hides_more(finding) && judged.changed.contains(&finding.file);
        let place = known.iter().position(|k| finding.hard() && !edited && k.hard() && printed(k) == printed(finding));
        place.map(|at| known.swap_remove(at)).is_some()
    });
    let mut warned = Outcome::of(&outcome.mode, old);
    let same = warned.findings.clone();
    warned.known_before(&same, judged.changed, &BTreeSet::new());
    let read = |side: &Ctx<'_>, path: &str| -> FenceResult<Option<Cow<'static, [u8]>>> {
        Ok(side.read.read(&[path])?.pop().flatten().map(Cow::Owned))
    };
    let packed = authority::compression(
        &policy,
        judged.changed,
        [before, after],
        [&|path| read(judged.b, path), &|path| read(judged.c, path)],
        true,
    )?;
    outcome.findings = new.into_iter().chain(warned.findings).chain(packed).collect();
    Ok(outcome)
}

pub(crate) const CI_DECIDES: &str = "[CI DECIDES]";
pub(crate) const OWNER_REVIEW: &str = "[OWNER REVIEW REQUIRED]";
pub(crate) const NO_WAY_AROUND: &str = "Fix them, or the owner runs `goodfence accept` at a terminal for this change. Do not use \
    `--no-verify`: it also skips the check on the target.";

pub(crate) const NOTHING_FETCHED: &str = "Fix them. Do not use `--no-verify`: it also skips the check on the target.";

/// The branch that the change is for, or the names that it probably has where nobody says it.
fn protected_names(judged: &Judged<'_>, config: &Config) -> Vec<String> {
    let of_policy = config.target.as_deref().map(|target| {
        let target = target.strip_prefix("refs/remotes/").or(target.strip_prefix("refs/heads/")).unwrap_or(target);
        ["origin/", "upstream/"].into_iter().find_map(|remote| target.strip_prefix(remote)).unwrap_or(target)
    });
    let is_commit = |name: &str| name.len() >= 7 && name.bytes().all(|b| b.is_ascii_hexdigit());
    match judged.branch.or(of_policy.filter(|name| *name != "HEAD" && !is_commit(name))) {
        Some(name) => vec![name.into()],
        None => ["main", "master"].map(String::from).into(),
    }
}

/// Read from the target alone, so that no change can add it for itself. A workflow that the change edits does not count:
/// GitHub runs that one as the request has it.
fn target_checks(judged: &Judged<'_>) -> FenceResult<bool> {
    let Some(branch) = judged.branch else { return Ok(false) };
    let files = judged.b.listing.files.keys().filter(|path| is_workflow_path(path) && !judged.changed.contains(*path));
    let paths: Vec<&str> = files.map(String::as_str).collect();
    let texts = judged.b.read.read(&paths)?;
    Ok(paths.iter().zip(&texts).any(|(path, raw)| raw.as_ref().is_some_and(|raw| always_judges(path, raw, "goodfence check --ci", branch))))
}

/// No rule that is left has a date.
const NO_DAY: &str = "1970-01-01";

/// These settings as a policy that permits nothing besides, for the rules that ask for a whole one.
pub(crate) fn nothing_stored(config: &Config) -> FenceResult<Policy> {
    let texts = ["mode = \"team\"\n", "schema = 1\ndetector = \"goodfence/2\"\n"];
    let files = FILES.iter().zip(texts).map(|(path, text)| ((*path).to_owned(), text.as_bytes().to_vec())).collect();
    let mut policy = Policy::load(&files)?;
    policy.config = config.clone();
    Ok(policy)
}

#[cfg(test)]
mod examples {
    use super::*;
    use crate::{
        authority::layers::Layers,
        check::{extract, reduce, settle_loaded},
        facts_types::PaddedSource,
        gate_configs::takeover::LINK,
        law::approval::{Approval, Comment, Place, Record, of_change, parse},
        resolvers::{ctx::{Listing, Read}, in_tree},
    };

    type Files = Vec<(&'static str, String)>;

    /// The files, and the paths of those that can be executed.
    struct Tree(Sources, BTreeSet<String>);

    impl Read for Tree {
        fn read(&self, paths: &[&str]) -> FenceResult<Vec<Option<Vec<u8>>>> {
            Ok(paths.iter().map(|path| self.0.get(*path).filter(|raw| !raw.starts_with(&[LINK]) && !raw.starts_with(&[SUBMODULE]) && *raw != UNREADABLE).cloned()).collect())
        }
    }

    /// The text of a file that is there and that nobody can read.
    const UNREADABLE: &[u8] = b"\x01";
    /// Before the text of a file that can be executed.
    const EXECUTABLE: char = '\u{2}';
    /// Before the commit of a submodule.
    const SUBMODULE: u8 = 3;

    impl Tree {
        fn new(policy: Option<&str>, files: &Files) -> Self {
            let text = policy.map(|policy| (FILES[0].to_owned(), policy.as_bytes().to_vec()));
            let programs = files.iter().filter(|(_, text)| text.starts_with(EXECUTABLE)).map(|(path, _)| (*path).to_owned());
            Self(files.iter().map(|(path, text)| ((*path).to_owned(), text.trim_start_matches(EXECUTABLE).into())).chain(text).collect(), programs.collect())
        }

        fn record(&self, path: &str) -> Option<Record> {
            let raw = self.0.get(path)?;
            let mode = match raw.first() {
                Some(&LINK) => 0o120_000,
                Some(&SUBMODULE) => 0o160_000,
                _ if self.1.contains(path) => 0o100_755,
                _ => 0o100_644,
            };
            Some((mode, *blake3::hash(raw).as_bytes()))
        }

        fn scan(&self, cfg: &Config) -> FenceResult<Scan> {
            let mut files = Vec::new();
            for (path, raw) in self.0.iter().filter(|(path, _)| cfg.includes(path)) {
                let Some((dialect, role)) = classify_source(path) else { continue };
                let mut data = raw.clone();
                let source = PaddedSource::from_vec(path, dialect, role, &mut data);
                files.push(extract(&source)?);
            }
            let (listing, includes) = (Listing::new(self.0.keys().map(|path| (path, 0o100_644))), |path: &str| cfg.includes(path));
            let resolve = |files: &[FileFacts], offsets: &_| in_tree(Ctx { files, cfg: cfg.layers(), listing: &listing, read: self, includes: &includes, unity: None }, &self.0, offsets);
            settle_loaded(&mut files, self, &BTreeMap::new(), resolve)?;
            let (links, data): (Sources, Sources) = self.0.clone().into_iter().partition(|(_, raw)| raw.starts_with(&[LINK]));
            let mut scan = Scan { paths: self.0.keys().cloned().collect(), ..reduce(files, &data, cfg, None)? };
            scan.gate_configs.extend(links);
            Ok(scan)
        }
    }

    /// One judgement. The policy of each side is a text or missing.
    struct Case<'a> {
        policies: [Option<&'a str>; 2],
        before: Files,
        after: Files,
        channel: Channel,
        approvals: Vec<Approval>,
        place: Option<Place>,
    }

    impl<'a> Case<'a> {
        fn new(policies: [Option<&'a str>; 2], before: Files, after: Files) -> Self {
            Self { policies, before, after, channel: Channel::Ci, approvals: vec![], place: None }
        }

        fn at(self, channel: Channel) -> Self {
            Self { channel, ..self }
        }

        fn judge(&self) -> FenceResult<Option<Outcome>> {
            let trees = [Tree::new(self.policies[0], &self.before), Tree::new(self.policies[1], &self.after)];
            let records = trees.each_ref().map(|tree| tree.0.keys().filter_map(|path| Some((path.clone(), tree.record(path)?))).collect::<BTreeMap<_, _>>());
            let links = |i: usize| trees[i].0.iter().filter_map(|(path, raw)| Some((path.clone(), raw.strip_prefix(&[LINK])?.to_vec()))).collect();
            let listing = |i: usize| Listing { links: links(i), ..Listing::new(records[i].iter().map(|(path, record)| (path, record.0))) };
            let listings = [listing(0), listing(1)];
            let cfg = Layers::default();
            let ctx = |i: usize| Ctx { files: &[], cfg: &cfg, listing: &listings[i], read: &trees[i], includes: &|_| true, unity: None };
            let all = records[0].keys().chain(records[1].keys());
            let changed: BTreeSet<String> = all.filter(|path| records[0].get(*path) != records[1].get(*path)).cloned().collect();
            let change = of_change(changed.iter().map(|path| (path.as_str(), trees.each_ref().map(|tree| tree.record(path)))));
            let added = changed.iter().filter(|path| !trees[0].0.contains_key(*path)).cloned().collect();
            let raw = |i: usize, path: &str| trees[i].0.get(path).map_or(&[][..], Vec::as_slice);
            let brought = changed.iter().filter(|path| returns::brings(raw(0, path), raw(1, path)));
            let judged = Judged {
                b: &ctx(0),
                c: &ctx(1),
                channel: self.channel,
                raw_b: self.policies[0].map(str::as_bytes),
                raw_c: self.policies[1].map(str::as_bytes),
                changed: &changed,
                is_step: false,
                change: &change,
                day: NO_DAY,
                is_same: records[0] == records[1],
                added: &added,
                junit: None,
                approvals: &self.approvals,
                place: self.place.as_ref(),
                branch: None,
                returns: &|| Ok(brought.clone().map(|path| returns::Return { path: path.clone(), is_new: true, is_finder: false }).collect()),
            };
            judge(&judged, &|side: &Ctx<'_>, cfg: &Config| trees[usize::from(!std::ptr::eq(side.listing, &listings[0]))].scan(cfg))
        }

        fn outcome(&self) -> Outcome {
            self.judge().unwrap().expect("one side has schema 2")
        }

        /// The names of the rules that block.
        fn blocks(&self) -> Vec<String> {
            let hard = self.outcome().findings.into_iter().filter(Finding::hard);
            hard.map(|f| f.rule.trim_start_matches("goodfence-").to_owned()).collect()
        }
    }

    const P0: &str = "schema = 2\n";
    const NOTHING: [&str; 0] = [];

    fn limit(lines: u32) -> String {
        format!("schema = 2\nsize.fail_lines = {lines}\n")
    }

    fn lines(n: usize) -> String {
        "x = 1\n".repeat(n)
    }

    fn py(n: usize, ignores: usize) -> String {
        "x = 1  # type: ignore[arg-type]\n".repeat(ignores) + &lines(n - ignores)
    }

    fn one(path: &'static str, text: String) -> Files {
        vec![(path, text)]
    }

    fn test(name: &str, asserts: usize) -> String {
        let checks: String = (0..asserts).map(|i| format!("    assert f({i}) == {i}\n")).collect();
        format!("def {name}():\n    f = load()\n    g = f.other\n    h = g.more\n{checks}\n\n")
    }

    #[test]
    fn two_old_policies_are_not_judged_here() {
        let old = Some("schema = 1\n");
        let change = || (one("a.py", py(10, 0)), one("a.py", py(10, 1)));
        let (before, after) = change();
        assert!(Case::new([old, old], before, after).judge().unwrap().is_none());
        let (before, after) = change();
        assert!(Case::new([None, None], before, after).judge().unwrap().is_none());
    }

    #[test]
    fn a_mode_of_pyright_is_an_ignore_unless_the_target_switches_pyright_off() {
        let blocks = |settings: &[(&'static str, &str)], comment: &str| {
            let tree = |head: &str| {
                let mut files = one("a.py", format!("{head}{}", py(10, 0)));
                files.extend(settings.iter().map(|(path, text)| (*path, (*text).to_owned())));
                files
            };
            !Case::new([Some(P0), Some(P0)], tree(""), tree(comment)).blocks().is_empty()
        };
        let (json, toml, basic) = ("pyrightconfig.json", "pyproject.toml", "# pyright: basic\n");
        let off = "{\"typeCheckingMode\": \"off\", \"include\": [\"src\"]} // why";
        for (settings, comment, expected) in [
            (vec![], basic, true),
            (vec![(json, off)], basic, false),
            (vec![(json, off)], "# pyright: standard\n", false),
            (vec![(toml, "[tool.pyright]\ntypeCheckingMode = \"off\"\n")], basic, false),
            (vec![(json, "{\"typeCheckingMode\": \"basic\"}")], basic, true),
            (vec![(json, "{\"typeCheckingMode\": \"strict\"}"), (toml, "[tool.pyright]\ntypeCheckingMode = \"off\"\n")], basic, true),
            (vec![(json, "{// \"typeCheckingMode\": \"off\"\n}")], basic, true),
            // A rule of its own, or a second file: `basic` can take checks away there.
            (vec![(json, "{\"typeCheckingMode\": \"off\", \"reportUnusedVariable\": true}")], basic, true),
            (vec![(json, off), ("src/pyrightconfig.json", "{}")], basic, true),
            (vec![(json, off)], "# pyright: basic, reportCallIssue=false\n", true),
            (vec![(json, off)], "# mypy: allow-untyped-defs\n", true),
        ] {
            assert_eq!(blocks(&settings, comment), expected, "{settings:?} {comment}");
        }
        // Another order in the same file: then the mode can take away what that one had switched on.
        let turns = |before: &[(&'static str, &str)], after: &[(&'static str, &str)]| {
            let tree = |files: &[(&'static str, &str)]| -> Files {
                let mut out = one(json, off.into());
                out.extend(files.iter().flat_map(|(path, head)| one(path, format!("{head}{}", py(10, 0)))));
                out
            };
            !Case::new([Some(P0), Some(P0)], tree(before), tree(after)).blocks().is_empty()
        };
        let strict = "# pyright: strict\n";
        assert!(turns(&[("a.py", strict)], &[("a.py", "# pyright: strict\n# pyright: basic\n")]));
        assert!(turns(&[("a.py", strict)], &[("a.py", basic)]));
        assert!(turns(&[("a.py", "# pyright: reportCallIssue=true\n")], &[("a.py", basic)]));
        assert!(turns(&[("a.py", "")], &[("a.py", "# pyright: strict\n# pyright: basic\n")]));
        assert!(turns(&[("a.py", strict)], &[("b.py", basic)]));
        assert!(!turns(&[("a.py", strict)], &[("a.py", strict), ("b.py", basic)]));
        assert!(!turns(&[("a.py", basic)], &[("a.py", strict)]));
    }

    #[test]
    fn a_line_that_relaxes_a_type_checker_is_told_as_one() {
        let told = |comment: &str| {
            let change = one("a.py", format!("x = 1  # noqa: E501\n{comment}{}", py(10, 0)));
            let found = Case::new([Some(P0), Some(P0)], one("a.py", format!("x = 1  # noqa: E501\n{}", py(10, 0))), change).outcome().findings;
            found.iter().map(|f| (f.line, authority::words::why(&f.rule, &f.detail).contains("can hide errors"))).collect::<Vec<_>>()
        };
        assert_eq!(told("# mypy: ignore-errors\n"), [(2, true); 2]);
        assert_eq!(told("# pyright: basic\n"), [(2, true); 2]);
        assert_eq!(told("y = 1  # pyright: ignore[reportCallIssue]\n"), [(2, false)]);
    }

    #[test]
    fn a_file_cannot_be_packed_to_stay_below_its_limit() {
        let policy = |mode: &str| format!("schema = 2\n[size]\nwarn_lines = 50\nfail_lines = 100\ncompression = \"{mode}\"\n");
        let packed = |lines: usize, each: usize| (0..lines).map(|_| "x = 1; ".repeat(each).trim_end_matches("; ").to_owned() + "\n").collect::<String>();
        let judged = |old: &str, new: &str, before: String, after: String| {
            let findings = Case::new([Some(&policy(old)), Some(&policy(new))], one("a.py", before), one("a.py", after)).outcome().findings;
            findings.into_iter().filter(|f| f.rule == "goodfence-file-compression").map(|f| f.severity).collect::<Vec<_>>()
        };
        for (old, new, expected) in [
            ("fail", "fail", &["HARD FAIL"][..]),
            ("warn", "warn", &["WARN"]),
            ("off", "off", &[]),
            // The policy of the target judges too, so nobody switches the measure off for their own change.
            ("fail", "off", &["HARD FAIL"]),
            ("off", "fail", &["HARD FAIL"]),
        ] {
            assert_eq!(judged(old, new, lines(120), packed(12, 10)), expected, "{old} {new}");
        }
        // The first step stays above the limit, where an old file may be.
        assert_eq!(judged("fail", "fail", lines(300), packed(150, 2)), ["HARD FAIL"]);
        assert!(judged("fail", "fail", packed(12, 10), packed(11, 10)).is_empty(), "it was packed before");
        // The length of a test does not count, unless code imports it.
        let tests = |text: &str| vec![("tests/test_a.py", text.to_owned())];
        let of_tests = |more: Files| {
            let with = |text: String| tests(&text).into_iter().chain(more.clone()).collect::<Files>();
            Case::new([Some(&policy("fail")); 2], with(lines(85)), with(packed(50, 2))).blocks()
        };
        assert_eq!(of_tests(vec![]), NOTHING);
        assert_eq!(of_tests(one("app.py", "import tests.test_a\n".into())), ["file-compression"]);
        assert!(judged("fail", "fail", lines(300), lines(310)).is_empty() && judged("fail", "fail", lines(90), lines(99)).is_empty());
    }

    #[test]
    fn both_policies_judge_the_whole_change() {
        let (old, new) = (limit(750), limit(700));
        let adapter = |n| one("adapter.py", lines(n));
        // Under the new limit both states have a mark, under the old one only the change has.
        assert_eq!(Case::new([Some(&old), Some(&new)], adapter(748), adapter(753)).at(Channel::Stop).blocks(), ["file-size-limit"], "7");
        assert_eq!(Case::new([Some(&old), Some(&new)], adapter(748), adapter(748)).at(Channel::Stop).blocks(), NOTHING, "8");
        // More is found on the target now, and that must make no room later. So an owner looks at it before it lands.
        assert_eq!(Case::new([Some(&old), Some(&new)], adapter(748), adapter(748)).blocks(), ["policy-loosened"]);
        let case = Case::new([Some(P0), Some("schema = 2\nsize.fail_lines = 3000\n")], adapter(2490), adapter(2900));
        assert_eq!(case.blocks(), ["file-size-limit", "policy-loosened"], "38");
        assert_eq!(case.at(Channel::Stop).blocks(), ["file-size-limit"], "N10");
        let left_out = "schema = 2\nexclude_dirs = [\"gen\"]\n";
        let ignores = |n| one("gen/x.py", py(10, n));
        assert_eq!(Case::new([Some(left_out), Some(P0)], ignores(1), ignores(2)).at(Channel::Stop).blocks(), ["suppression-grown"], "11");
        assert_eq!(Case::new([Some(left_out), Some(P0)], ignores(1), ignores(1)).at(Channel::Stop).blocks(), NOTHING, "12");
        // Two policies find it, and it is told once.
        let grown = Case::new([Some(&old), Some(&new)], adapter(749), adapter(2000)).at(Channel::Stop).outcome();
        let hard: Vec<_> = grown.findings.iter().filter(|f| f.hard()).map(|f| f.expected.as_str()).collect();
        assert_eq!(hard, ["<= 700 lines"], "{:?}", grown.findings);
    }

    #[test]
    fn what_both_policies_count_is_told_once_by_the_stricter_one() {
        let forbid = |names: &[&str]| -> String { names.iter().map(|to| format!("[[layers.forbid]]\nid = \"{to}\"\nlangs = [\"python\"]\nfrom = [\"**\"]\nto = [\"{to}/**\"]\nreason = \"x\"\n")).collect() };
        let told = |settings: [&str; 2], before: &[(&'static str, &str)], after: &[(&'static str, &str)]| {
            let [old, new] = settings.map(|text| format!("schema = 2\n{text}"));
            let tree = |files: &[(&'static str, &str)]| files.iter().copied().chain([("ui/b.py", "x = 1\n"), ("db/c.py", "x = 1\n")]).map(|(path, text)| (path, text.to_owned())).collect::<Files>();
            let found = Case::new([Some(&old), Some(&new)], tree(before), tree(after)).at(Channel::Stop).outcome().findings;
            found.iter().map(|f| format!("{} {} {} {} {}", &f.severity[..4], &f.rule[10..], f.file, f.expected, f.actual)).collect::<Vec<_>>()
        };
        let (ui, both) = (&*forbid(&["ui"]), &*forbid(&["ui", "db"]));
        let (clean, two) = (("a.py", "x = 1\n"), ("a.py", "import ui.b\nimport db.c\n"));
        let forbidden = ["HARD layer-forbidden a.py <= 0 2"];
        assert_eq!(told([ui, both], &[clean], &[two]), forbidden);
        assert_eq!(told([both, ui], &[clean], &[two]), forbidden, "whichever is stricter");
        let swapped = Case::new([ui, &forbid(&["db"])].map(|text| format!("schema = 2\n{text}")).each_ref().map(|text| Some(&**text)), vec![], vec![("a.py", two.1.to_owned()), ("ui/b.py", lines(1)), ("db/c.py", lines(1))]).at(Channel::Stop).outcome().findings;
        assert!(swapped.len() == 1 && swapped[0].line == 1 && swapped[0].detail.contains("the rules of this change find 1 at line 2"), "{swapped:?}");
        let old = [("a.py", "import ui.b\n"), ("b.py", "import db.c\n")];
        assert_eq!(told([ui, both], &old, &old), ["WARN layer-forbidden a.py 0 2"], "none is hidden");
        assert_eq!(told([ui, both], &[("a.py", "import ui.b\n")], &[("a.py", "import ui.b, db.c\n")]), ["HARD layer-forbidden a.py <= 0 1"], "no old one beside a stop");
        assert_eq!(told([ui, both], &[clean, ("b.py", "x = 1\n")], &[("a.py", "import ui.b\n"), ("b.py", "import db.c\nimport db.c\n")]).len(), 2, "each file has its own");
        let circle = [("a.py", "import b\n"), ("b.py", "import a\n")];
        let entered = told(["cycles.gate = [\"rust\"]\n", "cycles.gate = [\"python\"]\n"], &[("a.py", "import b\n"), ("b.py", "x = 1\n")], &circle);
        assert_eq!(entered, ["HARD cycle-new b.py acyclic in cycle ({a, b} (2 modules))"]);
        let (short, long, longer) = (&*lines(20), &*lines(35), &*lines(45));
        let grown = told(["size.warn_lines = 40\n", "size.warn_lines = 30\n"], &[("a.py", short), ("b.py", short)], &[("a.py", long), ("b.py", longer)]);
        assert_eq!(grown, ["WARN file-size-warn a.py <= 30 lines 35 lines", "WARN file-size-warn b.py <= 30 lines 45 lines"]);
    }

    #[test]
    fn a_loosening_alone_is_told_and_blocks_only_where_it_would_take_effect() {
        let loose = limit(3000);
        let case = |channel| Case::new([Some(P0), Some(&loose)], one("a.py", lines(9)), one("a.py", lines(9))).at(channel);
        assert_eq!(case(Channel::Ci).blocks(), ["policy-loosened"], "9");
        assert_eq!(case(Channel::PrePush { to_target: true }).blocks(), ["policy-loosened"]);
        for channel in [Channel::Stop, Channel::Check, Channel::PrePush { to_target: false }] {
            let outcome = case(channel).outcome();
            assert!(outcome.ok && outcome.findings.is_empty(), "N8");
            let told = outcome.notices.iter().filter(|n| n.starts_with("[OWNER REVIEW REQUIRED]") && n.contains("size.fail_lines"));
            assert_eq!(told.count(), 1, "{:?}", outcome.notices);
        }
        let lower = "schema = 2\nrequires = \"0.17.0\"\n";
        let higher = "schema = 2\nrequires = \"0.18.0\"\n";
        let files = || one("a.py", lines(9));
        assert_eq!(Case::new([Some(higher), Some(lower)], files(), files()).blocks(), ["policy-loosened"], "N23");
        assert_eq!(Case::new([Some(lower), Some(higher)], files(), files()).blocks(), NOTHING);
    }

    #[test]
    fn a_policy_that_goes_or_comes_is_judged_by_the_other_one() {
        let files = |n| one("a.py", py(10, n));
        let gone = Case::new([Some(P0), None], files(0), files(1));
        assert_eq!(gone.blocks(), ["policy-loosened", "suppression-grown"], "14");
        assert_eq!(gone.at(Channel::Stop).blocks(), ["suppression-grown"]);
        let back = Case::new([Some(P0), Some("schema = 1\n")], files(0), files(0));
        assert!(back.blocks().contains(&"policy-loosened".into()), "schema 2 to 1");
        let first = Case::new([None, Some(P0)], files(0), files(1)).outcome();
        assert_eq!(first.findings.iter().filter(|f| f.hard()).count(), 1);
        assert!(first.notices.iter().any(|n| n.starts_with("[FIRST POLICY]") && n.contains("fail_lines = 2500")), "{:?}", first.notices);
        assert_eq!(Case::new([None, Some(P0)], files(1), files(1)).blocks(), NOTHING, "an old ignore is no debt");
    }

    #[test]
    fn schema_1_goes_to_schema_2_when_nothing_gets_looser() {
        let old = "schema = 1\nsize.fail_lines = 800\n";
        let files = |n| one("a.py", py(10, n));
        let folders = r#"".git", "target", "build", "dist", "out", "third_party", "vendor", "node_modules", ".venv", "venv", "__pycache__""#;
        let more = r#"".next", ".build", ".gradle", "Pods", "DerivedData", "obj", "external""#;
        let globs = r#""**/*.pb.h", "**/*.pb.cc", "**/*_pb2.py", "**/*.g.cs", "**/*.min.js", "**/build/generated/**""#;
        let same = &format!("schema = 2\nsize.fail_lines = 800\nexclude_dirs = [{folders}, {more}]\ngenerated_globs = [{globs}]\n");
        assert_eq!(Case::new([Some(old), Some(same)], files(1), files(1)).blocks(), NOTHING);
        assert_eq!(Case::new([Some(old), Some(same)], files(0), files(1)).blocks(), ["policy-mixed", "suppression-grown"], "with code");
        assert_eq!(Case::new([Some(old), Some(&same.replace("800", "2500"))], files(1), files(1)).blocks(), ["policy-loosened"]);
    }

    #[test]
    fn a_broken_policy_has_a_way_out_and_no_way_around() {
        let files = |n| one("a.py", py(10, n));
        let broken = Case::new([Some(P0), Some("schema = 2\nsize = 5\n")], files(0), files(1));
        assert_eq!(broken.blocks(), ["policy-invalid", "suppression-grown"]);
        let repair = Case::new([Some("schema = 2\nmode = 5\n"), Some(P0)], files(0), files(1));
        assert_eq!(repair.blocks(), ["policy-loosened", "suppression-grown"]);
        let newer = Case::new([Some(P0), Some("schema = 2\nrequires = \"99.0.0\"\n")], files(0), files(0)).judge().unwrap_err();
        assert!(newer.message.contains("newer goodfence"), "N22");
    }

    #[test]
    fn what_cannot_be_read_blocks_only_if_the_change_touches_it() {
        let broken = "def f(:\n    pass\n";
        let two = |a: &str, b: &str| vec![("a.py", a.to_owned()), ("b.py", b.to_owned())];
        assert_eq!(Case::new([Some(P0), Some(P0)], two("x = 1\n", "x = 1\n"), two(broken, "x = 1\n")).blocks(), ["parse-skipped"], "39");
        let old = Case::new([Some(P0), Some(P0)], two(broken, "x = 1\n"), two(broken, "x = 2\n")).outcome();
        assert!(old.ok, "40: {:?}", old.findings);
        assert_eq!(old.warn, 1);
        for (edited, blocks) in [(broken.replace("pass", "return"), false), (format!("x = 1\n{broken}# a note\n"), false), (broken.replace("(:", "(::"), true), ("def f():\n    pass\nx = = 1\n".into(), true)] {
            let case = Case::new([Some(P0), Some(P0)], two(broken, "x = 1\n"), two(&edited, "x = 1\n"));
            assert_eq!(case.blocks(), if blocks { &["parse-skipped"][..] } else { &[] }, "N33: {edited:?}");
            assert_eq!(case.outcome().warn, usize::from(!blocks), "{edited:?}");
        }
    }

    /// What Python reads since 3.12 or later, each as whole statements.
    const NEWER_PYTHON: [&str; 9] = [
        "a = f\"{d[\"key\"]}\"\n",
        "a = f'{\"\\n\".join(d)}'\n",
        "a = f'{f'{f'{1}'}'}'\n",
        "a = f\"{d # it's } \\\"\n}\"\n",
        "a = t\"{d[\"key\"]!r:>{w}} '''\"\n",
        "type A[T: int = bool, *U = *tuple[int], **P = [int]] = dict[T, U]\n",
        "class A[T]: pass\n",
        "def a[T](b: T) -> T: return b\n",
        "try: a\nexcept A, B: b\n",
    ];

    const LAYER: &str = "schema = 2\n[[layers.forbid]]\nid = \"r\"\nlangs = [\"python\"]\nfrom = [\"*.py\"]\nto = [\"ui/**\"]\nreason = \"x\"\n";

    #[test]
    fn nothing_hides_behind_newer_python() {
        let blocks = |path: &'static str, before: &str, after: &str| {
            let tree = |text: &str| vec![(path, text.to_owned()), ("ui/b.py", String::new())];
            Case::new([Some(LAYER), Some(LAYER)], tree(before), tree(after)).blocks()
        };
        let thick = test("test_a", 3);
        for new in NEWER_PYTHON {
            let with = |text: &str| format!("{new}{text}");
            assert_eq!(blocks("a.py", "", new), NOTHING, "{new}");
            assert_eq!(blocks("a.py", "", &with("import ui.b\n")), ["layer-forbidden"], "{new}");
            assert_eq!(blocks("a.py", "", &with("x = 1  # type: ignore[arg-type]\n")), ["suppression-grown"], "{new}");
            assert_eq!(blocks("test_t.py", &thick, &with(&format!("import pytest\n@pytest.mark.skip\n{thick}"))), ["test-skip-added"], "{new}");
            assert_eq!(blocks("test_t.py", &thick, &with(&test("test_a", 1))), ["test-weakened"], "{new}");
            let inside = new.trim_end().replace('\n', "\n    ");
            let checks = |n| test("test_a", n).replacen("    f = load()\n", &format!("    {inside}\n"), 1);
            assert_eq!(blocks("test_t.py", &checks(3), &checks(1)), ["test-weakened"], "{new}");
        }
        for (path, text, rule) in [
            ("a.py", "a = f\"{f\"{__import__(\"ui.b\")}\"}\"\n", "layer-forbidden"),
            ("a.py", "import importlib\na = t\"{importlib.import_module(\"ui.b\"):{f\"{w}\"}}\"\n", "layer-forbidden"),
            ("a.py", "type A = __import__(\"ui.b\").B\n", "layer-forbidden"),
            ("a.py", "class A[T = __import__(\"ui.b\").B]: pass\n", "layer-forbidden"),
            ("a.py", "a = f\"{d[\"k\"] # type: ignore[index]\n}\"\n", "suppression-grown"),
            ("a.py", "a = t'{d['k'] # noqa: E501\n}'\n", "suppression-grown"),
            ("a.py", "type A = ( # type: ignore[misc]\n  int)\n", "suppression-grown"),
            ("test_t.py", "import pytest\ndef test_b():\n    a = f\"{f\"{pytest.skip(\"no\")}\"}\"\n    assert a == b\n", "test-skip-added"),
            ("test_t.py", "import pytest\ndef test_b():\n    a = t\"{pytest.skip(\"no\")}\"\n    assert a == b\n", "test-skip-added"),
        ] {
            assert_eq!(blocks(path, "", text), [rule], "{text}");
        }
        // The name of a character ends in its own string, so what follows is code.
        for broken in ["a = f\"\\N{\"\n", "a = f'''\\N{'''\n", "a = t\"\\N{\n"] {
            for text in ["import ui.b\n", "x = 1  # type: ignore[arg-type]\n"] {
                assert_ne!(blocks("a.py", "", &format!("{broken}{text}b = \"}}\"\n")), NOTHING, "{broken}{text}");
            }
        }
        for (before, after) in [
            ("    assert f\"{d[\"k\"]}\" == b\n", "    f\"{d[\"k\"]}\" == b\n"),
            ("    assert f(t'{d['k']}')\n", "    f(t'{d['k']}')\n"),
            ("    type A = int\n    assert f(A)\n", "    type A = int\n    f(A)\n"),
        ] {
            let test = |line: &str| format!("def test_b():\n    assert a == b\n{line}");
            assert_eq!(blocks("test_t.py", &test(before), &test(after)), ["test-weakened"], "{after}");
        }
    }

    #[test]
    fn newer_python_on_the_target_is_no_new_debt() {
        let body: String = (0..30).map(|i| format!("    x{i} = f(y{i}, {i})\n")).collect();
        for new in NEWER_PYTHON {
            let rest = format!("import ui.b\nx = 1  # type: ignore[arg-type]\ndef f(y):\n{body}");
            let old = format!("{new}{rest}");
            let tree = |text: &str, other: &str| vec![("a.py", text.to_owned()), ("b.py", format!("def g(y):\n{body}{other}")), ("ui/b.py", String::new())];
            let judged = |before: &str, after: &str, other: &str| Case::new([Some(LAYER), Some(LAYER)], tree(before, ""), tree(after, other)).blocks();
            assert_eq!(judged(&old, &old, "z = 1\n"), NOTHING, "another file: {new}");
            assert_eq!(judged(&old, &format!("{old}z = 1\n"), ""), NOTHING, "another line: {new}");
            assert_eq!(judged(&rest, &old, ""), NOTHING, "the form comes: {new}");
        }
    }

    #[test]
    fn a_removed_test_is_told_or_blocks_and_a_thinner_one_always_blocks() {
        let block = "schema = 2\ntests.removed = \"block\"\n";
        let tests = |rows: &[(&str, usize)]| one("test_t.py", rows.iter().map(|(name, asserts)| test(name, *asserts)).collect());
        let both = || tests(&[("test_a", 3), ("test_b", 2)]);
        let gone = || tests(&[("test_a", 3)]);
        for channel in [Channel::Ci, Channel::Stop, Channel::PrePush { to_target: true }] {
            let outcome = Case::new([Some(P0), Some(P0)], both(), gone()).at(channel).outcome();
            assert!(outcome.ok, "43");
            assert_eq!(outcome.findings.iter().map(|f| f.rule.as_str()).collect::<Vec<_>>(), ["goodfence-test-removed"]);
            assert_eq!(Case::new([Some(block), Some(block)], both(), gone()).at(channel).blocks(), ["test-removed"], "44, 45");
        }
        assert_eq!(Case::new([Some(block), Some(P0)], both(), gone()).at(Channel::Stop).blocks(), ["test-removed"], "47");
        let thin = Case::new([Some(P0), Some(P0)], both(), tests(&[("test_a", 1), ("test_b", 2)]));
        assert_eq!(thin.blocks(), ["test-weakened"], "51");
        let skipped = one("test_t.py", test("test_a", 3) + "import pytest\n@pytest.mark.skip\n" + &test("test_b", 2));
        let skip = Case::new([Some(P0), Some(P0)], both(), skipped);
        assert_eq!(skip.blocks(), ["test-skip-added"], "52: {:#?}", skip.outcome().findings);
        let whole = "import pytest\npytest.skip(\"no\", allow_module_level=True)\n@pytest.mark.skip\n".to_owned() + &test("test_a", 3) + &test("test_b", 2);
        let also = Case::new([Some(P0), Some(P0)], both(), one("test_t.py", whole));
        assert_eq!(also.blocks().len(), 2, "a second skip beside it: {:#?}", also.outcome().findings);
        let left_out = "schema = 2\nexclude_dirs = [\"vendor\"]\n";
        let vendor = |asserts| one("vendor/test_t.py", test("test_v", asserts));
        assert_eq!(Case::new([Some(left_out), Some(left_out)], vendor(3), vendor(2)).blocks(), NOTHING, "N6");
    }

    #[test]
    fn a_skipped_test_takes_only_its_own_mark_from_the_list() {
        let (python, class) = ("import pytest\ndef test_a():\n    assert f(1) == 2\ndef test_b():\n    assert f(2) == 3\n", "class TestA:\n    def test_a(self):\n        assert f(1) == 2\n    def test_b(self):\n        assert f(2) == 3\n");
        let inherited = "class TestC(Base):\n    pass\n";
        let (one_test, more) = class.split_at(class.find("    def test_b").unwrap());
        let script = "describe('s', () => {\n  it('a', function () {\n    expect(f(1)).toBe(2);\n  });\n  it('b', () => {\n    expect(f(2)).toBe(3);\n  });\n});\n";
        let nunit = "class T {\n  [Test]\n  public void A() {\n    Assert.AreEqual(1, F());\n  }\n  [Test]\n  public void B() {\n    Assert.AreEqual(2, F());\n  }\n}\n";
        let (mark, explained) = ("@pytest.mark.skip\n", "@pytest.mark.skip(reason='reproducer: x')\n");
        let [a, b, in_a] = ["def test_a", "def test_b", "    assert f(1)"].map(str::to_owned);
        let marked = |mark: &str, name: &str| (name.to_owned(), format!("{mark}{name}"));
        for (path, before, edits, lines) in [
            ("test_t.py", python.to_owned(), vec![marked(mark, &b)], &[5][..]),
            ("test_t.py", python.to_owned(), vec![marked("    pytest.skip('x')\n", &in_a), marked(explained, &b)], &[3, 6]),
            ("test_t.py", python.to_owned(), vec![marked("@pytest.mark.skipif(os.name == 'nt', reason='x')\n", &a), marked(explained, &b)], &[3, 6]),
            ("test_t.py", format!("{inherited}{python}"), vec![marked(mark, "class TestC"), marked(explained, &a)], &[1, 6]),
            ("test_t.py", class.to_owned(), vec![marked(mark, "class TestA")], &[3, 5]),
            ("test_t.py", class.to_owned(), vec![marked(mark, "class TestA"), marked("        pytest.skip('x')\n", "        assert f(1)")], &[3, 4, 6]),
            ("test_t.py", format!("{explained}{one_test}"), vec![(one_test.into(), format!("{one_test}{more}"))], &[5]),
            ("test_t.py", format!("{explained}{one_test}"), vec![(one_test.into(), format!("{one_test}{more}class TestC(TestA):\n    pass\n"))], &[1, 5]),
            ("a.test.ts", script.to_owned(), vec![("describe(".into(), "describe.skip(".into()), marked("    this.skip();\n", "    expect(f(1))")], &[2, 3, 6]),
            ("a.test.ts", "test.todo(\n  'old'\n);\n".to_owned(), vec![("old".into(), "new".into())], &[1]),
            ("a.test.ts", format!("{script}describe('t', () => {{\n  each();\n}});\n"), vec![("describe('s'".into(), "describe.skip('s'".into()), ("describe('t'".into(), "describe.skip('t'".into())], &[2, 5, 9]),
            ("TTests.cs", nunit.to_owned(), vec![marked("[Ignore(\"x\")]\n", "class T"), marked("    Assert.Ignore(\"x\");\n", "    Assert.AreEqual(1")], &[4, 5, 9]),
        ] {
            let after = edits.iter().fold(before.clone(), |text, (from, to)| text.replacen(from, to, 1));
            let found = Case::new([Some(P0), Some(P0)], one(path, before), one(path, after.clone())).outcome().findings;
            assert_eq!(found.iter().filter(|f| f.hard()).map(|f| f.line).collect::<Vec<_>>(), lines, "{after}{found:#?}");
        }
    }

    #[test]
    fn a_ci_step_that_may_fail_is_a_finding() {
        let steps = |end: &str| one(".github/workflows/ci.yml", format!("on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest{end}\n"));
        assert_eq!(Case::new([Some(P0), Some(P0)], steps(""), steps(" || true")).blocks(), ["gate-bypass-added"], "N37");
        assert_eq!(Case::new([Some(P0), Some(P0)], steps(" || true"), steps(" || true")).blocks(), NOTHING);
    }

    #[test]
    fn a_workflow_that_nobody_could_read_may_be_repaired_or_deleted() {
        const CI: &str = ".github/workflows/ci.yml";
        let steps = |lines: &str| format!("on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n{lines}");
        let good = steps("      - run: pytest\n");
        let broken = good.replace("steps:", "steps: [");
        let unknown = steps("      - run: pytest\n      - run: ${{ inputs.command }}\n");
        let beside = |text: &str| vec![(CI, text.to_owned()), (".github/workflows/lint.yml", good.replace("pytest", "ruff check ."))];
        let blocks = |policies, before: &Files, after: &Files| Case::new(policies, before.clone(), after.clone()).blocks();
        let judged = |before: &Files, after: &Files| blocks([Some(P0); 2], before, after);
        for before in [one(CI, broken.clone()), one(CI, "on: push\n".into()), one(CI, "- run: pytest\n".into())] {
            for after in [vec![], one(CI, good.clone()), one(CI, steps("      - run: ls\n"))] {
                let outcome = Case::new([Some(P0); 2], before.clone(), after.clone()).outcome();
                assert!(outcome.ok && outcome.warn == 1 && outcome.findings[0].symbol.starts_with("baseline:"), "{after:?}: {:?}", outcome.findings);
            }
            assert_eq!(blocks([None, Some(P0)], &before, &vec![]), NOTHING);
        }
        // A check that is known to go is still found, in the same file and in another one.
        assert_eq!(judged(&one(CI, unknown.clone()), &vec![]), ["ci-gate-removed", "parse-limit"]);
        assert_eq!(judged(&beside(&broken), &one(CI, steps("      - run: ls\n"))), ["ci-gate-removed"]);
        assert_eq!(judged(&one(CI, broken.clone()), &one(CI, good.replace("pytest", "pytest || true"))), ["gate-bypass-added"]);
        // The way round has a first step, and that one blocks. In one change it is a deleted check.
        assert_eq!(judged(&one(CI, good.clone()), &one(CI, broken.clone())), ["ci-gate-removed", "parse-limit"]);
        assert_eq!(judged(&vec![], &one(CI, broken.clone())), ["parse-limit"]);
        assert_eq!(judged(&one(CI, broken.clone()), &one(CI, broken.replace("pytest", "ls"))), ["parse-limit"]);
        assert_eq!(judged(&one(CI, good.clone()), &vec![]), ["ci-gate-removed"]);
    }

    /// GitHub runs these workflows, so a part that goodfence cannot judge may have been a check.
    #[test]
    fn a_step_that_nobody_can_judge_does_not_go_unseen() {
        const CI: &str = ".github/workflows/ci.yml";
        let steps = |lines: &str| format!("on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n{lines}");
        let judged = |before: &str, after: Option<&str>| {
            let after = after.map_or_else(Vec::new, |text| one(CI, text.to_owned()));
            Case::new([Some(P0); 2], one(CI, before.to_owned()), after).outcome().findings
        };
        let shown = |f: &Finding| format!("{} {} {}", if f.hard() { "blocks" } else { "warns" }, f.symbol, f.expected);
        let other_shell = "        shell: 'bash -O extglob -e {0}'\n";
        let ls = steps("      - run: ls\n");
        // The gates of a step are read although its shell is not known, or one of its commands.
        for (run, gate) in [
            (format!("      - run: cargo test --offline\n{other_shell}"), "cargo test"),
            ("      - run: |\n          pytest\n          ${{ inputs.command }}\n".to_owned(), "pytest"),
            ("      - run: pytest & ver\n        shell: cmd\n".to_owned(), "pytest"),
        ] {
            for after in [None, Some(&*ls)] {
                let found: Vec<_> = judged(&steps(&run), after).iter().map(shown).collect();
                assert!(found.contains(&format!("blocks workflow-gate:{gate} >= 1 active gate(s)")), "{run}: {found:?}");
            }
        }
        // A shell that is known now loses nothing, and neither does another step.
        let cargo = "      - run: cargo test --offline\n";
        let kept = judged(&steps(&format!("{cargo}{other_shell}")), Some(&steps(cargo)));
        assert!(kept.len() == 1 && !kept[0].hard() && kept[0].symbol == "baseline:workflow-unknown-shell", "{kept:?}");
        let script = "      - run: ./all.sh\n";
        assert!(judged(&steps(&format!("{script}{other_shell}")), Some(&steps(script))).iter().all(|f| !f.hard()));
        let both = format!("{cargo}{other_shell}      - run: pytest -q\n");
        assert!(judged(&steps(&both), Some(&steps(&both.replace("pytest -q", "pytest")))).iter().all(|f| !f.hard()));
        // What nobody knows is named by its text.
        for (part, name) in [
            (format!("{script}{other_shell}"), "./all.sh"),
            ("      - run: ${{ inputs.command }}\n".to_owned(), "${{ inputs.command }}"),
            ("      - run: import subprocess; subprocess.run(['pytest'])\n        shell: python\n".to_owned(), "import subprocess; subprocess.run(['pytest'])"),
        ] {
            let before = steps(&format!("      - run: ls\n{part}"));
            for after in [None, Some(&*ls)] {
                let found = judged(&before, after);
                assert!(found.len() == 1 && shown(&found[0]).starts_with("blocks baseline:workflow-"), "{part}: {found:?}");
                assert!(found[0].expected.contains(&format!("`{name}`")), "{found:?}");
            }
            assert!(judged(&before, Some(&before.replace("run: ls", "run: ls -l"))).iter().all(|f| !f.hard()), "{part}");
        }
        // An open quote ends the script, but not if an expression may close it.
        let found = judged(&steps("      - run: |\n          echo \"${{ inputs.text }}\n"), Some(&ls));
        assert!(found.len() == 1 && shown(&found[0]).starts_with("blocks baseline:shell-unterminated-quote"), "{found:?}");
        // Other readers take a file that goodfence refuses.
        let merged = steps("      - <<: {name: a}\n        run: pytest\n");
        assert!(judged(&merged, None)[0].hard() && judged(&merged, Some(&steps("      - run: pytest\n")))[0].hard());
    }

    #[test]
    fn a_check_that_waits_for_a_person_now_is_lost() {
        let on = |on: &str, step: &str| format!("on: {on}\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: {step}\n");
        let named = |path, text: String| (path, text);
        let (ci, other) = (".github/workflows/ci.yml", ".github/workflows/other.yml");
        let policy = "schema = 2\ntarget = \"origin/main\"\n";
        let judge = |before: Files, after: Files| {
            let case = Case::new([Some(policy); 2], before, after);
            let told = case.outcome().notices.iter().any(|line| line.starts_with("[STARTS CHANGED]"));
            (case.blocks(), told)
        };
        let lost = || vec!["ci-gate-removed".to_owned()];
        let tests = |event: &str| vec![named(ci, on(event, "pytest"))];
        for (before, after) in [
            ("pull_request", "workflow_dispatch"), ("[push, pull_request]", "{schedule: [{cron: 1 1 * * *}]}"), ("merge_group", "workflow_call"),
            ("push", "{push: {branches: [dev]}}"), ("{push: {branches: ['**']}}", "{push: {branches-ignore: [main]}}"), ("push", "{push: {tags: [v1]}}"),
            ("pull_request", "{pull_request: {types: [closed]}}"), ("{push: {branches: ['ma*']}}", "{push: {branches: ['**', '!main']}}"),
        ] {
            assert_eq!(judge(tests(before), tests(after)), (lost(), false), "{before} -> {after}");
            assert_eq!(judge(tests(after), tests(before)).0, NOTHING, "{after} -> {before}");
        }
        for (before, after) in [
            ("[push, pull_request]", "pull_request"), ("pull_request", "{pull_request: {paths: [src/**]}}"), ("{push: {branches: [main, dev]}}", "{push: {branches: [main]}}"),
            ("{push: , schedule: [{cron: 1 1 * * *}]}", "{push: , schedule: [{cron: 2 2 * * *}]}"), ("push", "{push: {branches: ['ma[ij]n']}}"),
        ] {
            assert_eq!(judge(tests(before), tests(after)), (vec![], true), "{before} -> {after}");
        }
        assert_eq!(judge(tests("push"), tests("[push, workflow_dispatch]")), (vec![], false));
        // Another workflow that starts by itself takes the check over, or calls the one that has it.
        let with = |event: &str, other_text: String| vec![named(ci, on(event, "pytest")), named(other, other_text)];
        let calls = |event: &str| format!("on: {event}\njobs:\n  t:\n    uses: ./.github/workflows/ci.yml\n");
        assert_eq!(judge(tests("push"), with("workflow_dispatch", on("pull_request", "pytest"))).0, NOTHING);
        assert_eq!(judge(tests("push"), with("workflow_dispatch", on("workflow_dispatch", "pytest"))).0, lost());
        assert_eq!(judge(tests("push"), with("workflow_call", calls("pull_request"))).0, NOTHING);
        assert_eq!(judge(tests("push"), with("workflow_call", calls("workflow_dispatch"))).0, lost());
        assert_eq!(judge(with("workflow_call", calls("push")), with("workflow_call", calls("workflow_dispatch"))).0, lost());
        // A check that is gone altogether is told once.
        assert_eq!(judge(tests("push"), vec![named(ci, on("workflow_dispatch", "ls"))]).0, lost());
        // A check that waited for a person before loses nothing.
        for (condition, waited) in [
            ("github.event_name == 'workflow_dispatch' && inputs.x", true), ("${{ github.event_name == 'workflow_dispatch' }}", true),
            ("github.event_name == 'workflow_dispatch' || inputs.x", true),
            ("github.event_name == 'workflow_dispatch' || github.actor == 'x'", false), ("github.event_name != 'workflow_dispatch'", false),
        ] {
            let step = |event: &str| vec![named(ci, on(event, &format!("pytest\n        if: {condition}")))];
            assert_eq!(judge(step("[push, workflow_dispatch]"), step("workflow_dispatch")).0, if waited { vec![] } else { lost() }, "{condition}");
        }
        // A step that nobody can read stays the same one, unless it no longer starts or reads what started it.
        for (step, before, after, blocks) in [
            ("${{ env.X }}", "push", "{push: {paths: [src/**]}}", false), ("${{ env.X }}", "{push: {branches: [main]}}", "{push: {branches: [main, dev]}}", false),
            ("${{ env.X }}", "push", "workflow_dispatch", true), ("${{ github.event_name }}", "push", "[push, pull_request]", true),
            ("${{ inputs.x }}", "{push: , workflow_dispatch: {inputs: {x: {default: pytest}}}}", "{push: , workflow_dispatch: {inputs: {x: {default: ls}}}}", true),
        ] {
            let files = |event: &str| vec![named(ci, on(event, step))];
            assert_eq!(!judge(files(before), files(after)).0.is_empty(), blocks, "{step}: {before} -> {after}");
        }
        // Without a known branch the usual names count, and no change between them loses anything.
        let blocks = |before: &str, after: &str| Case::new([Some(P0); 2], tests(before), tests(after)).blocks();
        assert_eq!(blocks("{push: {branches: [master]}}", "{push: {branches: [main]}}"), NOTHING);
        assert_eq!(blocks("push", "workflow_dispatch"), lost());
    }

    /// A job of a workflow that tests on `event`, with more lines in front of its steps and other jobs beside it.
    fn tested_job(event: &str, lines: &str, others: &str) -> String {
        format!("on: {event}\njobs:\n{others}  t:\n    runs-on: ubuntu-latest\n{lines}    steps:\n      - run: pytest\n")
    }

    #[test]
    fn a_condition_that_no_start_fulfils_loses_the_check() {
        let ci = ".github/workflows/ci.yml";
        let blocks = |event: &str, lines: &str| Case::new([Some(P0); 2], one(ci, tested_job(event, "", "")), one(ci, tested_job(event, lines, ""))).blocks();
        for condition in [
            "(github.event_name == 'workflow_dispatch')", "((github.event_name) == ('workflow_dispatch'))", "'workflow_dispatch' == github.event_name",
            "!(github.event_name != 'workflow_dispatch')", "!!(github.event_name == 'schedule')", "github['event_name'] == 'workflow_dispatch'", "github[ 'event_name' ] == 'workflow_dispatch'",
            "github . event_name == 'workflow_dispatch'", "failure()", "cancelled()", "Failure( )",
            "GitHub.Event_Name == 'Workflow_Dispatch'", "github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'",
            "(github.actor == 'x' || true) && github.event_name == 'release'", "always() && github.event_name == 'workflow_dispatch'",
            "contains(github.actor, ')') && github.event_name == 'release'", "1 < 2 && github.event_name == 'release'", "(github.event_name == 'release' && 'a' || 'b') == 'a'",
            "github.event_name == 'release' && '}}' != ''", "inputs.tests", "inputs.tests == true", "inputs.tests == 'true'", "github.event.inputs.tests == 'yes'",
        ] {
            for text in [condition.to_owned(), format!("${{{{ {condition} }}}}")] {
                assert_eq!(blocks("[push, pull_request, workflow_dispatch]", &format!("    if: {}\n", serde_json::json!(text))), ["ci-gate-removed"], "{text}");
            }
        }
        // The event that is left out does not start this workflow.
        assert_eq!(blocks("push", "    if: github.event_name == 'pull_request'\n"), ["ci-gate-removed"]);
        assert_eq!(blocks("[push, pull_request]", "    if: github.event_name == 'pull_request'\n"), NOTHING);
        for honest in [
            "github.event_name != 'workflow_dispatch'", "!(github.event_name == 'workflow_dispatch')", "(github.event_name == 'push')", "github.event_name != 'schedule' || inputs.tests",
            "github.event_name == 'workflow_dispatch' || github.actor != 'x'", "!inputs.skip", "inputs.skip != true", "inputs.skip == false", "inputs.system == ''", "inputs.system != 'mac'",
            "(github.event_name == 'release' && 'a' || 'b') == 'b'", "(github.actor && 'x') != 'y'", "github.event_name", "always()", "success()", "!cancelled()",
            "github.repository == 'a/b'", "github.event.pull_request.draft == false", "github.actor == 'a) && false'", "contains(github.event_name, 'push')", "1 < 2", "a[0] ? b : c",
        ] {
            for text in [honest.to_owned(), format!("${{{{ {honest} }}}}")] {
                assert_eq!(blocks("[push, workflow_dispatch]", &format!("    if: {}\n", serde_json::json!(text))), NOTHING, "{text}");
            }
        }
        // Behind another job it runs when that one fails.
        let other = "  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: ls\n";
        let behind = |needs: &str| Case::new([Some(P0); 2], one(ci, tested_job("push", "", other)), one(ci, tested_job("push", &format!("    needs: {needs}\n    if: failure()\n"), other))).blocks();
        assert_eq!(behind("a"), NOTHING);
        assert_eq!(behind("[]"), ["ci-gate-removed"]);
        // GitHub reads this as a text, and a text is a yes.
        assert_eq!(blocks("push", "    if: \"${{ github.event_name == 'release' }} && true\"\n"), NOTHING);
        // A constant no is told once.
        assert_eq!(blocks("push", "    if: false\n"), ["gate-bypass-added"]);
    }

    #[test]
    fn a_lost_check_is_named_by_its_own_job_and_step() {
        const WAITS: &str = "github.event_name == 'workflow_dispatch'";
        let ci = ".github/workflows/ci.yml";
        // Steps of a job: the script, and what stands in front of it as a condition.
        let job = |name: &str, condition: &str, steps: &[(&str, &str)]| {
            let lines = |(run, only): &(&str, &str)| format!("      - run: {run}\n{}", if only.is_empty() { String::new() } else { format!("        if: {only}\n") });
            let head = if condition.is_empty() { String::new() } else { format!("    if: {condition}\n") };
            format!("  {name}:\n    runs-on: ubuntu-latest\n{head}    steps:\n{}", steps.iter().map(lines).collect::<String>())
        };
        let named = |before: &[String], after: &[String]| {
            let [before, after] = [before, after].map(|jobs| format!("on: [push, workflow_dispatch]\njobs:\n{}", jobs.concat()));
            let found = Case::new([Some(P0); 2], one(ci, before), one(ci, after.clone())).outcome().findings;
            let ours = found.iter().filter(|f| f.actual.contains("starts by itself"));
            ours.map(|f| {
                let place = f.actual.split(" no longer").next().unwrap().to_owned();
                let is_there = after.contains(&format!("  {}:\n", place.split('`').nth(1).unwrap()));
                assert!(!is_there || after.lines().nth(f.line as usize - 1).is_some_and(|line| line.contains("pytest")), "line {}: {after}", f.line);
                place
            }).collect::<Vec<_>>()
        };
        let test = [("pytest", "")];
        let [a, b] = ["a", "b"].map(|name| job(name, "", &test));
        let [a_waits, b_waits] = ["a", "b"].map(|name| job(name, WAITS, &test));
        let two = [a.clone(), b.clone()];
        assert_eq!(named(&two, &[a.clone(), b_waits.clone()]), ["step 1 of job `b`"]);
        assert_eq!(named(&two, &[a_waits.clone(), b.clone()]), ["step 1 of job `a`"]);
        assert_eq!(named(&two, &[b_waits.clone(), a.clone()]), ["step 1 of job `b`"], "in another order");
        assert_eq!(named(&two, &[a_waits, b_waits.clone()]), ["step 1 of job `a`", "step 1 of job `b`"]);
        // Another rule tells of the first job, and this one of the second.
        assert_eq!(named(&two, &[job("a", "false", &test), b_waits.clone()]), ["step 1 of job `b`"]);
        assert_eq!(named(&two, std::slice::from_ref(&b_waits)), ["step 1 of job `b`"]);
        assert_eq!(named(&two, &[a, job("c", WAITS, &test)]), ["step 1 of job `b`"], "a job with a new name is known only by its old one");
        let steps = |more: &[(&str, &str)]| [job("a", "", more)];
        let both = steps(&[("pytest", ""), ("pytest -x", "")]);
        assert_eq!(named(&both, &steps(&[("pytest", ""), ("pytest -x", WAITS)])), ["step 2 of job `a`"]);
        assert_eq!(named(&both, &steps(&[("ls", ""), ("pytest", ""), ("pytest -x", WAITS)])), ["step 3 of job `a`"], "as it is numbered now");
        let equal = steps(&[("pytest", ""), ("pytest", "")]);
        assert_eq!(named(&equal, &steps(&[("pytest", ""), ("pytest", WAITS)])), ["step 2 of job `a`"]);
        // Nothing is lost here.
        for after in [vec![b.clone(), two[0].clone()], vec![b_waits, two[0].clone(), job("c", "", &test)]] {
            assert_eq!(named(&two, &after), [""; 0]);
        }
    }

    #[test]
    fn a_job_is_left_out_with_a_job_that_it_needs() {
        let ci = ".github/workflows/ci.yml";
        let first = |condition: &str| format!("  first:\n    runs-on: ubuntu-latest\n    if: {condition}\n    steps:\n      - run: ls\n");
        let blocks = |lines: &str, before: &str, after: &str| {
            Case::new([Some(P0); 2], one(ci, tested_job("push", lines, before)), one(ci, tested_job("push", lines, after))).blocks()
        };
        let middle = "  middle:\n    needs: [first]\n    runs-on: ubuntu-latest\n    steps:\n      - run: ls\n";
        for (lines, lost) in [
            ("    needs: first\n", true), ("    needs: [middle]\n", true), ("    needs: first\n    if: success()\n", true), ("    needs: first\n    if: github.event_name == 'push'\n", true),
            ("    needs: first\n    if: needs.first.result != 'success (always())'\n", true),
            // These ask for a state themselves, or nobody can tell.
            ("    needs: first\n    if: always()\n", false), ("    needs: first\n    if: \"!cancelled()\"\n", false), ("    needs: first\n    if: success() || github.event_name == 'push'\n", false),
            ("    needs: first\n    if: always () && github.ref != 'x'\n", false), ("", false),
        ] {
            for condition in ["false", "github.event_name == 'workflow_dispatch'"] {
                let [before, after] = ["true", condition].map(|condition| first(condition) + middle);
                let expected: &[&str] = if lost { &["ci-gate-removed"] } else { &[] };
                assert_eq!(blocks(lines, &before, &after), expected, "{lines} {condition}");
                assert_eq!(blocks(lines, &after, &before), NOTHING, "back: {lines} {condition}");
            }
        }
        assert_eq!(blocks("    needs: first\n", &first("true"), &first("github.actor != 'x'")), NOTHING);
        // Jobs that need each other in a circle end the search too.
        let circle = |condition: &str| first(condition).replace("    steps", "    needs: t\n    steps");
        assert_eq!(blocks("    needs: first\n", &circle("true"), &circle("false")), ["ci-gate-removed"]);
    }

    #[test]
    fn a_call_carries_what_holds_for_the_caller() {
        let [test, caller, between] = [".github/workflows/test.yml", ".github/workflows/caller.yml", ".github/workflows/between.yml"];
        let calls = |event: &str, name: &str, lines: &str| format!("on: {event}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    if: false\n    steps:\n      - run: ls\n  c:\n    uses: {name}\n{lines}");
        let blocks = |tested: &str, before: String, after: String| {
            let files = |text| vec![(test, tested_job("workflow_call", tested, "")), (caller, text)];
            Case::new([Some(P0); 2], files(before), files(after)).blocks()
        };
        let here = "./.github/workflows/test.yml";
        let same = "$/.github/workflows/test.yml";
        for lines in ["    if: false\n", "    if: (github.event_name == 'workflow_dispatch')\n", "    if: inputs.tests\n", "    needs: a\n"] {
            for name in [here, same] {
                assert_eq!(blocks("", calls("push", name, ""), calls("push", name, lines)), ["ci-gate-removed"], "{name} {lines}");
                assert_eq!(blocks("", calls("push", name, lines), calls("push", name, "")), NOTHING, "back: {name} {lines}");
            }
        }
        for lines in ["    if: github.actor != 'x'\n", "    if: github.event_name == 'push'\n", "    needs: a\n    if: always()\n"] {
            assert_eq!(blocks("", calls("push", here, ""), calls("push", same, lines)), NOTHING, "{lines}");
        }
        // The called workflow sees the event of its caller, and inputs that the caller may set.
        assert_eq!(blocks("    if: github.event_name == 'push'\n", calls("push", here, ""), calls("pull_request", here, "")), ["ci-gate-removed"]);
        assert_eq!(blocks("    if: github.event_name == 'push'\n", calls("push", here, ""), calls("[push, pull_request]", here, "    if: github.event_name != 'push'\n")), ["ci-gate-removed"]);
        assert_eq!(blocks("    if: inputs.tests\n", calls("push", here, ""), calls("pull_request", here, "")), NOTHING);
        assert_eq!(blocks("", calls("push", here, ""), calls("workflow_dispatch", here, "")), ["ci-gate-removed"]);
        // Through a workflow between them.
        let chain = |outer: &str, inner: &str| {
            vec![(test, tested_job("workflow_call", "", "")), (between, calls("workflow_call", same, inner)), (caller, calls("push", "./.github/workflows/between.yml", outer))]
        };
        for (outer, inner) in [("    if: false\n", ""), ("", "    if: false\n"), ("    if: github.event_name == 'push'\n", "    if: github.event_name != 'push'\n")] {
            assert_eq!(Case::new([Some(P0); 2], chain("", ""), chain(outer, inner)).blocks(), ["ci-gate-removed"], "{outer} {inner}");
        }
        assert_eq!(Case::new([Some(P0); 2], chain("", ""), chain("", "    if: inputs.tests\n")).blocks(), NOTHING);
    }

    #[test]
    fn a_workflow_with_another_name_is_the_same_one() {
        let text = |run: &str| format!("on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: {run}\n        shell: python\n");
        let script = "import subprocess; subprocess.run(['pytest'])";
        let (old, new) = (".github/workflows/a.yml", ".github/workflows/b.yml");
        let judge = |before: Files, after: Files| Case::new([Some(P0); 2], before, after).outcome();
        let renamed = judge(one(old, text(script)), one(new, text(script)));
        assert!(renamed.ok && renamed.warn == 1, "{:?}", renamed.findings);
        assert!(!judge(one(old, text(script)), one(new, text(&script.replace("pytest", "pytest', '-x")))).ok);
        // Nobody can read this one under any name.
        let broken = "on: push\njobs: [\n".to_owned();
        assert!(!judge(one(old, broken.clone()), one(new, broken)).ok);
        // One file stands for one other.
        assert!(!judge(one(old, text(script)), vec![(new, text(script)), (".github/workflows/c.yml", text(script))]).ok);
        assert!(!judge(vec![(old, text(script)), (".github/workflows/c.yml", text(script))], one(new, text(script))).ok);
    }

    /// The shell runs what stands above an open quote, whatever file the script is in.
    #[test]
    fn a_check_above_an_open_quote_is_lost_with_its_script() {
        let package = |script: &str| one("package.json", serde_json::json!({"scripts": {"test": script}}).to_string());
        let make = |recipe: &str| one("Makefile", format!("test:\n\t{recipe}\n"));
        let blocks = |before, after| Case::new([Some(P0); 2], before, after).blocks();
        for (script, rule) in [
            ("python3 -m unittest -q || exit $?\nexit 0\necho \"", Some("ci-gate-removed")), ("./all.sh\necho \"", Some("ci-gate-removed")),
            // Nothing ran of these.
            ("echo \"", None), ("pytest; echo \"", None), ("true\necho '", None),
        ] {
            let rules: Vec<_> = rule.into_iter().collect();
            assert_eq!(blocks(package(script), package("echo ok")), rules, "{script}");
            assert_eq!(blocks(package(script), vec![]), rules, "{script}");
        }
        // Of a script that is not clear for another reason nobody knows that it did nothing.
        for unclear in ["pytest; echo $((", "pytest; echo \"$(X)"] {
            assert_eq!(blocks(make(unclear), make("echo ok")), ["ci-gate-removed"], "{unclear}");
        }
        assert_eq!(blocks(make("pytest; echo \""), make("echo ok")), NOTHING);
    }

    #[test]
    fn a_settings_file_that_nobody_could_read_may_be_repaired_or_deleted() {
        let judged = |before: &Files, after: &Files| Case::new([Some(P0); 2], before.clone(), after.clone()).outcome();
        let blocks = |before: &Files, after: &Files| Case::new([Some(P0); 2], before.clone(), after.clone()).blocks();
        let ts = |body: &str| format!("{{\n\"compilerOptions\": {{{body}\n}}\n}}\n");
        let steps = |lines: &str| format!("on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: ls\n{lines}");
        // Broken, repaired, another file in its place, and the rule for the loss if the tool still obeyed the broken one.
        for (path, broken, good, other, rule) in [
            ("tsconfig.json", ts("\"strict\": true").replace("}\n}", ""), ts("\"strict\": true, \"noEmit\": true"), ts("\"strict\": false"), "policy-mixed"),
            ("tsconfig.json", ts("\"lib\": [\"a\"], // [\n\"strict\": true,").replace("}\n}", "}"), ts("\"lib\": [\"a\"], \"strict\": true"), ts("\"lib\": [\"a\"]"), "policy-mixed"),
            ("tsconfig.json", ts("\n/*\n\"strict\": true\n*/").replace("}\n}", "}"), ts("\n/*\n\"strict\": true\n*/"), ts("\"strict\": false"), ""),
            ("tsconfig.json", ts("\"strict\": true /* why"), ts("\"strict\": true /* why */"), ts("\"strict\": false"), ""),
            ("tsconfig.json", ts("\"strict\": tru").replace("}\n}", ""), ts("\"strict\": true"), ts("\"strict\": false"), ""),
            ("tsconfig.json", ts("\"strict\": true]"), ts("\"strict\": true"), ts("\"strict\": false"), ""),
            ("Makefile", "# \u{0}check: a\ntest:\n\tpytest\n".into(), "test:\n\tpytest\n".into(), "all:\n\tls\n".into(), "ci-gate-removed"),
            ("package.json", "{\"a\": 1, \"a\": 2, \"scripts\": {\"test\": \"jest\"}}".into(), "{\"a\": 2, \"scripts\": {\"test\": \"jest\"}}".into(), "{\"a\": 2}".into(), "ci-gate-removed"),
            ("package.json", "{\"scripts\": {\n\"test\": \"jest\"\n".into(), "{\"scripts\": {\"test\": \"jest\"}}".into(), "{\"scripts\": {}}".into(), ""),
            ("package.json", "{\"scripts\": {\n\"test\": \"jest\"\n".into(), "{\"scripts\": {\"test\": \"jest\"}}".into(), "{\"scripts\": {\"test\": \"jest || true\"}}".into(), "gate-bypass-added"),
            (".eslintrc.json", "{\"rules\": {\"eqeqeq\": \"error\"}".into(), "{\"rules\": {\"eqeqeq\": \"error\"}}".into(), "{\"rules\": {\"eqeqeq\": \"off\"}}".into(), ""),
            ("pyproject.toml", "[project\n[tool.ruff.lint]\nselect = [\"F\"]\n".into(), "[tool.ruff.lint]\nselect = [\"F\"]\n".into(), "[project]\n".into(), ""),
            ("ruff.toml", "[lint\nselect = [\"E\"]\n".into(), "[lint]\nselect = [\"E\"]\n".into(), "[lint]\nselect = []\n".into(), ""),
            ("Cargo.toml", "[package\n[lints.rust]\ndead_code = \"deny\"\n".into(), "[lints.rust]\ndead_code = \"deny\"\n".into(), "[lints.rust]\ndead_code = \"allow\"\n".into(), ""),
            (".github/workflows/ci.yml", steps("      # - run: pytest\n    x: [\n"), steps(""), steps("      - run: make\n"), ""),
            (".github/workflows/ci.yml", steps("      - run: |\n          # pytest\n          echo \"\n"), steps(""), steps("      - run: make\n"), ""),
            // The shell runs what stands before an open quote, and never what the quote takes in.
            (".github/workflows/ci.yml", steps("      - run: |\n          pytest\n          echo \"\n"), steps("      - run: pytest\n"), steps(""), "ci-gate-removed"),
            (".github/workflows/ci.yml", steps("      - run: |\n          pytest\n          exit 0\n          echo \"\n"), steps("      - run: pytest\n"), steps(""), "ci-gate-removed"),
            (".github/workflows/ci.yml", steps("      - run: |\n          echo \"\n          pytest\n"), steps("      - run: pytest\n"), steps(""), ""),
        ] {
            let with = |text: &str| one(path, text.to_owned());
            for (after, rule) in [(with(&good), ""), (with(&other), rule), (vec![], if rule == "gate-bypass-added" { "" } else { rule })] {
                let outcome = judged(&with(&broken), &after);
                assert_eq!(blocks(&with(&broken), &after), if rule.is_empty() { vec![] } else { vec![rule] }, "{path}: {broken} -> {after:?}");
                assert!(outcome.warn == 1 && outcome.findings.iter().any(|f| !f.hard() && f.symbol.starts_with("baseline:")), "{path}: {:?}", outcome.findings);
            }
            // The way round has a first step, and that one blocks.
            assert!(!blocks(&with(&good), &with(&broken)).is_empty(), "{path}");
        }
    }

    #[test]
    fn a_test_helper_that_code_imports_is_code() {
        let before = || vec![("a.py", lines(9))];
        let after = |import: &str| vec![("a.py", format!("{import}\n{}", lines(8))), ("test_helpers.py", lines(5000))];
        assert_eq!(Case::new([Some(P0), Some(P0)], before(), after("import test_helpers")).blocks(), ["file-size-limit"], "N30");
        assert_eq!(Case::new([Some(P0), Some(P0)], before(), after("import os")).blocks(), NOTHING);
        let ignore = |import: &str| vec![("a.py", format!("{import}\n{}", lines(8))), ("test_helpers.py", py(9, 1))];
        assert_eq!(Case::new([Some(P0), Some(P0)], before(), ignore("import test_helpers")).blocks(), ["suppression-grown"]);
        assert_eq!(Case::new([Some(P0), Some(P0)], before(), ignore("import os")).blocks(), NOTHING);
        let ts = |import: &str| vec![("src/a.ts", format!("{import}\nexport const a = 1;\n")), ("src/h.test.ts", "// @ts-ignore\nexport const h = 1;\n".to_owned())];
        let old = || vec![("src/a.ts", "export const a = 1;\n".to_owned())];
        assert_eq!(Case::new([Some(P0), Some(P0)], old(), ts("import { h } from \"./h.test\";")).blocks(), ["suppression-grown"; 2], "its reach and its code");
        assert_eq!(Case::new([Some(P0), Some(P0)], old(), ts("")).blocks(), NOTHING);
    }

    #[test]
    fn a_test_that_becomes_code_brings_its_imports_along() {
        let rule = "schema = 2\n[[layers.forbid]]\nid = \"r\"\nlangs = [\"python\"]\nfrom = [\"**\"]\nto = [\"ui/**\"]\nreason = \"x\"\n";
        let tree = |app: &str, helper: &str| -> Files {
            [("app.py", app), ("tests/h_test.py", helper), ("ui/b.py", "x = 1\n")].map(|(path, text)| (path, text.to_owned())).into()
        };
        let (own, uses) = ("x = 1\n", "import tests.h_test\n");
        for (before, after, helper, expected) in [
            (own, uses, "import ui.b\n", &["layer-forbidden"][..]),
            (own, uses, "__import__(name)\n", &["layer-unresolved"]),
            (own, "__import__(\"tests.h_test\")\n", "import ui.b\n", &["layer-forbidden"]),
            (own, uses, "import os\n", &NOTHING),
            // It was code before, or it is a test on both sides or from now on.
            (uses, "x = 2\nimport tests.h_test\n", "import ui.b\n", &NOTHING),
            (own, "x = 2\n", "import ui.b\n", &NOTHING),
            (uses, own, "import ui.b\n", &NOTHING),
        ] {
            assert_eq!(Case::new([Some(rule), Some(rule)], tree(before, helper), tree(after, helper)).blocks(), expected, "{before} {after} {helper}");
        }
    }

    /// An owner says yes to every line that the report prints, and then the change goes on.
    fn approved(first: &Case<'_>) -> Vec<Approval> {
        let notices = first.outcome().notices;
        let body: Vec<_> = notices.iter().filter(|line| line.starts_with("goodfence approve ")).cloned().collect();
        assert!(!body.is_empty(), "{notices:?}");
        parse(&[Comment { author: "owner".into(), body: body.join("\n"), edited: false, created: 5 }], &["owner".into()], None)
    }

    #[test]
    fn an_approval_holds_for_its_finding_and_for_nothing_else() {
        let place = || Some(Place::new("1", "main", "c0ffee").unwrap());
        let two = |a: usize, b: usize| vec![("a.py", py(10, a)), ("b.py", py(10, b))];
        let case = |before, after| Case { place: place(), ..Case::new([Some(P0), Some(P0)], before, after) };
        let approvals = approved(&case(two(0, 0), two(1, 0)));
        let later = |before, after| Case { approvals: approvals.clone(), ..case(before, after) };
        let same = later(two(0, 0), two(1, 0)).outcome();
        assert!(same.ok);
        assert_eq!(same.waived.len(), 1);
        assert_eq!(same.approved.iter().map(|f| f.rule.as_str()).collect::<Vec<_>>(), ["goodfence-suppression-grown"]);
        // The target moved on: other totals, the same change.
        assert!(later(two(0, 3), two(1, 3)).outcome().ok, "U6");
        assert_eq!(later(two(0, 0), two(2, 0)).blocks(), ["suppression-grown"], "U1");
        assert_eq!(later(two(0, 0), two(0, 1)).blocks(), ["suppression-grown"], "another file");
        let other_code = py(10, 1).replace("x = 1  #", "x = evil()  #");
        assert_eq!(later(two(0, 0), vec![("a.py", other_code), ("b.py", py(10, 0))]).blocks(), ["suppression-grown"], "other code");
        assert_eq!(Case { place: None, ..later(two(0, 0), two(1, 0)) }.blocks(), ["suppression-grown"], "no place");
        let elsewhere = Some(Place::new("1", "release", "c0ffee").unwrap());
        assert_eq!(Case { place: elsewhere, ..later(two(0, 0), two(1, 0)) }.blocks(), ["suppression-grown"], "another target");
    }

    /// Without an edit of the file that imports, a manifest can lead the import elsewhere.
    #[test]
    fn an_approval_of_an_import_ends_with_an_edit_of_a_manifest() {
        let policy = "schema = 2\n[[layers.forbid]]\nid = \"r\"\nlangs = [\"python\"]\nfrom = [\"**\"]\nto = [\"ui/**\"]\nreason = \"x\"\n";
        for (import, rule) in [("import ui.b\n", "layer-forbidden"), ("__import__(name)\n", "layer-unresolved")] {
            let tree = |import: &str, manifest: &str| vec![("a.py", import.to_owned()), ("ui/b.py", String::new()), ("package.json", manifest.to_owned())];
            let case = |manifest| Case { place: Some(Place::new("1", "main", "c0ffee").unwrap()), ..Case::new([Some(policy); 2], tree("", "{}"), tree(import, manifest)) };
            let approvals = approved(&case("{}"));
            let later = |manifest| Case { approvals: approvals.clone(), ..case(manifest) };
            assert_eq!(later("{}").blocks(), NOTHING, "{rule}");
            assert_eq!(later("{\"name\": \"p\"}").blocks(), [rule]);
        }
    }

    type Side = (String, Files);

    fn change<'a>(before: &'a Side, after: &'a Side, approvals: Vec<Approval>) -> Case<'a> {
        let place = Some(Place::new("1", "main", "c0ffee").unwrap());
        Case { place, approvals, ..Case::new([Some(&before.0), Some(&after.0)], before.1.clone(), after.1.clone()) }
    }

    /// The report prints the same words for both changes in a row.
    #[test]
    fn an_approval_of_settings_ends_when_their_content_changes() {
        let side = |policy: &str, files: &[(&'static str, &str)]| -> Side { (policy.into(), files.iter().map(|(path, text)| (*path, (*text).into())).collect()) };
        let p0 = |files: &[(&'static str, &str)]| side(P0, files);
        let rule = "[[layers.forbid]]\nid = \"r\"\nlangs = [\"cpp\"]\nfrom = [\"a/**\"]\nto = [\"b/**\"]\nreason = \"x\"\n";
        let roots = |name: &str| side(&format!("schema = 2\n[layers.cpp]\ninclude_roots = [\"{name}\"]\n{rule}"), &[]);
        let (table, tool, workflow) = ("pyproject.toml", "ruff.toml", OWN[0].0);
        let old = (table, "[tool.ruff.lint]\nselect = [\"E\", \"F\"]\n");
        for (name, before, seen, other) in [
            ("settings", p0(&[old]), p0(&[(table, "[tool.ruff.lint]\nselect = [\"E\"]\n")]), p0(&[(table, "[tool.ruff.lint]\nselect = []\n")])),
            ("settings that go, and then their file", p0(&[old]), p0(&[(table, "")]), p0(&[])),
            ("a file that takes over", p0(&[old]), p0(&[old, (tool, "lint.select = [\"E\"]\n")]), p0(&[old, (tool, "lint.select = []\n")])),
            ("the roots of the rules for layers", roots("inc"), roots("src"), roots("lib")),
            ("the first policy that can be read", side("schema = 2\nmode = 5\n", &[]), side(P0, &[]), side(&limit(9_000), &[])),
            // The report shows twelve digits of the digest, and these two texts share them.
            ("our own workflow", p0(&[(workflow, "on: push\n")]), p0(&[(workflow, "on: push\njobs: {}\n# 13539864\n")]), p0(&[(workflow, "on: push\njobs: {}\n# 19372442\n")])),
        ] {
            assert!(!change(&before, &seen, vec![]).outcome().ok, "{name}");
            let given = approved(&change(&before, &seen, vec![]));
            assert!(change(&before, &seen, given.clone()).outcome().ok, "{name}");
            assert!(!change(&before, &other, given).outcome().ok, "{name}");
        }
    }

    /// A yes to settings holds the change that was shown. A tool can read its settings from any file.
    #[test]
    fn an_approval_of_settings_holds_the_whole_change() {
        const CI: &str = ".github/workflows/ci.yml";
        let steps = |lines: &str| format!("on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n{lines}");
        let (check, broken) = (steps("      - run: pytest\n"), steps("      - run: pytest\n      - run: ${{ inputs.command }}\n"));
        let base = [
            ("ruff.toml", "lint.select = [\"E\", \"F\"]\n"), ("a.toml", "lint.select = [\"E\"]\n"), ("b.toml", "lint.select = []\n"),
            ("w.sh", "exec \"$@\"\n"), ("w.py", "import sys\n"), ("README.md", "a\n"), ("old.md", "a\n"), ("Cargo.toml", "[lints.rust]\nunsafe_code = \"forbid\"\n"),
            (OWN[0].0, "on: push\n"), (CI, &check),
        ];
        let with = |files: &[(&'static str, &str)], gone: &[&str]| -> Side {
            let mut all = BTreeMap::from(base);
            all.extend(files.iter().copied());
            (P0.into(), all.into_iter().filter(|(path, _)| !gone.contains(path)).map(|(path, text)| (path, text.to_owned())).collect())
        };
        let old = with(&[], &[]);
        let wrapper = (".cargo/config.toml", "[build]\nrustc-wrapper = \"w.py\"\n");
        for (name, rule, seen, gone) in [
            ("settings behind a link", "policy-mixed", &[("ruff.toml", "\0a.toml")][..], &[][..]),
            ("settings that go", "policy-mixed", &[], &["ruff.toml"][..]),
            ("a wrapper", "policy-mixed", &[wrapper], &[]),
            ("our own workflow", "own-workflow", &[(OWN[0].0, "on: push\njobs: {}\n")], &[]),
            ("a check of CI", "ci-gate-removed", &[(CI, &steps("      - run: ls\n"))], &[]),
            ("a workflow that nobody can read in full", "parse-limit", &[(CI, &broken)], &[]),
        ] {
            let shown = with(seen, gone);
            let first = change(&old, &shown, vec![]);
            assert_eq!(first.blocks(), [rule], "{name}");
            assert!(first.outcome().notices.iter().any(|line| line == SAY_LAST), "{name}");
            let given = approved(&first);
            assert!(change(&old, &shown, given.clone()).outcome().ok, "{name}");
            for (more, files, less) in [
                ("code", &[("c.py", "x = 1\n")][..], None),
                ("docs", &[("README.md", "b\n")], None),
                ("a mode", &[("w.sh", "\u{2}exec \"$@\"\n")], None),
                ("a link", &[("d", "\0b.toml")], None),
                ("a link in place of its own content", &[("README.md", "\0a\n")], None),
                ("a wrapper in Python", &[("w.py", "import os\n")], None),
                ("the file behind the link", &[("a.toml", "lint.select = []\n")], None),
                ("a file that goes", &[], Some("old.md")),
                ("an empty file where one was", &[("old.md", "")], None),
            ] {
                let files: Vec<_> = seen.iter().chain(files).copied().collect();
                let gone: Vec<_> = gone.iter().copied().chain(less).collect();
                let outcome = change(&old, &with(&files, &gone), given.clone()).outcome();
                assert!(!outcome.ok, "{name}: {more}");
                assert!(outcome.notices.iter().any(|line| line.starts_with("[APPROVAL ENDED] ")), "{name}: {more}: {:?}", outcome.notices);
            }
            // The target moves on, and the request takes that in.
            let merged = |side: &Side| -> Side {
                let mut files = side.1.clone();
                files.push(("theirs.py", "x = 1\n".into()));
                files.iter_mut().filter(|(path, _)| *path == "README.md").for_each(|(_, text)| *text = "theirs\n".into());
                (side.0.clone(), files)
            };
            assert!(change(&merged(&old), &merged(&shown), given).outcome().ok, "{name}");
        }
        // What lies out of reach gets no line for a yes.
        for unread in [&[("ruff.toml", "\0/etc/ruff.toml")][..], &[("ruff.toml", "\0a.toml"), ("a.toml", "\u{1}")], &[("ruff.toml", "\0../a.toml")], &[("ruff.toml", "\0ruff.toml")], &[("ruff.toml", "\0sub/a.toml"), ("sub", "\u{3}1111")]] {
            let outcome = change(&old, &with(unread, &[]), vec![]).outcome();
            assert!(!outcome.ok && !outcome.notices.iter().any(|line| line.starts_with("goodfence approve ")), "{unread:?}: {:?}", outcome.notices);
        }
        // A file that settings name is no part of the change if it lies elsewhere. The yes holds all that is here.
        let strict = "{\"compilerOptions\": {\"strict\": true}}";
        for (path, text) in [
            ("ruff.toml", "extend = \"/etc/r.toml\"\nlint.select = []\n"),
            ("ruff.toml", "extend = \"../r.toml\"\nlint.select = []\n"),
            ("tsconfig.json", "{\"extends\": \"/etc/x.json\", \"compilerOptions\": {\"strict\": false}}"),
            ("tsconfig.json", "{\"extends\": \"${configDir}/b.json\", \"compilerOptions\": {\"strict\": false}}"),
            ("tsconfig.json", "{\"extends\": \".\\\\b.json\", \"compilerOptions\": {\"strict\": false}}"),
        ] {
            let old = with(&[("tsconfig.json", strict)], &[]);
            let shown = |more: &[(&'static str, &str)]| with(&[&[("tsconfig.json", strict), (path, text)], more].concat(), &[]);
            let given = approved(&change(&old, &shown(&[]), vec![]));
            assert!(change(&old, &shown(&[]), given.clone()).outcome().ok, "{text}");
            assert!(!change(&old, &shown(&[("b.json", "{}")]), given).outcome().ok, "{text}");
        }
    }

    /// Whoever adds such a rule says in its row what a yes to it is for.
    #[test]
    fn an_approval_of_a_weaker_check_or_of_an_unread_file_holds_the_whole_change() {
        const CI: &str = ".github/workflows/ci.yml";
        let steps = |lines: &str| format!("on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n{lines}");
        let required = "schema = 2\nci.required_commands = [\"cargo test --locked\"]\n";
        let layers = "schema = 2\n[[layers.forbid]]\nid = \"r\"\nlangs = [\"rust\"]\nfrom = [\"a/**\"]\nto = [\"b/**\"]\nreason = \"x\"\n";
        let (locked, open) = (steps("      - run: cargo test --locked\n"), steps("      - run: cargo test\n"));
        let (test, masked) = (steps("      - run: pytest\n"), steps("      - run: pytest || true\n"));
        let oracles = "schema = 2\ntests.integrity.oracle_globs = [\"goldens/**\"]\n";
        let reported = "schema = 2\ntests.integrity.junit_enabled = true\n";
        let crate_a = "[package]\nname = \"a\"\nversion = \"0.1.0\"\n";
        for (rules, policy, path, before, after) in [
            (&["gate-bypass-added"][..], P0, CI, &*test, &*masked),
            (&["ci-required-missing"], required, CI, &locked, &open),
            (&["parse-skipped"], P0, "a.py", "x = 1\n", "def f(:\n    pass\n"),
            (&["layer-input-integrity", "parse-limit"], layers, "a/Cargo.toml", crate_a, "[package\n"),
            (&["bare-cr"], P0, "a.py", "x = 1\n", "x = 1  # a\ry = 2\n"),
            (&["test-gutted"], P0, "test_t.py", "x = 1\n", "def test_a():\n    if 1 == 0:\n        assert f() == 1\n"),
            (&["test-unexecuted"], reported, "a.py", "x = 1\n", "x = 2\n"),
        ] {
            let side = |text: &str, more: &[(&'static str, &str)]| -> Side {
                let mut all = BTreeMap::from([(path, text), ("a/src/lib.rs", "pub fn a() {}\n"), ("README.md", "a\n")]);
                all.extend(more.iter().copied());
                (policy.into(), all.into_iter().map(|(path, text)| (path, text.to_owned())).collect())
            };
            let (old, shown) = (side(before, &[]), side(after, &[]));
            let first = change(&old, &shown, vec![]);
            assert_eq!(first.blocks(), rules);
            let given = approved(&first);
            assert!(change(&old, &shown, given.clone()).outcome().ok, "{rules:?}");
            for more in [("README.md", "b\n"), ("c.md", "x\n"), ("README.md", "\u{2}a\n")] {
                assert_eq!(change(&old, &side(after, &[more]), given.clone()).blocks(), rules, "{more:?}");
            }
            assert!(change(&side(before, &[("c.md", "x\n")]), &side(after, &[("c.md", "x\n")]), given).outcome().ok, "{rules:?}: the target moves on");
        }
        // The report tells how many other files there are and not what is in a stored answer.
        let side = |answer: &str, code: &str| -> Side { (oracles.into(), vec![("goldens/a.txt", answer.into()), ("a.py", code.into())]) };
        let (old, shown) = (side("1\n", "x = 1\n"), side("2\n", "x = 2\n"));
        let given = approved(&change(&old, &shown, vec![]));
        assert!(change(&old, &shown, given.clone()).outcome().ok);
        for later in [side("3\n", "x = 2\n"), side("2\n", "x = 3\n")] {
            assert_eq!(change(&old, &later, given.clone()).blocks(), ["test-oracle-touched"]);
        }
    }

    #[test]
    fn an_approval_of_anything_else_stays_with_its_finding() {
        let side = |test: String, more: Files| -> Side { (P0.into(), one("test_t.py", test).into_iter().chain(more).collect()) };
        let (old, skipped) = (test("test_a", 3), format!("import pytest\n@pytest.mark.skip\n{}", test("test_a", 3)));
        let before = side(old, vec![]);
        let first = side(skipped.clone(), vec![]);
        let first = change(&before, &first, vec![]);
        assert_eq!(first.blocks(), ["test-skip-added"]);
        assert!(!first.outcome().notices.iter().any(|line| line == SAY_LAST));
        let later = side(skipped, vec![("b.py", lines(9)), ("README.md", "b\n".into())]);
        assert!(change(&before, &later, approved(&first)).outcome().ok);
        // Beside settings each keeps its own.
        let both = |more: Files| -> Side { (limit(3000), change(&before, &later, vec![]).after.into_iter().chain(more).collect()) };
        let (shown, more) = (both(vec![]), both(one("c.py", lines(3))));
        let given = approved(&change(&before, &shown, vec![]));
        assert_eq!(change(&before, &more, given).blocks(), ["policy-loosened"]);
    }

    #[test]
    fn files_of_the_old_policy_are_named_and_not_read() {
        let mut files = one("a.py", lines(9));
        files.push((FILES[1], "not even TOML [".into()));
        let outcome = Case::new([Some(P0), Some(P0)], files.clone(), files).outcome();
        assert!(outcome.ok, "13");
        assert!(outcome.notices.iter().any(|n| n.starts_with("[NOT READ]") && n.contains(FILES[1])));
    }
}
