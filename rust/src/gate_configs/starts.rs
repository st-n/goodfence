//! Whether the checks of a workflow still start by themselves for the protected branch.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    common::{GateFinding, GhaStart, RULE_REMOVED, eval_gha_bool, strip_gha_braces},
    events::{content, names, takes_branch},
    yaml::{YamlKind, YamlNode},
};

/// Why a check blocks that is still there.
pub(crate) const START_LOST: &str = "no request to this branch, push to it or merge queue starts this check any more";
/// Whatever starts a workflow without a person, for the notice about a change.
const BY_ITSELF: [&str; 5] = ["push", "pull_request", "pull_request_target", "merge_group", "schedule"];

/// The events that start a check of a change.
const EVENTS: [&str; 4] = ["push", "pull_request", "pull_request_target", "merge_group"];
const WAYS: usize = 2 * EVENTS.len();

/// For each way in which a workflow starts whether a part of it may run: first for its own events, then for the same events
/// of a workflow that calls it.
pub(super) type Runs = [bool; WAYS];

fn each_way(may_run: impl Fn(GhaStart) -> bool, without_need: bool) -> Runs {
    std::array::from_fn(|way| may_run(GhaStart { event: EVENTS[way % EVENTS.len()], called: way >= EVENTS.len(), without_need }))
}

/// The condition of a job or a step, without the sign of an expression. `None` if it is something else or put together.
fn condition(node: &YamlNode) -> Option<&str> {
    let text = match node.get("if") {
        None => "true",
        Some(node) if node.kind == YamlKind::Null => "",
        Some(node) => node.as_str()?,
    };
    strip_gha_braces(text).or((!text.contains("${{")).then_some(text))
}

pub(super) fn both(job: Runs, step: Runs) -> Runs {
    std::array::from_fn(|way| job[way] && step[way])
}

/// When the condition of a job or a step alone lets it run. What nobody can tell counts as a yes.
pub(super) fn own_runs(node: &YamlNode) -> Runs {
    if node.get("if").is_none() {
        return [true; WAYS];
    }
    let condition = condition(node);
    each_way(|start| condition.and_then(|text| eval_gha_bool(text, Some(start))) != Some(false), false)
}

/// The same for a job of which a needed one is left out. GitHub puts `success()` before a condition that does not ask for a
/// state itself.
fn runs_without_need(job: &YamlNode) -> Runs {
    let Some(text) = condition(job) else { return [true; WAYS] };
    let code: String = text.split('\'').step_by(2).collect::<String>().to_ascii_lowercase();
    let asks = ["always", "cancelled", "failure", "success"].iter().any(|state| code.split(state).skip(1).any(|rest| rest.trim_start().starts_with('(')));
    each_way(|start| asks && eval_gha_bool(text, Some(start)) != Some(false), true)
}

/// Whether a job waits for a failure, or for somebody who stops the run, before it and needs no other job: it never starts.
fn waits_for_nothing(job: &YamlNode) -> bool {
    let code: String = condition(job).unwrap_or_default().split_whitespace().collect();
    let needs_none = job.get("needs").is_none_or(|needs| names(Some(needs)).is_some_and(|needs| needs.is_empty()));
    needs_none && ["failure()", "cancelled()"].iter().any(|call| code.eq_ignore_ascii_case(call))
}

/// When each job may run: its own condition, and the jobs that it needs.
pub(super) fn job_runs(jobs: &[(String, u32, YamlNode)]) -> BTreeMap<&str, Runs> {
    let mut runs: BTreeMap<_, _> = jobs.iter().map(|(id, _, job)| (id.as_str(), if waits_for_nothing(job) { [false; WAYS] } else { own_runs(job) })).collect();
    let mut needed_by: BTreeMap<&str, Vec<(&str, Runs)>> = BTreeMap::new();
    for (id, _, job) in jobs.iter().filter(|(_, _, job)| job.get("needs").is_some()) {
        let without_need = runs_without_need(job);
        for need in names(job.get("needs")).unwrap_or_default() {
            needed_by.entry(need).or_default().push((id, without_need));
        }
    }
    let mut left_out: Vec<_> = runs.iter().flat_map(|(id, runs)| (0..WAYS).filter(|way| !runs[*way]).map(|way| (*id, way))).collect();
    while let Some((id, way)) = left_out.pop() {
        for (next, without_need) in needed_by.get(id).into_iter().flatten() {
            if !without_need[way] && std::mem::replace(&mut runs.get_mut(next).expect("each of them is a job")[way], false) {
                left_out.push((next, way));
            }
        }
    }
    runs
}

/// A workflow with the steps that count.
pub(super) struct Flow<'a> {
    pub path: &'a str,
    /// None if the file cannot be read.
    pub on: Option<&'a YamlNode>,
    /// The workflows that its jobs call, and when.
    pub calls: &'a [(String, Runs)],
    pub steps: Vec<Check<'a>>,
}

pub(super) struct Check<'a> {
    pub line: u32,
    pub job: &'a str,
    pub number: usize,
    pub script: &'a str,
    pub gates: &'a [String],
    pub runs: Runs,
    /// Whether a constant switches it off, which is a finding of its own.
    pub is_off: bool,
}

fn events(on: Option<&YamlNode>) -> Vec<(&str, Option<&YamlNode>)> {
    match on.map(|on| &on.kind) {
        Some(YamlKind::Map(events)) => events.iter().map(|(event, _, filter)| (event.as_str(), Some(filter))).collect(),
        _ => names(on).unwrap_or_default().into_iter().map(|event| (event, None)).collect(),
    }
}

/// Whether an event certainly starts this step with the commit of the change: one that checks a change, but not
/// `pull_request_target`, which starts with the main branch. `may_run` knows the jobs that this one needs.
pub(super) fn is_of_change(on: Option<&YamlNode>, may_run: Runs, parts: [&YamlNode; 2]) -> bool {
    let holds = |node: &YamlNode, start| condition(node).and_then(|text| eval_gha_bool(text, Some(start))) == Some(true);
    let certain = each_way(|start| parts.iter().all(|node| holds(node, start)), false);
    let starts = |event: &str| (0..EVENTS.len()).any(|way| EVENTS[way] == event && may_run[way] && certain[way]);
    events(on).iter().any(|(event, _)| *event != "pull_request_target" && starts(event))
}

/// `None` if nobody can tell.
fn counts(event: &str, filter: Option<&YamlNode>, branch: &str) -> Option<bool> {
    let list = |key: &str| filter.and_then(|filter| filter.get(key));
    let has = |keys: [&str; 2]| keys.into_iter().any(|key| list(key).is_some());
    match event {
        "push" if has(["tags", "tags-ignore"]) && !has(["branches", "branches-ignore"]) => Some(false),
        "pull_request" | "pull_request_target" if list("types").is_some() => {
            let brings_code = |state: &&str| ["opened", "synchronize", "reopened", "ready_for_review"].contains(state);
            if names(list("types"))?.iter().any(brings_code) { takes_branch(filter, branch) } else { Some(false) }
        }
        "push" | "pull_request" | "pull_request_target" | "merge_group" => takes_branch(filter, branch),
        _ => Some(false),
    }
}

/// Yes if one says yes, and no only if all say no.
fn any(answers: impl Iterator<Item = Option<bool>>) -> Option<bool> {
    let mut sum = Some(false);
    for answer in answers {
        match answer {
            Some(true) => return answer,
            None => sum = None,
            Some(false) => {}
        }
    }
    sum
}

/// Whether the workflow itself names this event for one of the branches.
fn own_start(on: &YamlNode, branches: &[String], wanted: &str) -> Option<bool> {
    let of_event = events(Some(on)).into_iter().filter(|(event, _)| *event == wanted);
    any(of_event.flat_map(|(event, filter)| branches.iter().map(move |branch| counts(event, filter, branch))))
}

/// The workflow with nothing left of what starts it but whether it starts by itself: a step that cannot be read stays the
/// same step if another branch or time is added.
pub(super) fn only_whether(doc: &YamlNode, branches: &[String]) -> YamlNode {
    let mut doc = doc.clone();
    if let YamlKind::Map(entries) = &mut doc.kind {
        for (_, _, on) in entries.iter_mut().filter(|(key, _, _)| key == "on") {
            match any(EVENTS.iter().map(|event| own_start(on, branches, event))) {
                Some(true) => on.kind = YamlKind::Null,
                Some(false) => on.kind = YamlKind::Seq(vec![]),
                None => {}
            }
        }
    }
    doc
}

/// For each workflow which of its ways to start come by themselves for one of the branches.
fn starts<'a>(all: &[Flow<'a>], branches: &[String]) -> BTreeMap<&'a str, [Option<bool>; WAYS]> {
    let own = |wf: &Flow<'_>| std::array::from_fn(|way| match (wf.on, EVENTS.get(way)) {
        // Of a file that cannot be read nobody knows it.
        (None, _) => None,
        (Some(on), Some(event)) => own_start(on, branches, event),
        (Some(_), None) => Some(false),
    });
    let mut known: BTreeMap<_, [Option<bool>; WAYS]> = all.iter().map(|wf| (wf.path, own(wf))).collect();
    let called: Vec<_> = all.iter().filter(|wf| events(wf.on).iter().any(|(event, _)| *event == "workflow_call")).collect();
    // One round for each call within a call.
    for _ in 0..called.len() {
        let before = known.clone();
        for wf in &called {
            let here = ["./", "$/"].map(|place| format!("{place}{}", wf.path));
            let elsewhere = format!("/{}@", wf.path);
            let calls: Vec<_> = all.iter().flat_map(|caller| caller.calls.iter().map(|(name, runs)| (before[caller.path], name, runs)))
                .filter(|(_, name, _)| here.contains(name) || name.contains(&elsewhere)).collect();
            for (at, event) in (EVENTS.len()..WAYS).enumerate() {
                let answers = calls.iter().flat_map(|(caller, name, runs)| [at, event].map(|way| match caller[way].filter(|_| runs[way]) {
                    _ if !runs[way] => Some(false),
                    answer if here.contains(name) => answer,
                    // It may be this project under its full name.
                    Some(false) => Some(false),
                    _ => None,
                }));
                let sum = any(answers.chain([before[wf.path][event]]));
                known.get_mut(wf.path).expect("it is one of them")[event] = sum;
            }
        }
        if known == before {
            break;
        }
    }
    known
}

fn count<'a>(steps: impl Iterator<Item = &'a Check<'a>>) -> BTreeMap<&'a str, usize> {
    let mut sum = BTreeMap::new();
    steps.flat_map(|step| step.gates).for_each(|gate| *sum.entry(gate.as_str()).or_default() += 1);
    sum
}

/// Its file, job and script, and which one of the same steps in that job it is.
type Place<'a> = (&'a str, &'a str, &'a str, usize);

fn places<'a, 'f>(all: &'f [Flow<'a>]) -> Vec<(Place<'a>, &'f Check<'a>)> {
    let mut seen = BTreeMap::new();
    let steps = all.iter().flat_map(|wf| wf.steps.iter().map(|step| (wf.path, step)));
    steps.map(|(path, step)| {
        let same = seen.entry((path, step.job, step.script)).or_insert(0);
        *same += 1;
        ((path, step.job, step.script, *same), step)
    }).collect()
}

/// The file and line of each old step that is still there.
pub(super) fn staying<'a>([before, after]: [&[Flow<'a>]; 2]) -> BTreeSet<(&'a str, u32)> {
    let now: BTreeSet<_> = places(after).into_iter().map(|(place, _)| place).collect();
    places(before).into_iter().filter(|(place, _)| now.contains(place)).map(|(place, step)| (place.0, step.line)).collect()
}

/// Checks that are still there and wait for a person now. A check that is gone altogether is a finding of its own.
pub(super) fn compare(
    [before, after]: [&[Flow<'_>]; 2],
    branches: &[String],
    findings: &mut Vec<GateFinding>,
    notices: &mut Vec<String>,
) {
    let (old, new) = (starts(before, branches), starts(after, branches));
    let run = |starts: [Option<bool>; WAYS], step: &Check<'_>| any((0..WAYS).map(|way| if step.runs[way] { starts[way] } else { Some(false) }));
    let old_steps: Vec<_> = places(before).into_iter().filter(|(place, step)| run(old[place.0], step) == Some(true)).collect();
    let now: BTreeMap<_, _> = places(after).into_iter().collect();
    let runs_now = |place: &Place<'_>, step: &Check<'_>| run(new[place.0], step) != Some(false);
    let new_steps: Vec<_> = now.iter().filter(|(place, step)| runs_now(place, step)).collect();
    let started = count(new_steps.iter().map(|(_, step)| **step));
    let running: BTreeSet<_> = new_steps.iter().flat_map(|(place, step)| step.gates.iter().map(|gate| (place.0, place.1, gate.as_str()))).collect();
    let [had, has] = [before, after].map(|all| count(all.iter().flat_map(|wf| &wf.steps)));
    let branch = branches.join("` or `");
    let mut lost = BTreeSet::new();
    for (gate, number) in count(old_steps.iter().map(|(_, step)| *step)) {
        let of = |sum: &BTreeMap<&str, usize>| sum.get(gate).copied().unwrap_or(0);
        // A step that is switched off for good is told already, and so is one that is gone.
        let switched_off = format!("if-false:{gate}");
        let told = of(&had).saturating_sub(of(&has)) + findings.iter().filter(|finding| finding.symbol == switched_off).count();
        let missing = number.saturating_sub(of(&started)).saturating_sub(told);
        // The surest loss first: a step that is still there and waits. Last the one that runs as before.
        let doubt = |(place, _): &&(Place<'_>, &Check<'_>)| match now.get(place) {
            Some(step) if runs_now(place, step) => 4,
            Some(step) if step.is_off => 3,
            Some(_) => 0,
            None if running.contains(&(place.0, place.1, gate)) => 2,
            None => 1,
        };
        let mut sites: Vec<_> = old_steps.iter().filter(|(_, step)| step.gates.iter().any(|own| own == gate)).collect();
        sites.sort_by_key(doubt);
        for (place, was) in sites.into_iter().take(missing) {
            let (path, step) = (place.0, now.get(place).unwrap_or(was));
            lost.insert(path);
            findings.push(GateFinding {
                rule: RULE_REMOVED.into(),
                file: path.to_owned(),
                line: step.line,
                symbol: format!("workflow-gate:{gate}"),
                expected: format!("a start by itself for `{branch}`"),
                actual: format!("step {} of job `{}` no longer starts by itself", step.number, step.job),
                detail: START_LOST.into(),
                anchor: format!("ci-gate-not-started\0{path}\0{}\0{gate}\0{}", was.job, was.number),
            });
        }
    }
    for wf in before.iter().filter(|wf| wf.steps.iter().any(|step| !step.gates.is_empty()) && !lost.contains(wf.path)) {
        let Some(now) = after.iter().find(|now| now.path == wf.path && now.on.is_some()) else { continue };
        let filters = events(now.on);
        let same = |event: &str, filter: Option<&YamlNode>| {
            let filter = filter.map(content);
            filters.iter().any(|(name, now)| *name == event && now.map(content).filter(|now| now != "~") == filter.clone().filter(|old| old != "~"))
        };
        let changed = events(wf.on).into_iter().filter(|(event, filter)| BY_ITSELF.contains(event) && !same(event, *filter));
        let changed: Vec<_> = changed.map(|(event, _)| format!("`{event}`")).collect();
        if !changed.is_empty() {
            notices.push(format!("[STARTS CHANGED] {}: {} no longer starts its checks, or for other branches, files or times", wf.path, changed.join(", ")));
        }
    }
}
