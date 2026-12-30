#![forbid(unsafe_code)]
//! Whether a workflow judges for certain whatever comes to a branch. What nobody can read for certain is a no.
//!
//! The tree that it judges is the one that `actions/checkout` puts into the folder of the check, in the same job.

use super::{
    common::{GateEvalConfig, cmd_matches_required, eval_gha_const_bool, strip_gha_braces},
    events::{names, takes_branch},
    step::{BASE, BASE_COMMIT, BEFORE, TARGET, compact, nested, option, text},
    workflow::{analyze_workflow, own_checks},
    yaml::{YamlKind, YamlNode, parse_yaml_subset},
};
use crate::{authority::script::ScriptConfig, shell::edges::split_ascii_ws};
use std::collections::BTreeSet;

/// The workflows that `init` writes: the check, and what starts it again after a comment. That one alone may write, so an
/// owner can leave it out. The first fetches the request with Git and has no checkout step, so only its own text
/// says what it judges.
pub(crate) const OWN: [(&str, &str); 2] = [
    (".github/workflows/goodfence.yml", include_str!("../verbs/init/goodfence.yml")),
    (".github/workflows/goodfence-again.yml", include_str!("../verbs/init/goodfence-again.yml")),
];

/// The version of goodfence that wrote this text, in the one form that a release has. It is empty for a text that has none.
pub(crate) fn own_version(raw: &[u8], own: &str) -> Option<Vec<u64>> {
    let text = str::from_utf8(raw).ok()?;
    let Some((start, end)) = own.split_once("{VERSION}") else { return (text == own).then(Vec::new) };
    let version = text.strip_prefix(start)?.strip_suffix(end)?;
    let number = |part: &str| part.parse::<u64>().ok().filter(|number| number.to_string() == part);
    version.split('.').map(number).collect::<Option<Vec<_>>>().filter(|parts| parts.len() == 3)
}

/// Whether both texts are those of goodfence itself, and the new one is no older.
pub(crate) fn is_update(own: &str, [old, new]: [&[u8]; 2]) -> bool {
    own_version(old, own).zip(own_version(new, own)).is_some_and(|(old, new)| old <= new)
}

/// Whether the workflow runs `command` for every request to `branch`, or for every push to it, on what came.
pub(crate) fn always_judges(path: &str, raw: &[u8], command: &str, branch: &str) -> bool {
    if own_version(raw, OWN[0].1).is_some() {
        return true;
    }
    let Ok(doc) = parse_yaml_subset(raw) else { return false };
    let Some(jobs) = doc.get("jobs") else { return false };
    let shell = ScriptConfig::default();
    let cfg = GateEvalConfig {
        workflows: true,
        scripts_json: false,
        makefiles: false,
        config_slices: false,
        required_commands: &[],
        shell: &shell,
        powershell: &shell,
        includes: &|_| true,
        base_paths: &[],
        cand_paths: &[],
        branches: None,
    };
    let facts = analyze_workflow(path, raw, &cfg, &[]);
    let command = split_ascii_ws(command);
    facts.limits.is_empty()
        && facts.steps.iter().filter(|step| step.coe.is_none() && step.bypasses.is_empty()).any(|step| {
            let job = jobs.get(&step.job_id);
            let steps = job.and_then(|job| match &job.get("steps")?.kind {
                YamlKind::Seq(steps) => steps.get(..=step.step_idx),
                _ => None,
            });
            let Some((job, [before @ .., node])) = job.zip(steps) else { return false };
            let mut checks = step.req_cmds.iter().filter(|(words, is_pwsh)| cmd_matches_required(words, &command, *is_pwsh));
            let (Some((_, is_pwsh)), None, Some(run)) = (checks.next(), checks.next(), node.get("run")) else { return false };
            // Another step can change what the job or the workflow gives to a variable.
            let [words] = &own_checks(run, node, &[node], &cfg, *is_pwsh)[..] else { return false };
            let Some(folder) = checked_folder(&doc, job, node, words) else { return false };
            unconditional(node)
                && job_runs(jobs, &step.job_id)
                && comes_to(&doc, branch, &|event| has_request(event, before, &folder) && is_compared(event, words, branch))
        })
}

/// A folder below the one where a job starts, which is empty here. `None` if nobody can tell which one it is.
fn folder(text: &str) -> Option<String> {
    let parts: Vec<&str> = text.trim().split('/').filter(|part| !matches!(*part, "" | ".")).collect();
    let plain = !text.trim().starts_with(['/', '~']) && !text.contains(['$', '\\']) && !parts.contains(&"..");
    plain.then(|| parts.join("/"))
}

/// The folder that the command looks at.
fn checked_folder(doc: &YamlNode, job: &YamlNode, step: &YamlNode, words: &[String]) -> Option<String> {
    const DEFAULT: [&str; 3] = ["defaults", "run", "working-directory"];
    let at = [step.get(DEFAULT[2]), nested(job, &DEFAULT), nested(doc, &DEFAULT)].into_iter().flatten().next();
    let at = at.map_or(Some(""), YamlNode::as_str)?;
    let script = text(step, &["run"])?;
    if moves(script) || has_word(script, &["cd", "pushd", "chdir", "Set-Location"]) {
        return None;
    }
    let folders = [folder(at)?, folder(option(words, &["--root"]).unwrap_or_default())?];
    folder(folders.join("/").trim_start_matches('/'))
}

fn has_word(script: &str, words: &[&str]) -> bool {
    script.split(|c: char| !c.is_alphanumeric() && !matches!(c, '-' | '_')).any(|word| words.contains(&word))
}

/// Whether a script may put another commit into a folder.
fn moves(script: &str) -> bool {
    const OTHER_COMMIT: [&str; 17] = [
        "checkout", "switch", "reset", "pull", "clone", "init", "merge", "rebase", "commit", "cherry-pick", "revert", "am",
        "worktree", "update-ref", "symbolic-ref", "read-tree", "sync",
    ];
    has_word(script, &["git", "gh"]) && has_word(script, &OTHER_COMMIT)
}

/// Whether the last checkout in this folder before the check brings what came with the event.
fn has_request(event: &str, before: &[YamlNode], checked: &str) -> bool {
    let mut has = false;
    for step in before {
        let action = text(step, &["uses"]).unwrap_or_default().split('@').next().unwrap_or_default();
        if action.eq_ignore_ascii_case("actions/checkout") {
            let path = nested(step, &["with", "path"]).map_or(Some(""), |path| if path.kind == YamlKind::Null { Some("") } else { path.as_str() });
            match path.and_then(folder) {
                Some(path) if path == checked => {
                    has = unconditional(step) && step.get("continue-on-error").is_none() && brings_request(event, step);
                }
                // It clears its own folder first, with all that is below.
                Some(path) if !path.is_empty() && !checked.starts_with(&format!("{path}/")) => {}
                _ => has = false,
            }
        } else if action.to_ascii_lowercase().contains("checkout") || text(step, &["run"]).is_some_and(moves) {
            has = false;
        }
    }
    has
}

/// Whether a checkout step takes the commit of the request, or its merge into the target.
fn brings_request(event: &str, step: &YamlNode) -> bool {
    let of_request = event.starts_with("pull_request");
    // `pull_request_target` starts with the target, and all that GitHub sets by itself names that.
    let own = event != "pull_request_target";
    let setting = |key| match nested(step, &["with", key]) {
        None => Some(String::new()),
        Some(node) if node.kind == YamlKind::Null => Some(String::new()),
        Some(node) => node.as_str().map(|value| compact(value.trim())),
    };
    let (Some(repository), Some(commit)) = (setting("repository"), setting("ref")) else { return false };
    let named = strip_gha_braces(&commit).unwrap_or_default();
    match repository.as_str() {
        "" | "${{github.repository}}" => {}
        "${{github.event.pull_request.head.repo.full_name}}" => {
            let names = ["github.head_ref", "github.event.pull_request.head.ref", "github.event.pull_request.head.sha"];
            return of_request && names.contains(&named);
        }
        _ => return false,
    }
    let number = commit.strip_prefix("refs/pull/${{github.event.").and_then(|rest| rest.split_once("}}/"));
    if let Some((number, side)) = number {
        return of_request && matches!(number, "number" | "pull_request.number") && matches!(side, "merge" | "head");
    }
    if !commit.is_empty() && named.is_empty() {
        return false;
    }
    // Of values that `||` joins, the first one counts that this event has.
    for name in named.split("||").filter(|name| !name.is_empty()) {
        match name {
            "github.sha" | "github.ref" => return own,
            "github.event.pull_request.head.sha" if of_request => return true,
            "github.event.pull_request.head.sha" | "github.event.merge_group.head_sha" => {}
            _ => return false,
        }
    }
    own
}

/// Whether the check compares with the target as it was before. After a push the branch itself has the change already.
/// `--ci` refuses `--base` in every order, with or without a value, and then nothing is judged.
fn is_compared(event: &str, words: &[String], branch: &str) -> bool {
    let has_base = words.iter().any(|word| word.split('=').next() == Some("--base"));
    let Some(target) = option(words, TARGET).filter(|_| !has_base) else { return false };
    if event == "push" {
        return target == BEFORE;
    }
    let name = target.strip_prefix("refs/remotes/").unwrap_or(target).strip_prefix("origin/");
    target == BASE_COMMIT || name.is_some_and(|name| name == branch || name == BASE)
}

fn unconditional(node: &YamlNode) -> bool {
    let constant = |raw: &str| eval_gha_const_bool(strip_gha_braces(raw).unwrap_or(raw));
    node.get("if").is_none_or(|condition| condition.as_str().and_then(constant) == Some(true))
}

/// A job is left out with a job that it needs, and GitHub shows both as passed.
fn job_runs(jobs: &YamlNode, id: &str) -> bool {
    let (mut todo, mut seen) = (vec![id], BTreeSet::new());
    while let Some(id) = todo.pop() {
        if !seen.insert(id) {
            continue;
        }
        let Some(job) = jobs.get(id).filter(|job| unconditional(job) && every_row_runs(job)) else { return false };
        let Some(needs) = names(job.get("needs")) else { return false };
        todo.extend(needs);
    }
    true
}

/// `exclude` can take all rows of a matrix away, and only GitHub knows the rows of an expression.
fn every_row_runs(job: &YamlNode) -> bool {
    nested(job, &["strategy", "matrix"]).is_none_or(|matrix| matches!(matrix.kind, YamlKind::Map(_)) && matrix.get("exclude").is_none())
}

/// Whether one of the events comes for whatever goes to `branch`, and `judges` says yes for it.
fn comes_to(doc: &YamlNode, branch: &str, judges: &dyn Fn(&str) -> bool) -> bool {
    let Some(on) = doc.get("on") else { return false };
    if let YamlKind::Map(events) = &on.kind {
        return events.iter().any(|(event, _, filter)| event_counts(event, Some(filter), branch) && judges(event));
    }
    names(Some(on)).is_some_and(|events| events.iter().any(|event| event_counts(event, None, branch) && judges(event)))
}

fn event_counts(event: &str, filter: Option<&YamlNode>, branch: &str) -> bool {
    let list = |key| filter.and_then(|filter| filter.get(key));
    let known = match event {
        // With tags alone no push to a branch starts it.
        "push" => list("branches").is_some() || list("branches-ignore").is_some() || list("tags").is_none() && list("tags-ignore").is_none(),
        "pull_request" | "pull_request_target" => true,
        _ => false,
    };
    let types = names(list("types"));
    let every_state = list("types").is_none()
        || types.is_some_and(|types| ["opened", "synchronize", "reopened"].iter().all(|state| types.contains(state)));
    known && every_state && takes_branch(filter, branch) == Some(true) && list("paths").is_none() && list("paths-ignore").is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    const RUN: &str = "goodfence check --ci";

    fn runs(on: &str, jobs: &str) -> bool {
        always_judges(".github/workflows/a.yml", format!("on: {on}\njobs:\n{jobs}").as_bytes(), RUN, "main")
    }

    const CHECKOUT: &str = "      - uses: actions/checkout@v4\n";

    fn job(more: &str, steps: &str) -> String {
        format!("  gate:\n    runs-on: ubuntu-latest\n{more}    steps:\n{steps}")
    }

    /// A push of the target is compared with what the target was before.
    fn gate(more: &str) -> String {
        let check = |event: &str, base: &str| format!("      - name: {event}\n        run: {RUN} --target {base}\n");
        job(more, &[CHECKOUT, &check("request", "origin/main"), &check("push", "${{ github.event.before }}")].concat())
    }

    fn with(settings: &[(&str, &str)]) -> String {
        settings.iter().fold(format!("{CHECKOUT}        with:\n"), |text, (key, value)| format!("{text}          {key}: {value}\n"))
    }

    #[test]
    fn only_requests_and_pushes_to_the_branch_count() {
        for on in [
            "push",
            "pull_request",
            "[issues, pull_request]",
            "{ pull_request: null, issues: null }",
            "{ push: { branches: main } }",
            "{ push: { branches: [main], tags: [v1] } }",
            "{ pull_request: { branches: ['release/**', 'ma*'] } }",
            "{ pull_request: { branches: ['**', '!release'] } }",
            "{ pull_request: { branches: ['!main', main] } }",
            "{ push: { branches-ignore: ['feature/*'] } }",
            "{ pull_request: { types: [opened, reopened, synchronize, edited] } }",
        ] {
            assert!(runs(on, &gate("")), "{on}");
        }
        for on in [
            "issues",
            "issue_comment",
            "workflow_dispatch",
            "[schedule, workflow_call]",
            "merge_group",
            "{ workflow_run: { branches: [main] } }",
            "pull_request_target",
            "{ push: { branches: [release] } }",
            "{ push: { branches: [] } }",
            "{ push: { branches: null } }",
            "{ push: { branches: ['*/main', Main] } }",
            "{ push: { branches: [main, '!m*'] } }",
            "{ push: { branches: [main, '!mai[n]'] } }",
            "{ push: { branches: ['main?'] } }",
            "{ push: { branches-ignore: [main] } }",
            "{ push: { branches-ignore: ['ma+in'] } }",
            "{ push: { tags: ['v*'] } }",
            "{ push: { paths: [src/**] } }",
            "{ pull_request: { paths-ignore: [docs/**] } }",
            "{ pull_request: { types: [closed] } }",
            "{ pull_request: { types: [opened] } }",
        ] {
            assert!(!runs(on, &gate("")), "{on}");
        }
    }

    #[test]
    fn the_checkout_step_says_which_tree_is_judged() {
        const HEAD: &str = "${{ github.event.pull_request.head.sha }}";
        const FORK: (&str, &str) = ("repository", "${{ github.event.pull_request.head.repo.full_name }}");
        const FULL: (&str, &str) = ("fetch-depth", "0");
        let check = |more: &str| format!("      - run: {RUN} --target origin/main{more}\n");
        let then = |checkout: &str| job("", &format!("{checkout}{}", check("")));
        // The step, and whether the check judges the request after `pull_request` and after `pull_request_target`.
        for (steps, of_request, of_target) in [
            (CHECKOUT.into(), true, false),
            (with(&[FULL]), true, false),
            (with(&[("ref", "")]), true, false),
            (with(&[("ref", "main")]), false, false),
            (with(&[("ref", "${{ github.base_ref }}")]), false, false),
            (with(&[("ref", "${{ github.sha }}")]), true, false),
            (with(&[("ref", "${{ github.ref }}")]), true, false),
            (with(&[("ref", HEAD)]), true, true),
            (with(&[("ref", "${{ github.event.pull_request.head.sha || github.sha }}")]), true, true),
            (with(&[("ref", "${{ github.event.merge_group.head_sha || github.event.pull_request.head.sha }}")]), true, true),
            (with(&[("ref", "${{ github.sha || github.event.pull_request.head.sha }}")]), true, false),
            (with(&[("ref", "refs/pull/${{ github.event.pull_request.number }}/merge")]), true, true),
            (with(&[("ref", "refs/pull/${{ github.event.number }}/head")]), true, true),
            (with(&[FORK, ("ref", "${{ github.head_ref }}")]), true, true),
            (with(&[FORK, ("ref", HEAD)]), true, true),
            (with(&[("repository", "${{ github.repository }}"), ("ref", HEAD)]), true, true),
            // A fork can have a branch with the name of one here.
            (with(&[("ref", "${{ github.head_ref }}")]), false, false),
            (with(&[FORK]), false, false),
            (with(&[("repository", "other/project")]), false, false),
            // GitHub leaves it empty while it still merges.
            (with(&[("ref", "${{ github.event.pull_request.merge_commit_sha }}")]), false, false),
            (with(&[("ref", "${{ matrix.ref }}")]), false, false),
            (with(&[("ref", "${{ inputs.ref }}")]), false, false),
            (with(&[("path", "other"), ("ref", HEAD)]), false, false),
            (with(&[("path", "./"), ("ref", HEAD)]), true, true),
            (with(&[("ref", HEAD)]) + &with(&[("path", "tools"), ("repository", "other/tools")]), true, true),
            (with(&[("ref", HEAD)]) + &with(&[("ref", "main")]), false, false),
            (with(&[("ref", HEAD)]) + &with(&[("path", "${{ matrix.path }}")]), false, false),
            (with(&[("ref", HEAD)]).replace("- uses", "- if: github.actor != 'x'\n        uses"), false, false),
            (with(&[("ref", HEAD)]).replace("- uses", "- continue-on-error: true\n        uses"), false, false),
            (with(&[("ref", HEAD)]).replace("actions/checkout", "someone/checkout"), false, false),
            (with(&[("ref", HEAD)]) + "      - run: pip install goodfence && git fetch origin main\n", true, true),
            (with(&[("ref", HEAD)]) + "      - run: git checkout main\n", false, false),
            (CHECKOUT.to_owned() + "      - run: gh pr checkout ${{ github.event.number }}\n", false, false),
            ("      - run: git clone $URL .\n".into(), false, false),
            (String::new(), false, false),
            // Only a word about the commit of the request.
            (format!("      - name: Inspect {HEAD}\n        uses: actions/checkout@v4\n        env:\n          HEAD: {HEAD}\n"), true, false),
        ] {
            assert_eq!([runs("pull_request", &then(&steps)), runs("pull_request_target", &then(&steps))], [of_request, of_target], "{steps}");
        }
        let unused = job(&format!("    env:\n      HEAD: {HEAD}\n"), &(with(&[("ref", "main")]) + &check("")));
        assert!(!runs("pull_request_target", &unused));
        // The check itself has to look at that folder.
        let two = with(&[("path", "base"), ("ref", "main")]) + &with(&[("path", "pr"), ("ref", HEAD)]);
        let at = |folder: &str| format!("{two}{}        working-directory: {folder}\n", check(""));
        for (steps, judged) in [
            (at("pr"), true),
            (at("./pr/"), true),
            (at("base"), false),
            (at("${{ matrix.folder }}"), false),
            (two.clone() + &check(" --root pr"), true),
            (two.clone() + &check(" --root=pr"), true),
            (two.clone() + &check(" --root base"), false),
            (two.clone() + &check(" --root pr --root base"), false),
            (two.clone() + &check(" --root pr --root=base"), false),
            (two.clone() + &check(" --root=base --root pr"), true),
            (two.clone() + &check(" --root pr/../base"), false),
            (two.clone() + &check(""), false),
            (format!("{two}      - run: cd base && {RUN} --target origin/main\n"), false),
            (format!("{two}      - run: |\n          cd base\n          {RUN} --root pr --target origin/main\n"), false),
        ] {
            assert_eq!(runs("pull_request_target", &job("", &steps)), judged, "{steps}");
        }
        let default = "    defaults:\n      run:\n        working-directory: pr\n";
        assert!(runs("pull_request", &job(default, &(two.clone() + &check("")))));
        assert!(!runs("pull_request", &job("    strategy:\n      matrix:\n        os: [a]\n        exclude: [{ os: a }]\n", &(CHECKOUT.to_owned() + &check("")))));
        assert!(runs("pull_request", &job("    strategy:\n      matrix:\n        os: [a, b]\n", &(CHECKOUT.to_owned() + &check("")))));
        assert!(!runs("pull_request", "  gate:\n    uses: ./.github/workflows/check.yml\n"), "nobody follows it");
        assert!(!runs("merge_group", &gate("")), "a queue is a setting of the server");
    }

    #[test]
    fn a_comparison_with_the_wrong_commit_judges_nothing() {
        let to = |event: &str, env: &str, target: &str| {
            runs(event, &job("", &format!("{CHECKOUT}      - run: {RUN} --target {target}\n{env}")))
        };
        for target in [
            "origin/main",
            "refs/remotes/origin/main",
            "\"origin/${{ github.base_ref }}\"",
            "origin/$GITHUB_BASE_REF",
            "\"origin/${GITHUB_BASE_REF}\"",
            "${{ github.event.pull_request.base.sha }}",
        ] {
            assert!(to("pull_request", "", target), "{target}");
            assert!(!to("push", "", target), "{target}: the target is there already");
        }
        for target in ["HEAD", "HEAD~1", "main", "origin/release", "${{ github.sha }}", "\"$BASE\"", "\"$(git rev-parse HEAD)\"", "origin/main --base HEAD", "origin/main --base=HEAD", "HEAD~0~0", "\"origin/${GITHUB_BASE_REF:+dev}\"", "origin/${GITHUB_BASE_REF#m}"] {
            assert!(!to("pull_request", "", target) && !to("push", "", target), "{target}");
        }
        assert!(to("push", "", "${{ github.event.before }}") && !to("pull_request", "", "${{ github.event.before }}"));
        let beside = |line: &str| runs("pull_request", &job("", &format!("{CHECKOUT}      - run: |\n          {line}\n          {RUN} --target origin/main\n")));
        let with = |options: &str| runs("pull_request", &job("", &format!("{CHECKOUT}      - run: {RUN} {options}\n")));
        for options in ["--base origin/main", "--base=origin/main", "--target origin/main --base origin/main", "--base origin/main --target origin/main", "--base HEAD --target origin/main", "--target HEAD --base origin/main", "--target origin/main --base", "--target origin/main --base=", "--target origin/main --base && echo ok", "--target origin/main --base # c", "--target origin/main '--base'", ""] {
            assert!(!with(options), "{options}");
        }
        assert!(with("--target=origin/main") && with("--target origin/dev --target origin/main"));
        assert!(beside("# never --target HEAD") && beside("docker build --target app ."));
        let open = |line: &str, space: &str| {
            let check = format!("{RUN} --target{space}\"origin/${{{{ github.base_ref }}}}\"");
            runs("pull_request", &job("", &format!("{CHECKOUT}      - run: |\n          {line}\n          {check}\n")))
        };
        for line in ["cargo test --target \"$T\"", "gh release create v1 --target ${{ github.sha }}", "x=$(tool --target $(uname -m))", "tool --target=${T:-a b}", "echo --target=${{ a != '}}' }}"] {
            assert!(open(line, " ") && open(line, "=") && open(line, " \\\n            "), "{line}");
        }
        let env = |value: &str| format!("        env:\n          BASE: {value}\n");
        assert!(to("pull_request", &env("${{ github.base_ref }}"), "\"origin/$BASE\""));
        assert!(to("pull_request", &env("origin/main"), "\"${BASE}\""));
        assert!(!to("pull_request", &env("${{ github.head_ref }}"), "\"origin/$BASE\""));
        // PowerShell takes `$Env:BASE = "HEAD"` for the same variable, so nobody trusts one there.
        let pwsh = |line: &str| runs("pull_request", &job("", &format!("{CHECKOUT}      - shell: pwsh\n        run: |\n          {line}\n          {RUN} --target \"$env:BASE\"\n{}", env("origin/main"))));
        assert!(!pwsh("$Env:BASE = \"HEAD\"") && !pwsh("echo ok"));
    }

    /// It fetches with Git, because no file of a request may come to the disk.
    #[test]
    fn the_workflow_that_init_writes_counts_as_it_is() {
        let own = |text: &str| always_judges(".github/workflows/goodfence.yml", text.as_bytes(), RUN, "main");
        let text = OWN[0].1.replace("{VERSION}", "0.19.0");
        assert!(own(&text));
        assert!(!own(&text.replace("--root project", "--root .")) && !own(&OWN[0].1.replace("{VERSION}", "0.19.0\" #")));
    }

    #[test]
    fn only_a_text_of_goodfence_that_is_no_older_is_an_update() {
        let text = |own: &str, version: &str| own.replace("{VERSION}", version).into_bytes();
        let own = OWN[0].1;
        for (old, new, expected) in [("0.19.0", "0.19.0", true), ("0.9.0", "0.19.0", true), ("0.19.0", "0.9.0", false), ("0.19.0", "1.0.0", true)] {
            assert_eq!(is_update(own, [&text(own, old), &text(own, new)]), expected, "{old} {new}");
        }
        for other in ["", "1", "1.0", "1.0.0.0", "+1.0.0", "0.019.0", "00.19.0", "0.19.00", "0.19.", "0.19.0-rc1", " 0.19.0", "0.19.\u{661}"] {
            assert!(!is_update(own, [&text(own, "0.9.0"), &text(own, other)]), "{other}");
        }
        assert!(!is_update(own, [b"name: another\n", &text(own, "0.19.0")]), "it takes away what the owner wrote");
        let again = OWN[1].1;
        assert!(is_update(again, [again.as_bytes(); 2]) && !is_update(again, [again.as_bytes(), b"on: push\n"]));
    }

    #[test]
    fn a_job_that_may_be_left_out_does_not_count() {
        let step_if = |condition: &str| {
            let check = format!("      - if: {condition}\n        run: {RUN} --target origin/main\n");
            job("", &(CHECKOUT.to_owned() + &check))
        };
        assert!(runs("pull_request", &step_if("true")));
        let first = |more: &str| format!("  first:\n    runs-on: ubuntu-latest\n{more}    steps:\n      - run: make\n");
        assert!(runs("push", &gate("    if: true\n")));
        assert!(runs("push", &(first("") + &gate("    needs: first\n"))));
        for condition in ["false", "${{ false }}", "github.actor == 'nobody'", "github.event_name == 'issues'"] {
            let line = format!("    if: {condition}\n");
            assert!(!runs("push", &gate(&line)), "{condition}");
            assert!(!runs("push", &(first(&line) + &gate("    needs: [first]\n"))), "{condition}");
            assert!(!runs("pull_request", &step_if(condition)), "{condition}");
        }
        assert!(!runs("push", &gate("    needs: missing\n")));
        assert!(!runs("push", &gate("    continue-on-error: true\n")));
        assert!(!runs("push", &gate("").replace(RUN, "echo ok")));
    }
}
