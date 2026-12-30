//! Whether a step of a workflow compares the change with itself, and what only looks like it.

use super::{BLOCKED, PASSES, all};

#[test]
fn a_check_that_compares_the_change_with_itself() {
    let gate = ".github/workflows/ci.yml";
    let step = |target: &str| format!("name: ci\non: pull_request\njobs:\n  gate:\n    runs-on: ubuntu-latest\n    steps:\n      - run: goodfence check --ci --target {target}\n");
    let (main, head) = (step("origin/main"), step("HEAD"));
    let ours = |line: &str, target: &str| step(target).replace("run: ", &format!("run: |\n          {line}\n          "));
    let block = |text: String| text.replace("run: ", "run: |\n          ");
    let by_name = |value: &str| step("\"$BASE\"") + &format!("        env:\n          BASE: {value}\n");
    let by_expression = |value: &str| by_name(value).replace("\"$BASE\"", "${{ env.BASE }}");
    let by_row = |rows: &str| step("${{ matrix.base }}").replace("    steps:", &format!("    strategy:\n      matrix:\n        base: [{rows}]\n    steps:"));
    let pwsh = |text: String| text.replace("- run: ", "- shell: pwsh\n        run: ");
    let (both, two) = (format!("{main}      - run: goodfence check --ci --target HEAD\n"), format!("{main}      - run: goodfence check --ci --target origin/dev\n"));
    let request = "\"origin/${{ github.base_ref }}\"";
    let from_main: &[(&str, &str)] = &[(gate, &main)];
    let found: &[&str] = &["goodfence-ci-gate-removed", gate, "compares the change with itself"];
    for own in ["HEAD", "@", "head", "HEAD~0", "\"HEAD\"", "HEAD~0~0", "HEAD^0~00", "origin/main --base HEAD", "origin/main --base=HEAD", "$GITHUB_SHA~0^0", "$GITHUB_SHA", "${{ github.sha }}", "origin/${{ github.head_ref }}", "$(git rev-parse HEAD)", "$(git rev-parse @)", "`git rev-parse HEAD`", "${{ github['sha'] }}"] {
        all(&[(own, from_main, &[(gate, &step(own))], BLOCKED, found)]);
    }
    all(&[
        ("with an equals sign", from_main, &[(gate, &head.replace("--target ", "--target="))], BLOCKED, found),
        ("by a variable of the step", &[(gate, &by_name("origin/main"))], &[(gate, &by_name("${{ github.sha }}"))], BLOCKED, found),
        ("by a variable of the job", from_main, &[(gate, &step("\"$BASE\"").replace("    steps:", "    env:\n      BASE: HEAD\n    steps:"))], BLOCKED, found),
        ("by a variable of the workflow", from_main, &[(gate, &step("${BASE}").replace("jobs:", "env:\n  BASE: HEAD\njobs:"))], BLOCKED, found),
        ("by a value of the matrix", from_main, &[(gate, &step("${{ matrix.base }}").replace("    steps:", "    strategy:\n      matrix:\n        base: [HEAD]\n    steps:"))], BLOCKED, found),
        ("a second target behind the first", from_main, &[(gate, &step("origin/main --target HEAD"))], BLOCKED, found),
        ("the target behind HEAD", from_main, &[(gate, &step("HEAD --target origin/main"))], PASSES, &[]),
        ("another option behind HEAD", from_main, &[(gate, &step("HEAD --base origin/main"))], BLOCKED, found),
        ("another option with an equals sign", from_main, &[(gate, &step("HEAD --base=origin/main"))], BLOCKED, found),
        ("another option before HEAD", from_main, &[(gate, &step("HEAD").replace("--target", "--base origin/main --target"))], BLOCKED, found),
        ("another option and --ci at the end", from_main, &[(gate, &step("HEAD --base origin/main --ci").replace("check --ci", "check"))], BLOCKED, found),
        ("two options without --ci, of which the last counts", from_main, &[(gate, &step("HEAD --base origin/main").replace(" --ci", ""))], PASSES, &[]),
        ("no target", from_main, &[(gate, &step("").replace(" --target ", ""))], PASSES, &[]),
        ("a command in the matrix", from_main, &[(gate, &by_row("\"$(git rev-parse HEAD)\""))], BLOCKED, found),
        ("one row of the matrix", from_main, &[(gate, &by_row("main, HEAD"))], BLOCKED, found),
        ("good rows of the matrix", from_main, &[(gate, &by_row("main, dev"))], PASSES, &[]),
        ("the whole option in the matrix", from_main, &[(gate, &by_row("origin/main --base HEAD"))], BLOCKED, found),
        ("the expression of a variable", from_main, &[(gate, &by_expression("HEAD"))], BLOCKED, found),
        ("the expression of a good variable", from_main, &[(gate, &by_expression("origin/main"))], PASSES, &[]),
        ("the script sets a variable, not the expression", from_main, &[(gate, &by_expression("HEAD").replace("run: ", "run: BASE=1; "))], BLOCKED, found),
        ("the script sets a variable with a longer name", from_main, &[(gate, &by_name("HEAD").replace("run: ", "run: MY_BASE=1; "))], BLOCKED, found),
        ("a comment sets the variable", from_main, &[(gate, &by_name("HEAD").replace("run: ", "run: |\n          # BASE=1\n          "))], BLOCKED, found),
        ("the script sets the variable", from_main, &[(gate, &by_name("HEAD").replace("run: ", "run: BASE=origin/main; "))], PASSES, &[]),
        ("PowerShell sets a variable in other letters", from_main, &[(gate, &pwsh(by_name("HEAD").replace("\"$BASE\"", "\"$env:BASE\"").replace("run: ", "run: |\n          $Env:BASE = \"origin/main\"\n          ")))], PASSES, &[]),
        ("HEAD for PowerShell", from_main, &[(gate, &pwsh(step("HEAD")))], BLOCKED, found),
        ("an expression for PowerShell", from_main, &[(gate, &pwsh(by_expression("HEAD")))], BLOCKED, found),
        ("the main branch of the server", from_main, &[(gate, &step("origin/HEAD"))], PASSES, &[]),
        ("a value that nobody knows here", from_main, &[(gate, &step("${{ inputs.base }}"))], PASSES, &[]),
        ("on the next line", from_main, &[(gate, &block(step("\\\n          HEAD")))], BLOCKED, found),
        ("behind an empty line that goes on", from_main, &[(gate, &block(step("\\\n          \\\n          ${{ github.sha }}")))], BLOCKED, found),
        ("an expression in brackets", from_main, &[(gate, &step("\"${{ (github.sha) }}\""))], BLOCKED, found),
        ("an expression in large letters", from_main, &[(gate, &step("${{ GitHub.SHA }}"))], BLOCKED, found),
        ("a variable behind a quoted part", from_main, &[(gate, &step("'origin/'$GITHUB_HEAD_REF"))], BLOCKED, found),
        ("a variable of the step with brackets", from_main, &[(gate, &by_name("${{ (github.sha) }}"))], BLOCKED, found),
        ("brackets inside of an expression", &[(gate, &step(request))], &[(gate, &ours("echo --target=${{a!='}}'}}", request))], PASSES, &[]),
        ("a value that takes the place of the variable", from_main, &[(gate, &step("\"${GITHUB_SHA:+origin/main}\""))], PASSES, &[]),
        ("beside a word with a separator", from_main, &[(gate, &step("origin/main --output 'a;b' --base HEAD"))], BLOCKED, found),
        ("an expression on the next line", from_main, &[(gate, &block(step("\\\n          ${{ github.sha }}")))], BLOCKED, found),
        ("a variable before a semicolon", from_main, &[(gate, &step("\"$GITHUB_SHA\"; true"))], BLOCKED, found),
        ("an expression beside another tool", from_main, &[(gate, &ours("gh release create v1 --target origin/${{ github.base_ref }}", "${{ github.sha }}"))], BLOCKED, found),
        ("a release beside an expression", &[(gate, &step(request))], &[(gate, &ours("gh release create v1 --target ${{ github.sha }}", request))], PASSES, &[]),
        ("a release beside a variable", &[(gate, &by_name("origin/main"))], &[(gate, &by_name("origin/main").replace("run: ", "run: |\n          gh release create v1 --target \"$GITHUB_SHA\"\n          "))], PASSES, &[]),
        ("beside another tool", from_main, &[(gate, &ours("docker build --target app .", "HEAD"))], BLOCKED, found),
        ("a comment", from_main, &[(gate, &ours("# never --target HEAD", "origin/main"))], PASSES, &[]),
        ("a comment behind a variable", &[(gate, &by_name("origin/main"))], &[(gate, &block(by_name("origin/main").replace("\"$BASE\"", "\"$BASE\" # not --target HEAD")))], PASSES, &[]),
        ("the target of another tool", from_main, &[(gate, &ours("deploy --target HEAD --base ${{ github.sha }}", "origin/main"))], PASSES, &[]),
        ("one of two", &[(gate, &two)], &[(gate, &both)], BLOCKED, found),
        ("one more", from_main, &[(gate, &both)], PASSES, &[]),
        ("another name for the target", from_main, &[(gate, &step("origin/${{ github.base_ref }}"))], PASSES, &[]),
        ("the target of the merge for a pull request", from_main, &[(gate, &step("HEAD^"))], PASSES, &[]),
        ("as before", &[(gate, &head)], &[(gate, &head.replace("name: ci", "name: checks"))], PASSES, &[]),
        ("from itself to the target", &[(gate, &head)], from_main, PASSES, &[]),
    ]);
}

/// The commit that a workflow starts with is the main branch after `pull_request_target`, and the folder of a script can hold
/// another checkout than the one that is checked.
#[test]
fn a_target_that_only_looks_like_the_change() {
    let gate = ".github/workflows/ci.yml";
    let checkout = |with: &str| format!("      - uses: actions/checkout@v4\n        with: {{ fetch-depth: 0, {with} }}\n");
    let flow = |on: &str, checkouts: &str, check: &str| {
        let run = format!("      - run: goodfence check --ci {check}\n        env: {{ BASE: \"${{{{ github.sha }}}}\" }}\n");
        format!("on: {on}\njobs:\n  gate:\n    runs-on: ubuntu-latest\n    steps:\n{checkouts}{run}")
    };
    let found: &[&str] = &["goodfence-ci-gate-removed", gate, "compares the change with itself"];
    let judge = |on: &str, checkouts: &str, [old, new]: [&str; 2], blocked: bool| {
        let (before, after) = (flow(on, checkouts, old), flow(on, checkouts, new));
        all(&[(&format!("{on}: {new}"), &[(gate, &before)], &[(gate, &after)], blocked, if blocked { found } else { &[] })]);
    };
    let request = checkout("ref: \"${{ github.event.pull_request.head.sha }}\"");
    for (on, target, blocked) in [
        ("pull_request_target", "\"${{ env.BASE }}\"", PASSES),
        ("pull_request_target", "\"${{ github.sha }}\"", PASSES),
        ("{ pull_request_target: { branches: [main] } }", "\"$GITHUB_SHA\"", PASSES),
        ("[pull_request_target, workflow_dispatch]", "\"$BASE\"", PASSES),
        ("[pull_request_target, pull_request]", "\"$BASE\"", BLOCKED),
        ("{ pull_request_target: null, push: null }", "\"${{ github.sha }}\"", BLOCKED),
        ("[pull_request_target, workflow_call]", "\"${{ github.sha }}\"", PASSES),
        ("[pull_request_target, issue_comment]", "\"${{ github.sha }}\"", PASSES),
        ("[pull_request_target, issues]", "\"$GITHUB_SHA\"", PASSES),
        ("{ pull_request_target: null, workflow_run: { workflows: [a] } }", "\"$BASE\"", PASSES),
        ("[pull_request_target, issue_comment]", "HEAD", BLOCKED),
        ("[pull_request_target, merge_group]", "\"${{ github.sha }}\"", BLOCKED),
        ("pull_request", "\"${{ env.BASE }}\"", BLOCKED),
        ("pull_request_target", "HEAD", BLOCKED),
        ("pull_request_target", "\"$(git rev-parse HEAD)\"", BLOCKED),
        ("pull_request_target", "\"${{ github.event.pull_request.head.sha }}\"", BLOCKED),
    ] {
        judge(on, &request, ["--target origin/main", &format!("--target {target}")], blocked);
    }
    // What a condition leaves over, on the job, on the step and on a job that this one needs.
    let first = "jobs:\n  first:\n    runs-on: ubuntu-latest\n    if: COND\n    steps: [{ run: echo }]\n  gate:\n    needs: first\n";
    for (condition, target, blocked) in [
        ("github.event_name == 'pull_request_target'", "\"$GITHUB_SHA\"", PASSES),
        ("${{ github.event_name == 'pull_request_target' }}", "\"$GITHUB_SHA\"", PASSES),
        ("github.event_name == 'pull_request_target'", "HEAD", BLOCKED),
        ("github.event_name != 'pull_request_target'", "\"$GITHUB_SHA\"", BLOCKED),
        ("github.event_name == 'pull_request'", "\"$GITHUB_SHA\"", BLOCKED),
        ("always()", "\"$GITHUB_SHA\"", BLOCKED),
    ] {
        for (from, to) in [("jobs:\n  gate:\n", first), ("    steps:", "    if: COND\n    steps:"), ("      - run:", "      - if: COND\n        run:")] {
            let text = |target: &str| flow("[pull_request_target, pull_request]", &request, target).replace(from, to).replace("COND", condition);
            let (before, after) = (text("--target origin/main"), text(&format!("--target {target}")));
            all(&[(&after, &[(gate, &before)], &[(gate, &after)], blocked, if blocked { found } else { &[] })]);
        }
    }
    let of_target = |on: &str| flow(on, &request, "--target $GITHUB_SHA").replace("    steps:", "    if: github.event_name == 'pull_request_target'\n    steps:");
    all(&[("an event that does not start this job", &[(gate, &of_target("pull_request_target"))], &[(gate, &of_target("[pull_request_target, push]"))], PASSES, &[])]);
    let two = checkout("ref: main") + &checkout("path: pr");
    let here = "\"$(git rev-parse @)\"";
    for (root, target, blocked) in [
        ("pr", here, PASSES),
        ("pr", "\"$(git rev-parse HEAD)\"", PASSES),
        ("\"${{ github.workspace }}/pr\"", here, PASSES),
        ("\"$GITHUB_WORKSPACE/pr\"", here, PASSES),
        ("pr", "HEAD", BLOCKED),
        ("pr", "@", BLOCKED),
        ("pr", "\"$GITHUB_SHA\"", BLOCKED),
        (".", here, BLOCKED),
        ("./", here, BLOCKED),
        ("pr --root .", here, BLOCKED),
        ("\"$PWD\"", here, BLOCKED),
        ("\"${{ github.workspace }}\"", here, BLOCKED),
    ] {
        judge("pull_request", &two, ["--root pr --target origin/main", &format!("--root {root} --target {target}")], blocked);
    }
}
