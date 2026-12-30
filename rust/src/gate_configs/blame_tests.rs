#![forbid(unsafe_code)]
//! A finding names what changed: a step that stayed the same is not blamed, and a check that is really gone is found.

use std::collections::BTreeSet;

use crate::{
    gate_configs::{GateEvalConfig, evaluate_gate_configs},
    resolvers::Sources,
    shell::ScriptConfig,
};

type Files<'a> = &'a [(&'a str, &'a str)];

/// The findings under a policy without a baseline, each as line and symbol.
fn judge(before: Files<'_>, after: Files<'_>) -> Vec<String> {
    let files = |side: Files<'_>| -> Sources { side.iter().map(|(path, text)| ((*path).to_owned(), text.as_bytes().to_vec())).collect() };
    let (base, cand) = (files(before), files(after));
    let touched: BTreeSet<String> = base.keys().chain(cand.keys()).filter(|path| base.get(*path) != cand.get(*path)).cloned().collect();
    let [base_paths, cand_paths] = [&base, &cand].map(|side| side.keys().cloned().collect::<Vec<_>>());
    let scripts = ScriptConfig::default();
    let cfg = GateEvalConfig {
        workflows: true,
        scripts_json: true,
        makefiles: true,
        config_slices: false,
        required_commands: &[],
        shell: &scripts,
        powershell: &scripts,
        includes: &|_| true,
        base_paths: &base_paths,
        cand_paths: &cand_paths,
        branches: Some(&["main".to_owned()]),
    };
    let mut found: Vec<_> = evaluate_gate_configs(&base, &cand, &touched, &cfg).findings.iter().map(|f| format!("{} {}", f.line, f.symbol)).collect();
    found.sort();
    found
}

const NOTHING: [&str; 0] = [];
const CI: &str = ".github/workflows/ci.yml";

fn workflow(before: &str, after: &str) -> Vec<String> {
    judge(&[(CI, before)], &[(CI, after)])
}

/// A job on Unix with these lines above its steps, and these steps.
fn job(head: &str, steps: &str) -> String {
    let head: String = head.lines().map(|line| format!("    {line}\n")).collect();
    let steps: String = steps.lines().map(|line| format!("      {line}\n")).collect();
    format!("on: push\njobs:\n  t:\n{head}    steps:\n{steps}")
}

/// The same job before and after, where only the text in the middle changes.
fn both(line: impl Fn(&str) -> String, before: &str, after: &str) -> Vec<String> {
    workflow(&line(before), &line(after))
}

const DYNAMIC: &str = "workflow-dynamic-command";

#[test]
fn a_matrix_does_not_pay_for_a_check_that_is_gone() {
    let matrix = "runs-on: ubuntu-latest\nstrategy:\n  matrix:\n    p: [a, b]";
    let other = "  x:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest c\n";
    let old = job(matrix, "- run: pytest ${{ matrix.p }}") + other;
    for step in ["- run: pytest ${{ matrix.p }} -v", "- if: matrix.p == 'a'\n  run: pytest ${{ matrix.p }} -v", "- run: pytest a ${{ matrix.p }}"] {
        assert_eq!(workflow(&old, &job(matrix, step)).len(), 1, "{step}");
    }
}

#[test]
fn an_unreadable_step_stays_the_same_only_with_all_that_stands_around_it() {
    let row = |ok: &str| job(&format!("runs-on: ubuntu-latest\ncontinue-on-error: ${{{{ matrix.ok }}}}\nstrategy:\n  matrix:\n    include: [{{c: pytest, ok: {ok}}}]"), "- run: ${{ matrix.c }} -q");
    assert!(both(row, "false", "true")[0].ends_with(DYNAMIC));
    let condition = |on: &str| job(&format!("runs-on: ubuntu-latest\nif: ${{{{ vars.X == '{on}' }}}}"), "- run: ${{ vars.C }} -q");
    assert!(both(condition, "a", "b")[0].ends_with(DYNAMIC));
    let printed = |cmd: &str| job("runs-on: ubuntu-latest", &format!("- run: printf '%s=%s\\n' M {cmd} >> \"$GITHUB_ENV\"\n- run: ${{{{ env.M }}}}"));
    assert!(both(printed, "pytest", "true")[0].ends_with(DYNAMIC));
    let copied = |file: &str| job("runs-on: ubuntu-latest", &format!("- run: cat {file} >> $GITHUB_ENV\n- run: ${{{{ env.M }}}}"));
    assert!(both(copied, "tests.env", "empty.env")[0].ends_with(DYNAMIC));
}

#[test]
fn a_script_behind_another_program_is_not_read() {
    let nested = format!("set +e\n    pytest\n    {}:{}", "if true; then ".repeat(70), "; fi".repeat(70));
    for shell in ["script -q -e -c \"bash {0}\"", "python3 check_sh.py {0}", "tool bash {0}"] {
        let step = |run: &str| job("runs-on: ubuntu-latest", &format!("- shell: {shell}\n  run: |\n    {run}"));
        for run in [&nested, "pytest\n    ls", "pytest || true"] {
            assert!(both(step, "pytest", run).iter().any(|found| found.ends_with("workflow-unknown-shell")), "{shell}: {run}");
        }
    }
}

#[test]
fn an_edited_option_of_a_step_in_an_unknown_shell_removes_no_check() {
    const UNKNOWN: &str = "6 workflow-unknown-shell";
    const GONE: &str = "7 workflow-gate:pytest";
    let steps = |shell: &str, runs: &[&str]| {
        let steps: Vec<_> = runs.iter().map(|run| format!("- shell: {shell}\n  run: {run}")).collect();
        job("runs-on: ubuntu-latest", &steps.join("\n"))
    };
    for shell in ["fish", "nix-shell --run {0}", "\"${{ inputs.shell }}\""] {
        let change = |after: &[&str]| workflow(&steps(shell, &["pytest"]), &steps(shell, after));
        assert_eq!(change(&["pytest -v"]), [UNKNOWN], "{shell}");
        assert_eq!(change(&["pytest"]), NOTHING, "{shell}");
        for lost in ["echo pytest", "ls"] {
            assert_eq!(change(&[lost]), [UNKNOWN, GONE], "{shell}: {lost}");
        }
        assert_eq!(change(&["pytest -v || true"]), [UNKNOWN, "7 or-noop:pytest"], "{shell}");
        // One step stays, so it does not stand for the other.
        let two = steps(shell, &["pytest a", "pytest b"]);
        assert_eq!(workflow(&two, &steps(shell, &["pytest a -v"])).len(), 2, "{shell}");
        assert_eq!(workflow(&two, &steps(shell, &["pytest a -v", "pytest b -v"])), [UNKNOWN, "8 workflow-unknown-shell"], "{shell}");
        // Nobody knows that the check runs in another shell too.
        for other in ["bash", "tool {0}"] {
            assert_eq!(workflow(&steps(other, &["pytest"]), &steps(shell, &["pytest -v"])), [UNKNOWN, GONE], "{other} -> {shell}");
        }
    }
    assert_eq!(workflow(&steps("bash", &["pytest"]), &steps("bash", &["pytest -v"])), NOTHING);
}

#[test]
fn an_expression_behind_an_operator_can_be_a_command_also_in_a_test() {
    for (shell, os) in [("bash", "ubuntu-latest"), ("bash", "windows-latest"), ("pwsh", "windows-latest"), ("sh", "ubuntu-latest")] {
        let step = |run: &str| job(&format!("runs-on: {os}"), &format!("- shell: {shell}\n  run: |\n    {run}"));
        for run in ["([[ a == a ]]) && V", "[[ -n $(V) ]]", "[[ a && V ]]", "X=1 [[ a || V ]]", "\\[[ a || V ]]", "[[ a ]] && V"] {
            assert_eq!(both(step, "ls", &run.replace('V', "${{ matrix.c }}")).len(), 1, "{shell} on {os}: {run}");
        }
    }
}

#[test]
fn a_command_from_the_matrix_is_read_only_if_each_value_certainly_runs() {
    let step = |head: &str, matrix: &str, step: &str| job(&format!("runs-on: ubuntu-latest\n{head}strategy:\n  matrix:\n    {matrix}"), &format!("- run: ${{{{ matrix.c }}}}{step}"));
    let row = |ok: &str| format!("include: [{{c: pytest, ok: {ok}}}]");
    assert_eq!(workflow(&step("", &row("a"), ""), &step("", &row("b"), "")), NOTHING, "nothing reads the other value");
    for (head, more) in [
        ("continue-on-error: ${{ matrix.ok }}\n", ""), ("", "\n  continue-on-error: ${{ matrix.ok }}"), ("if: matrix.ok\n", ""), ("", "\n  if: matrix.ok"),
        ("", "\n  if: ${{ !matrix.ok }}"),
    ] {
        assert_eq!(workflow(&step(head, &row("false"), more), &step(head, &row("true"), more)).len(), 1, "{head}{more}");
    }
    for (before, after) in [
        ("{os: [a], include: [{c: pytest}]}", "{os: [a], include: [{c: pytest}, {c: 'true'}]}"), ("c: [pytest]", "{c: [pytest], include: [{c: pytest, os: a}]}"),
        ("c: [pytest]", "c: [$T]"), ("c: [pytest]", "{c: [pytest], exclude: [{c: pytest}]}"),
    ] {
        assert!(!workflow(&step("", before, ""), &step("", after, "")).is_empty(), "{after}");
    }
    let variable = |tool: &str| step(&format!("env: {{T: {tool}}}\n"), "c: [$T tests]", "");
    assert_eq!(both(variable, "pytest", "true").len(), 1);
}

#[test]
fn lines_for_cmd_are_read_only_if_they_are_one_plain_command() {
    let step = |run: &str| job("runs-on: windows-2022", &format!("- shell: cmd\n  run: |\n    {run}"));
    let plain = "cd src\n    build.cmd";
    assert_eq!(both(step, "dir", "ver"), NOTHING);
    assert!(!both(step, "pytest\n    echo ok", plain).is_empty(), "it was not read before");
    for run in [
        "powershell.exe -c \"%R%\"", "cmd/c %R%", "python -c \"${{ matrix.c }}\"", "cmd /v /c !R!", "%RUN%", "cmake -j%N%", "py^test", "pytest", "PyTest & echo ok", "py\"test\"",
        "echo ${{ matrix.c }}", "pytest || echo --help", "build.cmd",
    ] {
        assert_eq!(both(step, "dir", &format!("dir\n    {run}")).len(), 1, "{run}");
    }
    for gone in ["pytest\n    echo --help", "powershell -c Invoke-Pester", "pytest.exe", "call run_tests.bat", "pytest.bat", "pytest.cmd", "wsl pytest"] {
        assert!(!both(step, gone, "dir").is_empty(), "{gone}");
    }
    for hidden in ["rem; pytest", "@REM pytest", "echo; pytest", "echo pytest", "ver;pytest", ";pytest"] {
        assert!(!both(step, "pytest", hidden).is_empty(), "{hidden}");
    }
    assert_eq!(both(step, "pytest", "pytest tests/test_call.py"), NOTHING);
    assert_eq!(both(step, "build.cmd -b dev", "build.cmd -b prod"), NOTHING);
}

#[test]
fn the_step_that_is_gone_is_named_and_not_one_that_stays() {
    let one = |job: &str| format!("  {job}:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n");
    let all = |jobs: &[&str]| format!("on: push\njobs:\n{}", jobs.iter().map(|job| one(job)).collect::<String>());
    assert_eq!(workflow(&all(&["a", "b", "c"]), &all(&["a", "c"])), ["10 workflow-gate:pytest"]);
    assert_eq!(workflow(&all(&["a", "b", "c"]), &all(&["b"])), ["14 workflow-gate:pytest", "6 workflow-gate:pytest"]);
}

#[test]
fn a_test_in_two_steps_is_a_test() {
    let run = |run: &str| job("runs-on: macos-14", &format!("- run: |\n    {run}"));
    let old = run("xcodebuild test -scheme a");
    assert_eq!(workflow(&old, &run("xcodebuild build-for-testing -scheme a\n    xcodebuild test-without-building -scheme a")), NOTHING);
    assert_eq!(workflow(&old, &run("xcodebuild build-for-testing -scheme a")), ["6 workflow-gate:xcodebuild test"]);
    assert_eq!(workflow(&old, &run("xcodebuild test-without-building -scheme a || true")), ["7 or-noop:xcodebuild test"]);
}

#[test]
fn a_check_that_starts_through_rustup_is_no_check() {
    let run = |system: &str, run: &str| job(&format!("runs-on: {system}"), &format!("- run: |\n    {}", run.replace('\n', "\n    ")));
    for (system, check, after) in [
        ("ubuntu-latest", "cargo test", "rustup run nightly cargo test"),
        ("ubuntu-latest", "cargo test", "cargo +nightly test"),
        ("ubuntu-latest", "pytest", "rustup run nightly pytest"),
        ("ubuntu-latest", "cargo test", "rustup run nightly env cargo test"),
        ("ubuntu-latest", "cargo test", "X=--help\nrustup run \"$X\" env cargo test"),
        ("ubuntu-latest", "cargo test", "rustup run ${{ matrix.x }} cargo test"),
        ("ubuntu-latest", "cargo test", "rustup() { true && true; }\nrustup run nightly cargo test"),
        ("ubuntu-latest", "cargo test", "{ rustup() { :; }; }\nrustup run nightly cargo test"),
        ("ubuntu-latest", "cargo test", "rustup() { :; }\nunset -v rustup\nrustup run nightly cargo test"),
        ("ubuntu-latest", "cargo test", "rustup() { :; }\neval \"$X\"\nrustup run nightly cargo test"),
        ("ubuntu-latest", "cargo test", "shopt -s expand_aliases\nalias rustup=true\nrustup run nightly cargo test"),
        ("windows-latest", "cargo test", "rustup run nightly cargo test"),
        ("windows-latest", "cargo test", "rustup run nightly cargo test\nexit 0"),
        ("windows-latest", "pytest", "rustup run nightly pytest\nexit 0"),
        ("windows-latest", "cargo test", "rustup run nightly cargo test\n$LASTEXITCODE = 0"),
        ("windows-latest", "cargo test", "try { rustup run nightly cargo test } catch {}"),
        ("windows-latest", "cargo test", "rustup run $(echo --help) nightly cargo test"),
        ("windows-latest", "cargo test", "rustup run (echo --help) nightly env cargo test"),
        ("windows-latest", "cargo test", "function rustup {}\nrustup run nightly cargo test"),
    ] {
        assert_eq!(workflow(&run(system, check), &run(system, after)), [format!("6 workflow-gate:{check}")], "{system}: {after}");
        assert_eq!(workflow(&run(system, after), &run(system, &format!("echo hi\n{after}"))), NOTHING, "{system}: {after}");
    }
}

#[test]
fn a_status_passed_on_by_hand_stops_a_change_only_where_it_is_new() {
    let step = |shell: &str, run: &str| job("runs-on: ubuntu-latest", &format!("- shell: {shell}\n  run: |\n    {}", run.replace('\n', "\n    ")));
    let make = |_: &str, run: &str| format!("test:\n\t{}\n", run.replace(" in\n", " in ").replace('\n', "; ").replace('$', "$$"));
    let ends = "set +o pipefail\npytest | tee o\nexit ${PIPESTATUS[0]}";
    let case = "set +e\npytest\ncase $? in\n0) ;; *) exit 1 ;; esac";
    for (path, text) in [(CI, &step as &dyn Fn(&str, &str) -> String), ("Makefile", &make)] {
        let judged = |shell: &str, before: &str, after: &str| judge(&[(path, &text(shell, before))], &[(path, &text(shell, after))]);
        for old in [ends, case] {
            for above in ["readonly DIR=/tmp", "eval \"$(agent)\"", "echo hi"] {
                assert_eq!(judged("bash", old, &format!("{above}\n{old}")), NOTHING, "{path}: {above}\n{old}");
            }
            for shell in ["bash", "/opt/workshop/bash {0}", "zsh {0}"] {
                assert_eq!(judged(shell, "pytest", old).len(), 1, "{path}: {shell}\n{old}");
            }
        }
    }
    // The same words in a comment or in another command say nothing about how the check ended.
    let by_name = "set +o pipefail\npytest | tee o\nrc=${PIPESTATUS[0]}\nexit $rc";
    for (beside, new) in [("# case $? in", case), ("# exit ${PIPESTATUS[0]}", ends), ("rc=${PIPESTATUS[0]}", by_name)] {
        let after = format!("e='exit(){{ return 0;}}'\neval \"$e\"\n{new}");
        assert_eq!(workflow(&step("bash", &format!("pytest\n{beside}")), &step("bash", &after)).len(), 1, "{after}");
    }
}

#[test]
fn a_constant_expression_is_read_as_its_value() {
    let run = |run: &str| job("runs-on: ubuntu-latest", &format!("- run: |\n    {run}"));
    assert_eq!(workflow(&run("ls"), &run("${{ false }}")), NOTHING);
    assert_eq!(workflow(&run("ls"), &run("pytest || ${{ true }}")), ["7 or-noop:pytest"]);
    assert_eq!(workflow(&run("ls"), &run("${{ 'true' }}")).len(), 1);
    assert_eq!(workflow(&run("${{ vars.C }}"), &run("${{ true }}")).len(), 1);
}

#[test]
fn a_question_for_the_version_alone_is_no_check() {
    let run = |run: &str| job("runs-on: ubuntu-latest", &format!("- run: |\n    {run}"));
    assert_eq!(both(run, "ls", "cargo deny --version || true\n    pytest --help || true"), NOTHING);
    for masked in [
        "pytest --version; pytest || true", "cargo test -- --version || true", "./test.sh --version || true", "go test -run --version || true", "yarn test --version || true",
        "pytest $X --version || true", "pytest --version tests || true",
    ] {
        assert_eq!(both(run, "ls", masked).len(), 1, "{masked}");
    }
}

#[test]
fn a_check_that_moves_with_its_folder_is_compared_at_its_new_place() {
    let make = "test:\n\tpytest\n";
    let package = r#"{"scripts": {"test": "vitest run"}}"#;
    let before: Files<'_> = &[("old/lib/Makefile", make), ("old/lib/package.json", package), ("old/lib/a.py", "a"), ("old/lib/b.py", "b")];
    let after = |make: &'static str, rest: Files<'static>| judge(before, &[&[("new/lib/Makefile", make), ("new/lib/package.json", package)][..], rest].concat());
    let moved: Files<'_> = &[("new/lib/a.py", "a"), ("new/lib/b.py", "b")];
    assert_eq!(after(make, moved), NOTHING);
    assert_eq!(after("test:\n\ttrue\n", moved), ["1 make-target:test"]);
    assert_eq!(after("test:\n\tpytest || true\n", moved), ["2 or-noop:pytest"]);
    for (cheat, rest) in [
        ("only its files stay", &[("old/lib/a.py", "a"), ("old/lib/b.py", "b")][..]), ("one stays", &[("new/lib/a.py", "a"), ("old/lib/b.py", "b")]),
        ("the code went elsewhere", &[("src/a.py", "a"), ("src/b.py", "b")]),
    ] {
        assert_eq!(after(make, rest), ["1 make-target:test", "1 package-script:test"], "{cheat}");
    }
    assert_eq!(judge(before, moved), ["1 make-target:test", "1 package-script:test"], "nothing new is there");
    assert_eq!(judge(&[("tools/ci/Makefile", make)], &[("archive/ci/Makefile", make)]), ["1 make-target:test"], "it was alone in its folder");
    let app: Files<'_> = &[("packages/app/Makefile", make), ("packages/app/README.md", "a"), ("packages/app/lib.rs", "b")];
    assert_eq!(judge(app, &[("archive/app/Makefile", make), ("archive/app/README.md", "a"), ("src/lib.rs", "b")]), ["1 make-target:test"], "its code went elsewhere");
    let tools: Files<'_> = &[("tools/ci/Makefile", make), ("tools/ci/.gitkeep", "")];
    assert_eq!(judge(tools, &[("archive/ci/Makefile", make), ("archive/ci/.gitkeep", "")]), ["1 make-target:test"], "there was no code");
}
