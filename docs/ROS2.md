# Adopt Goodfence in a ROS 2 workspace

Use the Git root above `src/` as the policy root. The examples assume ament CMake packages with exported include directories, Python policy code and a `robot_msgs` interface package. Replace the example paths with checked paths from your workspace. C++ include rules (`[layers.cpp]`) and `cpp-import` require the Python CLI; `goodfence.exe` exits `2` on policies containing `[layers.cpp]`.

## Export and inspect commands

In a trusted build environment with the workspace dependencies available, generate per-package compilation databases.

```sh gf:norun=needs-build-tools
colcon build --cmake-args -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
goodfence cpp-import --colcon build
```

The importer looks one package deep at `build/*/compile_commands.json`. It only reads the databases. Inspect stderr for uncovered translation units, multiple search orders, host SDK omissions and rows needing manual review. Empty discovery and incomplete coverage block installation. Unsupported commands and response files need a new export or manual review.

For databases produced in a different checkout, bind its absolute source prefix to the local repository root. Keep the same mapping in verification.

```sh gf:norun=needs-build-tools
goodfence cpp-import --colcon build --map-prefix /builder/robot_ws=.
```

Check ament exports against actual includes. For `#include <control/loop.hpp>` with a checked file at `src/control/include/control/loop.hpp`, the root is `src/control/include`. Preserve the order used by each package. Ignored `build/`, `install/` and host-only directories cannot supply repository roots. If commands point at a staged install tree, obtain a reviewed source-tree export with the correct layout. Do not silently drop an earlier search directory. Check Python package roots and imports independently, including what the installed package exposes.

## Establish the boundaries

The example is a complete starting config for `.goodfence/config.toml`. Replace the illustrative search table with the complete successful importer output. For a fresh database-managed setup, start with empty flat roots unless you have reviewed a fallback for unprofiled sources. Keep explicit rules and review any existing policy before editing it.

```toml
schema = 1
mode = "team"
target = "origin/main"
languages = ["cpp", "python"]
protected_globs = ["src/**/config/safety_limits.yaml", "src/**/calibration/**", ".github/workflows/*.yml"]

[layers.cpp]
include_roots = ["src/control/include", "src/policy/include"]
generated_headers = ["robot_msgs/msg/command.hpp"]

[[layers.cpp.search]]
id = "control"
from = ["src/control/**"]
include_roots = ["src/control/include", "src/policy/include"]

[[layers.forbid]]
id = "rt-isolation"
langs = ["cpp"]
from = ["src/control/src/rt/**"]
to = ["src/ui/**", "src/simulation/**", "src/perception/**"]
reason = "Keep real-time control independent of non-real-time stacks."

[[layers.forbid]]
id = "no-sim-cheat"
langs = ["cpp", "python"]
from = ["src/policy/**"]
to = ["src/simulation/**", "src/ground_truth/**"]
reason = "Keep deployable policies independent of simulator state."
```

- Confirm the `*_msgs` packages really generate each missing header. Use an exact literal such as `robot_msgs/msg/command.hpp` in `generated_headers`. Wildcards are invalid. A tracked match anywhere vetoes the generated fallback. Review concrete owners, ambiguous includes and external dependencies before accepting debt.
- Check that control sources cannot reach UI, simulation or perception directly and that deployable C++ and Python policy code cannot read simulator state directly. Exercise each rule with a known forbidden import and remove the test change. These checks cover direct source dependencies. They cannot validate timing or runtime behavior.
- Review safety limits, calibration data and workflow edits separately with owners. The protected globs bring those files under policy review. Adjust the patterns to actual filenames and extensions.

Run `goodfence report --json` and inspect `goodfence report --layer-baseline`. Resolve wrong roots, missing package paths and unexpected generated misses before initializing a new baseline with `goodfence init`. Review and commit policy separately. For an existing pinned C++ policy, the importer can append compatible missing search tables with interactive `--write`. Remove the illustrative profile before adopting managed tables. Review local policy pins separately. Overlapping manual profiles or stale managed entries cause drift.

## Require verification before checking

Regenerate databases for the integrated revision in a trusted build job. Use a clean checkout with the reviewed config committed at HEAD. For a mapped workspace, run both commands in order.

```sh gf:norun=needs-build-tools
set -e
goodfence cpp-import --colcon build --map-prefix /builder/robot_ws=. --verify
goodfence check --ci --target origin/main
```

For a local export use `goodfence cpp-import --colcon build --verify` as the first gate. Omit scopes. Verification is read-only. Exit 1 means drift or incomplete coverage. Exit 2 means malformed input, unsafe access or another operational error. Stop on either, review differences and regenerate the proposal. A stale database cannot reveal build-only changes. Normal checks use committed policy and need no build directory.
