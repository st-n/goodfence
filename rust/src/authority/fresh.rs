#![forbid(unsafe_code)]
//! The baseline of a new policy. Nothing else knows what `goodfence init` records, so the record can change here alone.

use super::{
    bootstrap::{expected_cycles, expected_suppressions},
    policy::{Baseline, Config, Cycle, Limits, Scan, TAG, TestFloor},
    rekey::render,
    test_integrity::measure_package_test_counts,
};

/// Exactly what `bootstrap::evaluate` accepts for a first policy on the code of `scan`.
pub(crate) fn baseline(config: &Config, scan: &Scan) -> Vec<u8> {
    let size = &config.size;
    render(
        [size.warn_lines, size.fail_lines],
        &Baseline {
            schema: 1,
            detector: TAG.into(),
            limits: Limits { warn_lines: Some(size.warn_lines), hard_fail_lines: Some(size.fail_lines) },
            clone_family: scan.families.clone(),
            cycles: expected_cycles(scan)
                .into_iter()
                .map(|(pkg, (modules, in_cycle, acyclic, cyclic))| (pkg, Cycle { modules, in_cycle, acyclic, cyclic }))
                .collect(),
            suppressions: expected_suppressions(scan),
            tests: measure_package_test_counts(scan)
                .into_iter()
                .map(|(pkg, (active_tests, assert_calls))| (pkg, TestFloor { active_tests, assert_calls }))
                .collect(),
            layer_edge: vec![],
        },
    )
}
