//! Static `--facts` closed-world effect, acyclic call-graph, stack ceiling, indirect-dispatch,
//! and `-O0` vs `-O3` security-barrier preservation certifier for [`CaissonFactsReportV1`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::error::ProtocolError;
use crate::guard::{
    CaissonFactsReportV1, CAISSON_FACTS_REPORT_SCHEMA_V1, MAX_FNPTR_TABLE_SIZE,
    MAX_STACK_FRAME_BYTES,
};
use crate::sarif::{
    SarifLevel, SarifLog, SarifResult, RULE_CAISSON_FACTS_001, RULE_CAISSON_FACTS_002,
    RULE_CAISSON_FACTS_003, RULE_CAISSON_FACTS_004, RULE_CAISSON_FACTS_005, RULE_CAISSON_FACTS_006,
};

/// Certifies a closed-world `-O3` [`CaissonFactsReportV1`] (and optional `-O0` baseline report)
/// against all six CAISSON static effect and complexity invariants:
///
/// 1. Every reachable function has `syscall.is_none()` (`CAISSON-FACTS-001`).
/// 2. Every reachable function has `allocates.is_none()` (`CAISSON-FACTS-002`).
/// 3. Every reachable function has `may_throw.is_none()` (`CAISSON-FACTS-003`).
/// 4. Kahn's topological sort over `calls` proves an acyclic call graph with zero recursion
///    (`CAISSON-FACTS-004`).
/// 5. Longest-path cumulative stack frame bytes across the call DAG is `<= 16_384` and
///    `fnptr_table.len() <= 16` (`CAISSON-FACTS-005`).
/// 6. Every `is_barrier == true` function present in `-O0` remains present in `-O3` with
///    `ir_after > 0 || inlined`, and no `-O3` barrier has been dead-code eliminated
///    (`CAISSON-FACTS-006`).
#[must_use]
pub fn certify_facts_report(
    o3_facts: &CaissonFactsReportV1,
    o0_facts: Option<&CaissonFactsReportV1>,
) -> CaissonFactsReportV1 {
    let mut violations = Vec::new();

    if o3_facts.schema != CAISSON_FACTS_REPORT_SCHEMA_V1 {
        violations.push(format!(
            "schema mismatch: expected `{CAISSON_FACTS_REPORT_SCHEMA_V1}`, got `{}`",
            o3_facts.schema
        ));
    }

    if o3_facts.functions.is_empty() {
        violations.push("facts report contains zero functions".to_owned());
    }

    let mut fn_index: BTreeMap<&str, usize> = BTreeMap::new();
    for (idx, func) in o3_facts.functions.iter().enumerate() {
        if func.name.trim().is_empty() {
            violations.push(format!("function at index {idx} has an empty symbol name"));
        } else if fn_index.insert(func.name.as_str(), idx).is_some() {
            violations.push(format!(
                "duplicate function symbol `{}` in closed-world facts report",
                func.name
            ));
        }
    }

    let mut zero_syscalls = true;
    let mut zero_allocations = true;
    let mut zero_exceptions = true;

    for func in &o3_facts.functions {
        if let Some(ref sc) = func.syscall {
            zero_syscalls = false;
            violations.push(format!(
                "[{RULE_CAISSON_FACTS_001}] function `{}` performs forbidden syscall `{sc}`",
                func.name
            ));
        }
        if let Some(ref alloc) = func.allocates {
            zero_allocations = false;
            violations.push(format!(
                "[{RULE_CAISSON_FACTS_002}] function `{}` performs forbidden heap allocation `{alloc}`",
                func.name
            ));
        }
        if let Some(ref exc) = func.may_throw {
            zero_exceptions = false;
            violations.push(format!(
                "[{RULE_CAISSON_FACTS_003}] function `{}` may throw exception `{exc}`",
                func.name
            ));
        }
    }

    let fnptr_bounded = o3_facts.fnptr_table.len() <= MAX_FNPTR_TABLE_SIZE as usize;
    if !fnptr_bounded {
        violations.push(format!(
            "[{RULE_CAISSON_FACTS_005}] fnptr_table size {} exceeds hard ceiling {MAX_FNPTR_TABLE_SIZE}",
            o3_facts.fnptr_table.len()
        ));
    }

    let n = o3_facts.functions.len();
    let mut adj: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
    let mut in_degree: Vec<usize> = vec![0; n];

    for (u, func) in o3_facts.functions.iter().enumerate() {
        for callee in &func.calls {
            if let Some(&v) = fn_index.get(callee.as_str()) {
                if adj[u].insert(v) {
                    in_degree[v] = in_degree[v].saturating_add(1);
                }
            }
        }
    }

    let mut queue: VecDeque<usize> = VecDeque::new();
    for (u, &deg) in in_degree.iter().enumerate() {
        if deg == 0 {
            queue.push_back(u);
        }
    }

    let mut topo_order: Vec<usize> = Vec::with_capacity(n);
    while let Some(u) = queue.pop_front() {
        topo_order.push(u);
        for &v in &adj[u] {
            in_degree[v] = in_degree[v].saturating_sub(1);
            if in_degree[v] == 0 {
                queue.push_back(v);
            }
        }
    }

    let acyclic_call_graph = topo_order.len() == n;
    let max_call_stack_bytes = if acyclic_call_graph {
        let mut dp: Vec<u64> = o3_facts
            .functions
            .iter()
            .map(|f| u64::from(f.frame_bytes))
            .collect();
        for &u in &topo_order {
            let base = dp[u];
            for &v in &adj[u] {
                let candidate = base.saturating_add(u64::from(o3_facts.functions[v].frame_bytes));
                if candidate > dp[v] {
                    dp[v] = candidate;
                }
            }
        }
        let max_stack = dp.into_iter().max().unwrap_or(0);
        let clamped = u32::try_from(max_stack).unwrap_or(u32::MAX);
        if clamped > MAX_STACK_FRAME_BYTES {
            violations.push(format!(
                "[{RULE_CAISSON_FACTS_005}] longest-path cumulative stack frame size {clamped} bytes exceeds hard ceiling {MAX_STACK_FRAME_BYTES} bytes"
            ));
        }
        clamped
    } else {
        let mut cycle_fns: Vec<&str> = in_degree
            .iter()
            .enumerate()
            .filter_map(|(idx, &deg)| {
                if deg > 0 {
                    Some(o3_facts.functions[idx].name.as_str())
                } else {
                    None
                }
            })
            .collect();
        cycle_fns.sort_unstable();
        violations.push(format!(
            "[{RULE_CAISSON_FACTS_004}] call-graph cycle or recursion detected involving: {}",
            cycle_fns.join(", ")
        ));
        u32::MAX
    };

    let mut barriers_preserved_o0_o3 = true;

    for func in &o3_facts.functions {
        if func.is_barrier && func.ir_after == 0 && !func.inlined {
            barriers_preserved_o0_o3 = false;
            violations.push(format!(
                "[{RULE_CAISSON_FACTS_006}] barrier `{}` was eliminated in -O3 (ir_after=0, inlined=false)",
                func.name
            ));
        }
    }

    if let Some(o0) = o0_facts {
        if o0.schema != CAISSON_FACTS_REPORT_SCHEMA_V1 {
            barriers_preserved_o0_o3 = false;
            violations.push(format!(
                "[{RULE_CAISSON_FACTS_006}] -O0 facts schema mismatch: expected `{CAISSON_FACTS_REPORT_SCHEMA_V1}`, got `{}`",
                o0.schema
            ));
        }
        for f0 in &o0.functions {
            if !f0.is_barrier {
                continue;
            }
            match fn_index.get(f0.name.as_str()) {
                None => {
                    barriers_preserved_o0_o3 = false;
                    violations.push(format!(
                        "[{RULE_CAISSON_FACTS_006}] barrier `{}` present at -O0 is missing from -O3 facts",
                        f0.name
                    ));
                }
                Some(&idx) => {
                    let f3 = &o3_facts.functions[idx];
                    if f3.ir_after == 0 && !f3.inlined {
                        barriers_preserved_o0_o3 = false;
                        // Avoid duplicating if the -O3 function already had `is_barrier == true`.
                        if !f3.is_barrier {
                            violations.push(format!(
                                "[{RULE_CAISSON_FACTS_006}] barrier `{}` present at -O0 was eliminated at -O3 (ir_after=0, inlined=false)",
                                f0.name
                            ));
                        }
                    }
                }
            }
        }
    }

    let certified = violations.is_empty()
        && zero_syscalls
        && zero_allocations
        && zero_exceptions
        && acyclic_call_graph
        && max_call_stack_bytes <= MAX_STACK_FRAME_BYTES
        && fnptr_bounded
        && barriers_preserved_o0_o3;

    CaissonFactsReportV1 {
        schema: o3_facts.schema.clone(),
        ftlc_facts: o3_facts.ftlc_facts,
        opt: o3_facts.opt,
        functions: o3_facts.functions.clone(),
        fnptr_table: o3_facts.fnptr_table.clone(),
        zero_syscalls,
        zero_allocations,
        zero_exceptions,
        acyclic_call_graph,
        max_call_stack_bytes,
        barriers_preserved_o0_o3,
        certified,
        violations,
    }
}

/// Certifies a `--facts` report and returns `Err(ProtocolError::InvalidContract)` if any static
/// invariant failed.
pub fn require_certified_facts(
    o3_facts: &CaissonFactsReportV1,
    o0_facts: Option<&CaissonFactsReportV1>,
) -> Result<CaissonFactsReportV1, ProtocolError> {
    let report = certify_facts_report(o3_facts, o0_facts);
    if report.certified {
        Ok(report)
    } else {
        Err(ProtocolError::InvalidContract(format!(
            "facts certification failed ({} violation(s)): {}",
            report.violations.len(),
            report.violations.join("; ")
        )))
    }
}

/// Maps any recorded violations on a [`CaissonFactsReportV1`] into a canonical OASIS SARIF 2.1.0
/// diagnostic log with deterministic BLAKE3 fingerprints.
#[must_use]
pub fn facts_violations_to_sarif(
    report: &CaissonFactsReportV1,
    artifact_uri: &str,
    tool_version: &str,
) -> SarifLog {
    let results = report
        .violations
        .iter()
        .map(|msg| {
            let rule_id = extract_facts_rule_id(msg);
            SarifResult::new_with_fingerprint(
                rule_id,
                SarifLevel::Error,
                msg.clone(),
                artifact_uri,
                Some(1),
                None,
            )
        })
        .collect();
    SarifLog::with_canonical_rules(tool_version, results)
}

fn extract_facts_rule_id(msg: &str) -> &'static str {
    for rule_id in [
        RULE_CAISSON_FACTS_001,
        RULE_CAISSON_FACTS_002,
        RULE_CAISSON_FACTS_003,
        RULE_CAISSON_FACTS_004,
        RULE_CAISSON_FACTS_005,
        RULE_CAISSON_FACTS_006,
    ] {
        if msg.contains(rule_id) {
            return rule_id;
        }
    }
    RULE_CAISSON_FACTS_005
}
