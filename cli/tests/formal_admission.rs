// Independent bounded boolean admission model for AttoXP build policy.
// Not compiler-backed .atto execution, signed release verification or CI attestation.
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Evidence {
    exact_head: bool,
    pinned_tree: bool,
    pinned_fixture: bool,
    compiler_produced: bool,
    abi_linked: bool,
    artifact_verified: bool,
}

fn guest_allowed(target: i32, steps: i32, e: Evidence) -> bool {
    (target == 1 || target == 2)
        && steps > 0
        && e.exact_head
        && e.pinned_tree
        && e.pinned_fixture
        && e.compiler_produced
        && e.abi_linked
        && e.artifact_verified
}

#[test]
fn bounded_release_policy_denies_all_missing_requirements() {
    let mut checked = 0;
    let mut admitted = 0;
    let mut seen = HashSet::new();
    for target in 0..=3 {
        for steps in 0..=2 {
            for bits in 0..64u32 {
                let e = Evidence {
                    exact_head: bits & 1 != 0,
                    pinned_tree: bits & 2 != 0,
                    pinned_fixture: bits & 4 != 0,
                    compiler_produced: bits & 8 != 0,
                    abi_linked: bits & 16 != 0,
                    artifact_verified: bits & 32 != 0,
                };
                let result = guest_allowed(target, steps, e);
                let expected = (target == 1 || target == 2) && steps > 0 && bits == 63;
                assert_eq!(result, expected);
                if result {
                    admitted += 1;
                }
                seen.insert((target, steps, bits));
                checked += 1;
            }
        }
    }
    assert_eq!(checked, 768);
    assert_eq!(seen.len(), 768);
    assert_eq!(admitted, 4);
}

#[test]
fn mutation_control_detects_missing_compiler_provenance() {
    let host_only = Evidence {
        exact_head: true,
        pinned_tree: true,
        pinned_fixture: true,
        compiler_produced: false,
        abi_linked: true,
        artifact_verified: true,
    };
    assert!(!guest_allowed(1, 1, host_only));
    let unsafe_mutant = (1 == 1 || 1 == 2)
        && host_only.exact_head
        && host_only.pinned_tree
        && host_only.pinned_fixture
        && host_only.abi_linked
        && host_only.artifact_verified;
    assert!(unsafe_mutant, "broken gate must admit the forged host-only evidence");
}
