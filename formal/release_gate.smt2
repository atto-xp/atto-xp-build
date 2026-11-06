; Bounded Boolean release gate: models src/build_policy.atto semantics, not CI attestation.
(set-logic QF_LIA)
(declare-const target Int)
(declare-const exact_head Bool)
(declare-const pinned_tree Bool)
(declare-const pinned_fixture Bool)
(declare-const compiled_guest Bool)
(declare-const abi_linked Bool)
(declare-const artifact_verified Bool)
(declare-const executed_steps Int)
(declare-const physical_attested Bool)
(declare-const reviewed Bool)
(assert (and (<= 0 target) (<= target 3)))
(assert (and (<= 0 executed_steps) (<= executed_steps 2)))
(define-fun guest_admission () Bool
  (and (or (= target 1) (= target 2)) exact_head pinned_tree
       pinned_fixture compiled_guest abi_linked artifact_verified
       (> executed_steps 0)))
(define-fun hardware_admission () Bool
  (and guest_admission physical_attested reviewed))

; Neither host-only evidence nor a zero-step run can produce a guest release.
(push 1)
(assert guest_admission)
(assert (not compiled_guest))
(check-sat)
(pop 1)
(push 1)
(assert guest_admission)
(assert (= executed_steps 0))
(check-sat)
(pop 1)
; A physical-device claim cannot arise from absent hardware evidence.
(push 1)
(assert hardware_admission)
(assert (not physical_attested))
(check-sat)
(pop 1)
; No unknown target can pass guest admission.
(push 1)
(assert guest_admission)
(assert (= target 3))
(check-sat)
(pop 1)
; Bad model ignoring the compiler-produced evidence has a witness.
(define-fun mutant_guest_admission () Bool
  (and (or (= target 1) (= target 2)) exact_head pinned_tree
       pinned_fixture abi_linked artifact_verified (> executed_steps 0)))
(push 1)
(assert mutant_guest_admission)
(assert (not compiled_guest))
(check-sat)
(pop 1)
