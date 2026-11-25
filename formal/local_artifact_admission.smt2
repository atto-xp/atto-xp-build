; AttoXP local artifact SHA-256 admission, abstract independent reference.
; Real verifyLocalArtifact and source-mutant tests must also run.
; No cryptographic origin, atomic hostile-directory traversal, signing or guest claim.
(set-logic QF_LIA)
(declare-fun pathCanonical () Bool)
(declare-fun pathInsideRoot () Bool)
(declare-fun hasSymlinkComponent () Bool)
(declare-fun regularFile () Bool)
(declare-fun digestMatches () Bool)
(declare-fun bytesRead () Int)
(declare-fun authenticatedOrigin () Bool)
(assert (>= bytesRead 0))
(define-fun boundedSize () Bool
 (and (> bytesRead 0) (<= bytesRead 20971520)))
(define-fun locallyAdmitted () Bool
 (and pathCanonical pathInsideRoot (not hasSymlinkComponent)
      regularFile digestMatches boundedSize))
(define-fun originQualified () Bool
 (and locallyAdmitted authenticatedOrigin))

; No local-byte success if SHA-256 mismatches.
(push 1)
(assert (not digestMatches))
(assert locallyAdmitted)
(check-sat)
(pop 1)
; Symlink components must never be admitted.
(push 1)
(assert hasSymlinkComponent)
(assert locallyAdmitted)
(check-sat)
(pop 1)
; A traversal or root escape cannot be admitted.
(push 1)
(assert (or (not pathCanonical) (not pathInsideRoot)))
(assert locallyAdmitted)
(check-sat)
(pop 1)
; Zero-byte artifact and oversized artifact must be rejected.
(push 1)
(assert (= bytesRead 0))
(assert locallyAdmitted)
(check-sat)
(pop 1)
(push 1)
(assert (> bytesRead 20971520))
(assert locallyAdmitted)
(check-sat)
(pop 1)
; Unauthenticated local bytes do not qualify their origin.
(push 1)
(assert (not authenticatedOrigin))
(assert originQualified)
(check-sat)
(pop 1)

; Positive locally admitted bytes, intentionally not source-provenanced.
(push 1)
(assert pathCanonical)
(assert pathInsideRoot)
(assert (not hasSymlinkComponent))
(assert regularFile)
(assert digestMatches)
(assert (= bytesRead 128))
(assert (not authenticatedOrigin))
(assert locallyAdmitted)
(assert (not originQualified))
(check-sat)
(pop 1)
; Mutant omitting digest comparison can admit corrupted local bytes.
(define-fun brokenDigestGuard () Bool
 (and pathCanonical pathInsideRoot (not hasSymlinkComponent)
      regularFile boundedSize))
(push 1)
(assert pathCanonical)
(assert pathInsideRoot)
(assert (not hasSymlinkComponent))
(assert regularFile)
(assert (= bytesRead 128))
(assert (not digestMatches))
(assert brokenDigestGuard)
(assert (not locallyAdmitted))
(check-sat)
(pop 1)
