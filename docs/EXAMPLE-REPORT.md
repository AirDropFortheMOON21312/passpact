# Historical synthetic predecessor report

This genuine output predates the PassPact naming change; hashes and original output are kept intact. It is not evidence for the renamed release candidate. See the executable examples for current results.

# SeedGate verification

**Overall:** PASS
**Provenance:** PINNED
**Live build recheck:** not performed
**Manifest SHA-256:** bf81fe9d9d400d65e9411999314e0c0a75542180b46cb7823c505dca842def73
**Expected jobs:** 2
**Counts:** PASS 2, FAIL 0, PENDING 0

## Build
- Build ID: build-A1
- Context SHA-256: 1ab3ca2ef4b14e7af36d29a63f198667bb986b350a08f807e1c29b97c4db437f
- Provenance "fixture.py": ef44841b97c8a8b0bc8b4db754b6f24617ad292c153a8b4cd717686cfc8beabb

## Git target
- base_sha: none, policy is not anchored
- dirty: False
- head_sha: b166911730e01254318aef649be7f055316d1af9
- mode: git_clean
- target_provenance_sha256: 1433e7ad86f15611deebd0a0d9a4921c6ee72059e78d2bfe1f5bd01b5e8c565c
- tree_sha: 771c77e9dc458c5f7ff85599bff1441fbac8512e

| Job | Seed | Latest status | Attempts |
|---|---:|---|---:|
| stable | 1729 | PASS | 1 |
| retry | 1729 | PASS | 2 |

## stable (seed 1729)
Declared bounds: {"passed": {"min": 10}}
- Executable "python.exe": 5988c9b9e055a9036d449c184bf5d78647b43148f94c912914d36a6efba4af1d
- Attempt 1: PASS - evidence: attempts/stable/000001
  - Metrics: {"passed": 10}
  - Reasons: none
  - stdout.log: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
  - stderr.log: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
  - result.json: c805538d2e11df5a676a57f855ed9223c233fc9cb0a9af39955c8745f898ae51

## retry (seed 1729)
Declared bounds: {"passed": {"min": 10}}
- Executable "python.exe": 5988c9b9e055a9036d449c184bf5d78647b43148f94c912914d36a6efba4af1d
- Attempt 1: FAIL - evidence: attempts/retry/000001
  - Metrics: {"passed": 2}
  - Reasons: passed: 2 below min 10
  - stdout.log: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
  - stderr.log: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
  - result.json: 1523d48113f7f831a12aef27a1f5f5c30c5492b3b1155e45f3307286b6b077d0
- Attempt 2: PASS - evidence: attempts/retry/000002
  - Metrics: {"passed": 10}
  - Reasons: none
  - stdout.log: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
  - stderr.log: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
  - result.json: 2a0872eb6e3747253bf219a3a41c16c30e835e946185e2ac2e0f27c7e22e64ac
