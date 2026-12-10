# Known issues and blockers

## 2026-12-11 status

| ID | State | Note |
|---|---|---|
| ENV-OPENCTI-001 | RESOLVED for ZIP downloads | `scripts/fetch_pinned_sources.sh` restores the pinned commit; tests skip with that hint when absent. |
| ENV-TK-001 | RESOLVED | Intelligence worker loads panel modules without Tk via `headless_tk`; real GUI tests still need Tk + display. |
| TEST-ENV-LEAK-001 | RESOLVED | Tests clear provider credentials (GITHUB_TOKEN etc.) before running. |
| BUNDLE-ZLIB-001 | RESOLVED | Bundle rebuild check compares entries when isolated-mode zlib differs. |
| EMP-WHEEL-001 | OPEN (minor) | Employee recipes are not package data; `doctor` from an installed wheel warns and skips the recipe smoke run. |
| GIT-PUSH-002 | OPEN | This session could not reach the TraceAtlas GitHub repository; changes were delivered as a ZIP. |

## Semantic employee integration — 2026-10-05

Base: `5ad16f01d4e3916dc6f40591c8fcbef2c14c88b8`; branch:
`codex/semantic-employee-integration`. This integration preserves the latest
source portfolio, 26-gate qualification policy, external HMAC anchor option,
entity/lineage/contradiction diagnostics and durable workforce execution.

CODED: captured provider/structured fact recomputation; normalized-record
employee semantic replay; request-level Fabric revocation and kill checks;
evidence-linked knowledge states and human review priorities; bounded console
framing; idempotent evidence import; 112 synthetic investigation contracts.
Durable leases, cumulative reservations, immutable capture recovery and atomic
completion/outbox are preserved, with semantic replay applied to recovery.

Merged registry/test fragments are repaired without weakening source authority.
TESTED locally: Python 388 run / 385 passed / 3 skipped (173.397 seconds);
112/112 contracts, 105 draft replays and seven pre-capture scope rejects;
Node graph/PGlite 26/26, browser flow, compilation and secret scan PASS. Proposed-head CI/CodeQL
remain a separate required gate. See
`docs/program/SESSION_REPORT_2026-10-04.md` and `docs/REPLAY.md`.

No live provider/model request, source promotion, main merge or deployment was
performed. Production-qualified sources: 0. Enterprise score: NOT ESTABLISHED.
Remaining engineering is OPEN: receipt semantics, raw-to-redacted replay,
representative identity/SOCMINT/multilingual coverage, IAM/retention, distributed
quotas and observability. Source rights/entitlements, authorized expert labels,
independent security review and staging access require actual operator inputs.
The unanchored full-local-rewrite weakness remains open; optional file HMAC
anchoring is not an independently operated, rollback-safe anchor.

Historical checkpoints below retain their original scope and limitations.



| ID | State | Impact | Evidence / next action |
|---|---|---|---|
| ENV-OPENCTI-001 | BLOCKED by checkout prerequisite | Three Python tests cannot find the pinned OpenCTI connector source; vendor package count is 72 rather than 308. | `third_party/opencti-connectors` is at a dirty, incomplete commit after the prior interrupted fetch. Restore the exact superproject pin when the Git transport is available, then rerun the suite. Do not include this submodule state in program commits. |
| ENV-PGLITE-001 | RESOLVED for this session | Database migration/RLS gate is locally runnable. | `pnpm install --frozen-lockfile` installed the pinned dependency; PGlite test passed 1/1. Dependencies remain ignored local files. |
| ENV-BROWSER-001 | PARTIAL | Employee workflow harness passed; hosted/visual browser acceptance remains unverified. | `tests/test_employee_ui.cjs` passed. Do not treat this as hosted UX or visual acceptance. |
| ENV-WINLOOPBACK-001 | NONREPRODUCING / monitor | One full-suite run had a loopback-console connection-aborted error. | Isolated console tests and the next complete Python suite passed. Root cause remains unknown; reopen if it recurs. |
| ER-QUALITY-001 | OPEN P0 | Entity candidate ranking and false-merge risk lack representative precision/recall measurements. | Synthetic diagnostic exists: 0.80 precision, 1.00 recall on 24 synthetic pairs; one namesake false-positive candidate. Operational accuracy remains unknown until privacy-reviewed adjudicated data exists. |
| SOURCE-PROD-001 | OPEN P0 | Production-qualified source count is zero. | Current terms, account entitlement, intended-runtime live canary, sustained health and operator ownership evidence are absent. |
| HOSTED-OPS-001 | OPEN P0 | Hosted tenant/worker operation, production isolation, backup/restore and distributed controls are not proven. | Requires operator-controlled staging infrastructure and review. |
| GIT-TRANSPORT-001 | PARTIAL | Bundled Git lacks `remote-https`, so native fetch/push cannot synchronize this checkout. Remote writes succeeded through the connected GitHub API. | Remote `codex/source-maturity-taxonomy` contains lineage/contradiction implementation commit `e9d1745790a2c4f42dedd08ffbf1dc0429690686`; local `HEAD` remains `52def959113c721ad2ffc5753e8db9c6c36db2ff` and does not contain remote merge ancestry. Keep remote/local state distinct and do not force-update; restore working Git transport before native synchronization. |

No real individual data, live provider credentials or live social sources are
available for this engineering session. These constraints do not block synthetic
evaluation or other deterministic local work.



- LINEAGE-005: source grouping used hostname equality as a positive origin link, which can conflate tenants on shared hosts. Host-only grouping has been removed; explicit reviewed ownership can still group separate publisher pages. Synthetic score is 12/12 only and contradiction recall remains unmeasured.
# Known issues and external blockers

- Baseline main CI failed on 2026-10-04 after PR #48: two Python compile jobs
  and the locked MCP Source Fabric gate. The local repair passes available
  checks; do not report GitHub CI as green until the PR run passes.
- Package/documentation version is 1.11.0 in `pyproject.toml` and `docs/README.md`.
  The stale `docs/CURRENT_STATE.md` heading was corrected. Confirm release
  policy before changing the package version.
- No production-qualified sources are documented. Operator credentials,
  licenses/terms, direct network access and sustained target-runtime canaries
  are not available as proof in this workspace.
- Production deployment, tenant IAM/isolation and independent security review
  are not verified. Keep services loopback-bound.
- No 100-case representative gold benchmark is established. Controlled
  fixtures are not golden investigations or live-source evidence.
- Social-platform source rights, entitlements and APIs need source-by-source
  review; SOCMINT is not a blanket authorized capability.
- “Future Record” was not verified as a product name in the prior comparison;
  treat Recorded Future as an assumption until the user confirms.

## Windows Git long-path status reporting — 2026-10-04

The two deep OpenCTI utility directories exceed the path length Git for Windows can enumerate in this checkout. Win32 extended-path reads confirm restored source bytes match pinned Git blobs, OpenCTI tests pass 7/7, and the full Python suite passes 329 run / 326 pass / 3 skip. `git status` may still show 15 false deletions; avoid staging the submodule.

## Exact-snapshot merge repair — 2026-10-04

REGISTRY-MERGE-002 (P0): latest merged snapshot 9d025c had three compilation failures and duplicate gate definitions. Repair verified locally with 354 tests; hosted checks pending. Previous 329-test evidence belongs only to an unsynchronized checkout.


## Verified merge repair follow-up — 2026-10-05

PR #56 was merged as `5ad16f01d4e3916dc6f40591c8fcbef2c14c88b8`. Its tree
`ed5a421db97250eadea5e32910c299b871035ac7` equals the downloaded `03fdfd84`
snapshot. A subsequent merge had reintroduced duplicate registry gate definitions,
a malformed conditional and duplicate test fragments. The follow-up changes only
`src/traceatlas/workforce/source_registry.py` and `tests/test_source_fabric.py`
in executable code. Durable workforce runtime and all 26 qualification gates remain.
Negative tests retain unresolved terms, unresolved operational-owner evidence and
stale-state promotion checks.

Full local suite: **372 run, 369 passed, 3 skipped, zero failures** (88.957 seconds).
Compilation of src/tests/api/scripts/vercel_control.py passes; secret scan is clean.
Exact baseline, changed Git blob hashes and test-output hash are recorded in
`docs/verification/source-qualification-followup-2026-10-05.json`.
Earlier 329-test attribution to merged code remains withdrawn. The previous
synthetic benchmark record remains 12 lineage pairs (TP7/FP0/TN5/FN0) and 8
temporal pairs (TP3/FP0/TN5/FN0); these are not field-accuracy measurements.
Hosted checks are pending publication of this follow-up. Enterprise 8/10,
representative evaluation and live-source qualification remain open.


## EVIDENCE-005: bundle binding and erased-history rejection — 2026-10-05

Baseline: PR #57 `46cdafdfb3264117edafa2f6df6a38b3f855182b`; its CI and
CodeQL passed. New master objective read from the 2026-10-05 attachment;
source-volume targets are targets only.

Three reproduced P0 integrity gaps: payload and provenance could be rewritten
in an anchored export while reusing its signed head; deleting both local ledger
and index bypassed the external checkpoint check. Bundle v2 now replays the
custody chain and binds exact digests/observations to the signed head. Empty
local histories consult the external anchor and fail closed on outage. Legacy
unanchored v1 is readable; anchored v1 requires re-export.

Expanded identical 18-case synthetic corpus: baseline 14/18, repair 17/18.
Invalid-case rejection improves from 9/13 to 12/13. The unanchored full-rewrite
case still fails, intentionally disclosed; EVIDENCE-001 remains OPEN. Full
suite before two additional compatibility tests: 376 run, 373 pass, 3 skip;
compilation and secret scan pass. Final exact-head hosted checks are separate.
Report: `docs/verification/evidence-integrity-2026-10-05.json`.

Remaining external dependencies: independently protected monotonic anchor,
operator-owned staging, source credentials/terms, representative reviewed labels.
No live source was contacted and no source was promoted. Overall 8/10 remains
NOT ESTABLISHED. Continue next with governed representative-evaluation intake
and metric denominators, rather than claiming fixture performance as field quality.


## ER-EVAL-002 intake implementation and EPSS development evidence — 2026-10-05

Implemented `resolve evaluate` over exact case-preserved corpus/protocol hashes.
Authorization, same-case authority/privacy/label-review artifacts, custody integrity,
2 MiB limits, strict schemas, supported public fields and protocol-before-corpus
capture order are enforced. Reports contain aggregate metrics/denominators and
are preserved as evidence. Null denominators fail thresholds. Passing a diagnostic
never grants enterprise qualification; local capture order does not prove
independent preregistration, reviewer identity or representative sampling.

Focused ER tests: 21/21. Full suite: 392 run, 389 passed, 3 skipped, zero failures
(105.961s); compilation and secret scan passed. No ranker weights were changed.
Representative data quality remains externally dependent on approved adjudicated
records. Input/output contract: `docs/ENTITY_RESOLUTION_EVALUATION.md`.

Also ran the public EPSS connector for CVE-2021-44228 through canonical authority,
plan, digest approval, live capture, graph/claim draft and offline replay. One
real request, two observations, cache miss, no source errors. Replay with socket
connections blocked passes with zero calls. This is local development evidence,
not production-like staging or live qualification. Zero sources promoted.
Summary: `docs/verification/epss-development-canary-2026-10-05.json`; raw artifacts
stay outside the repository in the private development workspace.

Prior evidence repair PR #58 head f434cd7 passed CI 37263783083 and CodeQL
37263783047; final full suite 378 run/375 passed/3 skipped. Separate AI findings
review failed and is not counted as completed review.

Next priorities: qualified monotonic anchoring; prevent engineering checklist
scores from masquerading as Enterprise 8/10; expand measured public-source
canaries and failure handling; semantic planning gaps; representative reviewed
corpora and named staging environment. The full master objective stays OPEN.


2026-10-05 SCORE-001: maturity CLI now reports engineering checklist separately
from unestablished enterprise acceptance. Health/configuration cannot qualify
live sources. See docs/MATURITY_ASSESSMENT.md and the current verification JSON.
Next open work: independent anchors, bounded source-runtime verification,
representative reviewed corpora, semantic coverage and operator staging.


2026-10-05 QUAL-CUSTODY-001: revalidate preserved review/canary custody at each
source-maturity read; stale qualification after artifact mutation is repaired.
456 regressions run (453 pass, 3 skip); current verification JSON records scope.
Independent anchoring, representative labels, live qualification and staging
remain open. Next highest unblocked work is source-execution/receipt binding.
