# Program changelog

## Headless portability, hermetic tests and root-archive contracts — 2026-12-11

Baseline (ZIP download, no Git metadata): 1,264 passed / 65 failed / 3 collection errors.
After repair: full Python suite 1,339 passed, 0 failed (GUI-only tests skip without Tk);
Node UI/database/browser checks, golden investigations (workforce, 78/78 fabric,
112/112 enterprise), compile, structure, archive-merge, intelligence-suite and secret scans pass.

- Intelligence worker loads Tk panel modules on Pythons without tkinter through an
  inert stand-in (`intelligence_v1/headless_tk.py`); pinned module bytes are unchanged.
  The GUI launcher now reports a clear error when Tk is missing.
- Tests no longer inherit provider credentials (GITHUB_TOKEN etc.) from the shell.
- Employee bundle rebuild test tolerates different zlib builds between normal and
  isolated (-I -S) interpreters while still checking every entry.
- TypeScript snapshot manifest records the post-import zod 4.6.6 pin (original
  archive hashes kept under `local_changes`).
- `scripts/fetch_pinned_sources.sh` restores OpenCTI, recon-ng, its marketplace and
  SpiderFoot at verified commits for ZIP downloads; setup.sh uses it outside Git.
  Vendor-dependent tests skip with that instruction when sources are absent.
- New capability contracts from root archives: TrendRadar (GPL-3.0 MCP, read-only
  allowlist), Taranis AI (EUPL-1.2 service), TraceLens (no licence, design only).
  Licence detection now reads the licence title before body mentions. Internal
  snapshots (TraceAtlas-Automator-main.zip, Enterprise blueprint) are classified
  as blueprints. Removed a byte-identical duplicate Agent-Reach archive.
- Fixed a Python 3.13 `re.split` positional-maxsplit deprecation.
- AI employees: `traceatlas-employees doctor|find|roster|sample`, plain-language
  profiles for all 140, console `/employees` page with CSRF-protected offline
  analysis API, `docs/AI_EMPLOYEES_GUIDE.md`, and refreshed README, employee,
  OSINT, state and index documents. 15 broken documentation links fixed.
- Documentation website at `/docs/` (public/docs: index.html, docs.css, docs.js,
  markdown.js) generated from docs/ by `scripts/build_docs_site.py` (`--check` in CI);
  parser, browser and freshness tests; Vercel rewrites and homepage link.

No live provider was contacted; no source was promoted.

## Receipt/custody integration repair — 2026-10-06

Base: `5dda70b6b95741227dfc55f51fe1b63fee6c1398`; branch
`codex/qualification-custody-integration-20261006`. PR #65 was integrated and
merged externally as `5dda70b`; its CI failed with a concatenated gateway module
and malformed store promotion branch. Its CodeQL pass does not establish runtime health.

The combined repair retains typed 26-gate receipts, code/runtime/cache binding,
frozen explicit promotion and current canary/review custody revalidation.
Custody is checked once per case within each projection and rechecked on the
next read. Latest invalid/FAIL/expired reviews never fall back to older passes.
Canonical factory, transport revocation, ER evaluation intake and honest maturity
outputs remain. Generic artifacts in custody tests are replaced with typed
synthetic receipts; no actual source is thereby qualified.

Local verification: 479 Python run, 476 pass, three optional skips (238.108s);
Node graph/target/database 26 pass; browser fixture flow, compilation, secret
scan and 214-file Python structure checks PASS. No live provider/model request,
source promotion or deployment by this session. Zero actual LIVE_VERIFIED and
PRODUCTION_QUALIFIED in the clean audit workspace; representative golden cases
0; Enterprise 8/10 score NOT ESTABLISHED. Proposed-head hosted checks are pending.
See `docs/verification/qualification-custody-integration-2026-10-06.json`.

The full employee objective remains active. Next: raw-to-normalized source
replay, governed reviewer IAM, representative evaluation, retention/tenant
isolation and official India source coverage. Earlier records below are
historical and do not certify this tree.

## Qualification receipt and merge repair — 2026-10-05

Current checked base: `f30ba40a6dd51978c2072391081b8d159c16014a`; branch `codex/qualification-receipts-20261005`; version `1.11.0`.
CODED and locally TESTED: typed source/check/case/actor/runtime review receipts,
supporting-artifact and custody resolution, expiry/code binding, captured dispatch
code/runtime identity, cache partitioning, failed-review supersession and explicit
promotion bound to the exact receipt set. Unrelated artifact acceptance: 26/26
before, 0/26 after; synthetic false production promotion now rejects.

Current main integration had three registry copies, three shadowing source-test
classes and overlapping gateway authority/fetch code. Consolidated them while
preserving every distinct test, shared 26-gate policy, ConnectorFactory, request
revocation/retry/RDAP checks, semantic replay and custody anchoring. Added a
regression that detects duplicate critical definitions and hidden tests.

Actual final local verification: 439 Python run / 436 pass / 3 optional skips;
Node graph/target 25/25; PGlite 1/1; browser fixture flow, compileall, secret scan
and diff checks PASS. Controlled packs: core 12/12, source 78/78, enterprise
112/112 (105 drafts/replays, seven scope rejects). These are synthetic contracts,
not representative field accuracy. No live source/model request or source
promotion; 0 live-verified / 0 production-qualified in this clean audit workspace.
51 registered metadata sources / 37 coded shared API adapters; neither is a
qualified integration count. Enterprise category/weighted scores NOT ESTABLISHED.
Hosted CI/CodeQL on this proposed branch are a separate pending gate.

The full employee/platform objective remains active. Next: raw-to-normalized
replay; independently governed reviewers/source-specific assertions; IAM and
retention; representative ER/SOCMINT/multilingual evaluation; official India
source research and qualification. Staging, entitlements, approved expert labels
and independent security review need actual operator inputs. Other engineering
is OPEN, not bulk-blocked. See `docs/SOURCE_REVIEW_RECEIPTS.md`,
`docs/program/SESSION_REPORT_2026-10-05_RECEIPTS.md` and the hash-bound receipt
`docs/verification/source-review-receipts-2026-10-05.json`.

Earlier checkpoints below are historical and do not certify the current tree.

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


## Semantic employee integration â€” 2026-10-05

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


## Semantic employee integration â€” 2026-10-05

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
Final integrated Python/benchmark checks are being recorded; Node graph and
PGlite 26/26 and browser flow PASS; compilation PASS. Proposed-head CI/CodeQL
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


## 2026-10-04 â€” Temporal contradiction diagnostic

- Extracted registered single-value, same-subject, differing-value, overlapping-valid-time logic into `workforce/contradictions.py` and reused it from the investigation pipeline.
- Added eight synthetic temporal conflict/non-conflict pairs to the source lineage report: TP=3, FP=0, TN=5, FN=0. This is a unit-level diagnostic, not representative recall.
- Focused evaluator tests pass 3/3; pipeline tests pass 27 with 1 skipped; full suite runs 329 with 323 passing, 3 skipped and 3 OpenCTI submodule failures.


## 2026-10-04 â€” Source independence diagnostic

- Added a 12-pair synthetic source grouping benchmark and JSON report. The initial hostname heuristic caused a false merge for separate tenants sharing one host.
- Removed hostname equality as an automatic grouping signal. Explicit reviewed ownership metadata still groups separate records from one publisher.
- Focused evaluator: 2/2 pass; synthetic pair metrics: TP=7, FP=0, TN=5, FN=0 (precision/recall/specificity/F1=1.0). Pipeline tests 27 pass/1 skip; AI workforce 13/13. Full suite 328 run: 321 pass, 3 skip, 4 fail (three OpenCTI checkout failures and one Windows loopback-console abort). Representative contradiction recall remains open.


## 2026-10-04 â€” Session baseline

- Read repository engineering guidance, current state, acceptance gates, current completion audit, gap analysis, security review, entity-resolution notes and golden-suite documentation.
- Verified local source-maturity branch tree against its GitHub branch tip; branch is one commit ahead of main at the start of this program.
- Ran 310 Python tests: 304 passed, 3 skipped, and 3 OpenCTI-submodule failures. Ran Node graph/target tests after selecting the bundled Python runtime: 25/25 passed. Python compilation, secret scan and whitespace check passed.
- PGlite database tests are blocked because the pinned package is not installed. No new live source or browser test was performed.
- Selected ER-BENCH-001 as the first program task: quantify current synthetic candidate-ranking behavior without tuning the algorithm or claiming live accuracy.
- Added exact-agreement/differing-field signals to ER comparisons; added a synthetic six-query/24-pair evaluator, CLI, tests and captured result. Observed 0.80 pair precision and one namesake false-positive candidate at score 0.7258; false-merge rate remains undefined because no merge is attempted.
- Installed the pinned JavaScript dev dependencies from the lockfile and verified PGlite 1/1, graph/target 25/25 and the local employee workflow. Visual/hosted browser acceptance remains unverified.

## 2026-10-04 â€” Evidence integrity diagnostic

- Added a deterministic nine-case evaluator around the actual local EvidenceStore ledger/bundle verifier and AI citation-ID validator, with a CLI, focused tests and saved JSON output.
- Five routine invalid cases were rejected. The synthetic re-anchoring mutation rewrote preserved bytes, the SQLite digest and the local ledger consistently and was accepted. Exact-outcome score: 8/9 (0.8889); invalid-case rejection: 5/6 (0.8333); benchmark status: FAIL.
- Kept EVIDENCE-001 open. The harness establishes a concrete need for an independent trust anchor or immutable store; it does not establish semantic citation correctness, external authorship or deployed replay.
- Focused evaluator tests passed 2/2. Full suite: 319 run, 313 passed, 3 skipped, 3 failed (same OpenCTI prerequisite: source files unavailable and vendor count 72/308). `compileall`, secret scan (clean) and `git diff --check` passed.

## 2026-10-04 â€” Opt-in evidence ledger anchoring

- Added `LedgerAnchor` and `HmacFileLedgerAnchor`; anchored `EvidenceStore` captures fail closed on invalid/missing checkpoints, and anchored exports carry signed receipts that require the verifier/key provider.
- Added external-path enforcement, HMAC-SHA256 signing from an injected 32-byte-or-stronger key provider, same-sequence conflict/rollback checks, and explicit requirements for `require_anchor=True`.
- Expanded the synthetic benchmark to 14 cases: 13/14 expected outcomes; 8/9 invalid cases rejected. The HMAC mode rejected the tested full local rewrite; unanchored legacy mode still accepts it and drives benchmark status FAIL.
- Focused evidence/anchor/bundle tests passed 16/16. Full suite: 326 run, 320 passed, 3 skipped, 3 failed (same OpenCTI submodule prerequisite; missing source files and vendor count 72/308). `compileall`, secret scan and `git diff --check` pass.
- No production key manager, immutable store or remote monotonic anchor was connected. HMAC-file receipts do not prevent old-receipt rollback; EVIDENCE-001 remains open.

# Engineering program changelog

## 2026-10-04 â€” source maturity repair and persistent program

- Recorded the baseline main SHA and failed CI evidence.
- Repaired malformed source maturity registry and workforce CLI syntax that
  broke baseline compilation; consolidated qualification around the shared
  23-gate contract and normalized the legacy connector state.
- Added strict evidence-reference bounds and lifecycle regression coverage.
- Local checks: Python suite 313 run, 310 passed, 3 skipped; source compilation
  and secret scan passed; graph/target tests 25/25; PGlite database test 1/1;
  employee UI browser suite passed; source-fabric golden replay 78/78; restore
  drill passed; benchmark evidence contract 8/8. Optional source SDK test was
  skipped where dependency was unavailable.
- OpenCTI submodule checksum verification passed for 8,275 files. The submodule
  checkout is test support and must not be included in the PR diff.
- GitHub PR CI and CodeQL are still pending; Docker, hosted staging, and live
  source qualification were unavailable/not performed.
- No source has been promoted and no live source was contacted by this run.
- PR #49 is open at head `bc6f8dab150fd8bc521ca4b5ecfeafb61bce3aa5`, based on
  main `dd3085b8f0658d28f88171b5c8225c0c46cea9a9`. CI run `37184062835` is
  queued; CodeQL run `37184062839` is in progress.
- The first hosted attempt exposed a truncated test-file blob transfer. The
  UTF-8 source test was re-uploaded in size-verified chunks. Corrected
  code/test head `1767708adc27e9dc05e0384a4682571e3797d6c4` passed CI
  `37184302223` and CodeQL `37184302217`; worker image, both Python versions,
  locked MCP, dependency review and supply-chain checks all passed.
- Implemented TA-003 locally: FabricStore now rejects qualification review rows
  whose evidence hash does not resolve to the same case's immutable EvidenceStore
  records; it also refuses to report a legacy promotion as production-qualified
  when a review reference is unresolved. Full suite: 315 tests, 312 passed,
  3 skipped; focused Source Fabric: 28 tests, 27 passed, 1 skipped; secret scan
  clean. PR #50 head `d9c7965e98ba3e26e123fe33c266c97be7b591b8` passed CI
  `37185114010` and CodeQL `37185114003`.

## 2026-10-04 — Restore pinned OpenCTI test prerequisites
## 2026-10-04 â€” Restore pinned OpenCTI test prerequisites

- Revalidated pinned submodule source blobs with Win32 extended paths; focused OpenCTI tests passed 7/7.
- Full Python suite: 329 run, 326 passed, 3 skipped, 0 failures.
- No submodule gitlink change; Git for Windows still cannot enumerate the two deep directories.

## Exact-snapshot merge repair — 2026-10-04

Repaired duplicate merge fragments across registry, FabricStore, qualification policy and tests. Preserved all 26 gates. Exact 9d025c snapshot plus patch: 354 run / 351 pass / 3 skip; compile and secrets pass. Corrected the prior 329-test merged-commit attribution.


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
## Exact-snapshot merge repair â€” 2026-10-04

Repaired duplicate merge fragments across registry, FabricStore, qualification policy and tests. Preserved all 26 gates. Exact 9d025c snapshot plus patch: 354 run / 351 pass / 3 skip; compile and secrets pass. Corrected the prior 329-test merged-commit attribution.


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


## MERGE-001: canonical gateway and duplicate-definition CI gate (2026-10-05)

Reconciled ER intake commit 1580244 with main f30ba40a. Preserved incoming
source/API/CI changes and remote archive uploads. Main d47769a contained three
concatenated registry/test modules and overlapping gateway implementations.
Registry compilation failed; later classes/methods hid earlier definitions.
Retained latest complete definitions and one ConnectorFactory dispatch per action.
Gateway now consistently rechecks immutable authorization and executable contracts
on transport/retry/evidence promotion, using separate per-thread database reads.
Fixture mode remains fixture. Eight targeted gateway tests pass.

New compile/AST CI gate detects all three affected baseline files (five errors).
The repaired scan passes across 208 files; eight checker regressions were added.
Initial integration suite: 438 run, 435 passed, 3 skipped. Two further contract
mutation tests pass; final suite recorded in
`docs/verification/main-integration-2026-10-05.json`. Compilation/secrets pass.
PR #62's prior head passed CI 37265075218 and CodeQL 37265075236; separate AI
review failed. That PR was externally merged into its stacked base. This repair
targets main and awaits checks on its new commit. No deployment or source promotion.
Enterprise 8/10 remains NOT ESTABLISHED. Next: maturity-score honesty, bounded
public-source verification, independent anchoring and representative/staging gates.


## SCORE-001: engineering checklist is not enterprise acceptance (2026-10-05)

Reproduced baseline ca86a44 assigning 8.8/10 and 51 verified-live sources from
synthetic health/configuration records alone (clean score 6.8; no live requests).
Maturity JSON v2 removes numeric enterprise scoring: overall/maximum null;
enterprise NOT_ESTABLISHED; explicit checklist counts and denominators. Local
integration counts revalidate canonical receipts; generic health cannot qualify.
Hosted readiness cannot be granted by a static configuration response.
Seven new regressions; 24 focused maturity tests pass. Full suite recorded in
`docs/verification/maturity-output-2026-10-05.json`. Migration and limitations:
`docs/MATURITY_ASSESSMENT.md`. Parent ca86a44 passed hosted CI 37299462969 and
CodeQL 37299462901. New-head checks remain separate. No deployment or promotion.


## QUAL-CUSTODY-001: current custody required for qualification (2026-10-05)

Main parent 6264b935 (tree identical to verified 015ee105). Reproduced a source
still reporting PRODUCTION_QUALIFIED after preserved review bytes were changed
and ledger verification failed. Qualification projections now revalidate same-case
review and canary custody, including any configured anchor, on every read. Checks
are cached only within that projection. Invalid canary custody yields DEGRADED;
invalid reviews cannot grant LIVE_VERIFIED or PRODUCTION_QUALIFIED. Gateway and
promotion propagate the actual workspace instead of assuming the database location.

Measured controlled comparison: intact evidence remains qualified in both versions;
tampered shared canary/review case changes from falsely qualified to DEGRADED.
Nine negative/control regressions pass. Full suite: 456 run, 453 passed, 3 skipped,
zero failures (149.007s). Structure scan 210 files, compilation and secrets pass.
Evidence: docs/verification/qualification-custody-2026-10-05.json. CODED/TESTED;
not DEPLOYED; no live request or actual source promotion in this iteration.
Local attestations still do not prove reviewer identity/review quality; independent
anchor rollback protection and unanchored full rewrite remain OPEN. Enterprise
8/10 is NOT ESTABLISHED. Parent CI 37300581400 and CodeQL 37300581482 passed;
separate AI review failed with confirmed monthly quota/HTTP 402, not a code result.
