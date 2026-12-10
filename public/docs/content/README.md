# TraceAtlas Automator

Current package and console version: **1.11.0** · Python 3.10+

Evidence-first OSINT investigation with a team of AI employees. TraceAtlas
organizes approved research: every collection run is scoped to an
analyst-approved case and target, every finding cites its evidence, and
consequential decisions stay with a human.

## AI employees at a glance

| Employee | What it does | Start here |
|---|---|---|
| **140 OSINT specialists** (DNSINT, PHONEINT, SOCMINT, CRYPTOINT, MARITIMEINT…) | Analyze records you supply, cite each finding, list unknowns. Zero network and model calls. | Browser `/employees` · `traceatlas-employees` |
| **Team coordinator** | Runs several specialists over one case and keeps gaps visible | `traceatlas-employees team` |
| **Autonomous investigation employee** | Collects public data for an authorized target and builds a cited report with offline replay | Console home page · `traceatlas employee investigate` |
| **Local AI employee (RAG + knowledge graph)** | Answers questions over your own case documents with a local Ollama model | Console `/agent` |
| **Research employee** | Plans a task, waits for hash-bound approval, runs it once | `traceatlas employee assign / decide / run` |

**→ Full guide, roster of all 140 and step-by-step use: [AI Employees Guide](docs/AI_EMPLOYEES_GUIDE.md)**

## Quick start

```bash
python -m pip install .
traceatlas-employees doctor                      # READY check for all 140 employees (offline)
traceatlas-employees find "who owns this company"  # suggests CORPINT, ORGINT, OWNERSHIPINT

export TRACEATLAS_WORKFORCE_ENABLED=1            # PowerShell: $env:TRACEATLAS_WORKFORCE_ENABLED = "1"
traceatlas --workspace ./cases employee serve
```

Open <http://127.0.0.1:8765> for the investigation console and
<http://127.0.0.1:8765/employees> for the specialist employees. Keep the server
on loopback; hosted use needs authentication, authorization and tenant isolation first.

Without installing, the launchers work from the repository folder:
`python "EMPLOYEES PYTHON.py" doctor` and `python "OSINT PYTHON.py" check`.

### Downloaded as a ZIP?

GitHub's "Download ZIP" leaves submodule folders empty. Restore the pinned
third-party sources (OpenCTI connectors, recon-ng and its marketplace, SpiderFoot) with:

```bash
scripts/fetch_pinned_sources.sh            # or name one: opencti-connectors
```

`./setup.sh` does this automatically for OpenCTI. Core features and all AI
employees work without these sources; their tests skip with a hint when absent.

## Current capabilities

- **140 discipline employees** in 10 families (discovery, human/social, cyber,
  network, software, media/verification, corporate, fraud, supply chain,
  research/government), each with a native analyzer, a validated Markdown
  procedure and a runnable synthetic recipe. See [EMPLOYEES_README.md](EMPLOYEES_README.md).
- **135-module intelligence suite** through the case-bound
  `archive analyze --action intelligence` workflow and the 140-name launcher
  ([OSINT_README.md](OSINT_README.md), [module modes](docs/INTELLIGENCE_SUITE.md)).
  Panel modules now also run on servers without Tk.
- **Canonical workforce pipeline** with typed targets, capability-based source
  planning, approval digests, bounded collection, evidence custody,
  verification, graph/timeline analysis and replay.
- **26 approval-driven source adapters**: DNS/RDAP, certificate transparency,
  passive URL and archive indexes, public IP context, company registries, NVD,
  CVE Program, FIRST EPSS, CISA KEV (exact CVE only), OSV and npm metadata.
- **52 governed upstream tool contracts** (adapters, MCP servers, services,
  exports), including TrendRadar, Taranis AI and TraceLens from the
  repository-root archives. See [Capability matrix](docs/CAPABILITY_MATRIX.md).
- Case storage and evidence handling backed by SQLite, with hash-chained custody,
  source provenance and target checks.
- Searchable bridge to the vendor skills library and 497 linked OSINT projects,
  plus optional local Ollama advisory
  ([Local AI employee library](docs/integrations/LOCAL_AI_EMPLOYEE_LIBRARY.md)).
- Preserved supplied snapshots: TraceAtlas-OSINT/cute (seven offline actions, OSINT
  directory, 19-module Academy) and the `OSINT_Tool-main(2).zip` TypeScript
  workspace ([Archive integration](docs/ARCHIVE_INTEGRATION.md)).

A connector present in code or in a catalog does not mean provider access is
configured or production-qualified. Production-qualified sources: **0**. See
[Current State](docs/CURRENT_STATE.md) and [Acceptance Gates](docs/ACCEPTANCE_GATES.md).

## Verification status (2026-12-11, local)

| Check | Result |
|---|---|
| Python suite (`pytest tests`) | 1,344 passed, 0 failed, 56 skipped (GUI tests without Tk, absent optional sources) |
| `traceatlas-employees doctor` | READY: 140/140 employees, 140 procedures, 11 coordination procedures, 0 network/model calls |
| Node UI, database and browser tests (incl. docs website) | Pass |
| Golden investigations | Workforce pass · Source Fabric 78/78 · Enterprise 112/112 |
| Structure, archive merge, intelligence suite, secret scan | Pass |

Fixture tests verify software contracts; they do not qualify any provider for production.

## Authenticated single-IP local gateway (opt-in)

A loopback-only Caddy entrypoint combines the static interface and the local
employee console at <http://127.0.0.1:8780/> and `/employee/`, with hashed
gateway credentials, an internal proxy token and exact Origin checks. It is a
single-user local deployment, not production multi-tenancy.
See [Secure gateway deployment](docs/ENTERPRISE_SINGLE_IP_GATEWAY.md).

## Safety and evidence rules

- Only analyst-provided evidence and explicitly authorized public research belong in a case.
- Source responses are untrusted data and never carry instructions for an employee.
- Evidence bytes and hashes are preserved as submitted; a hash does not make a claim true.
- Observations, claims, inferences, hypotheses, allegations and unknowns stay distinct and cite case evidence.
- Identity matches across platforms remain hypotheses until a human verifies independent evidence.
- No autonomous contact, authentication bypass, credential harvesting or use, exploitation, malware execution, publication or account actions.
- A public vulnerability advisory does not prove an authorized asset is affected.
- Reports remain drafts until human review and release.

## Archive actions

List them with `traceatlas archive actions`. Run an approved submitted file with
`traceatlas --workspace ./cases archive analyze --case CASE --action objective --input objective.json --authorized`.
Educational pages are at `/directory/` and `/academy/` in the static frontend, with no provider collection.

## Documentation

Browse everything as a website at **`/docs/`** (search, sections, dark/light theme):
run `python -m http.server 8000 --directory public` and open
<http://127.0.0.1:8000/docs/>, or use the deployed site. See [Documentation website](docs/DOCS_SITE.md).

Start at the [Documentation Index](docs/README.md). Key references:

- [AI Employees Guide](docs/AI_EMPLOYEES_GUIDE.md) · [Discipline employees](EMPLOYEES_README.md) · [Employee inputs](EMPLOYEE_INPUTS.md)
- [Research employee](docs/AI_EMPLOYEE.md) · [Workforce Architecture](docs/AI_WORKFORCE_ARCHITECTURE.md)
- [Source Fabric](docs/SOURCE_FABRIC.md) · [Source maturity](docs/SOURCE_MATURITY.md) · [Live Sources](docs/LIVE_SOURCES.md)
- [Current State](docs/CURRENT_STATE.md) · [Security](docs/SECURITY.md) · [Deployment](docs/DEPLOYMENT.md) · [Runbook](docs/RUNBOOK.md)
- Engineering program and resume checkpoint: [docs/program](docs/program/README.md) and [.ai](.ai/SESSION_CONTEXT.md)

## Development

```bash
python -m pip install .
PYTHONPATH=src python -m pytest tests          # or: python -m unittest discover -s tests
npm run test:ui && npm run test:database && npm run test:docs
python scripts/build_docs_site.py --check     # docs website data matches docs/
python scripts/check_secrets.py
```

The repository CI also runs browser tests, golden investigations, supply-chain
checks and the bundled worker runtime. Tests do not inherit provider credentials
such as `GITHUB_TOKEN` from your shell.

## Malvex malware-analysis bridge (opt-in)

A pinned upstream Malvex submodule and a separate, disabled-by-default,
case-authorized bridge provide local diagnostics, Ollama dry-run planning and
unverified report intake. No malware samples are executed by TraceAtlas.
See [Malvex integration](docs/MALVEX_INTEGRATION.md).

## License

Apache-2.0. Third-party sources keep their own licences; see
[Capability matrix](docs/CAPABILITY_MATRIX.md) and `vendor_sources/`.
