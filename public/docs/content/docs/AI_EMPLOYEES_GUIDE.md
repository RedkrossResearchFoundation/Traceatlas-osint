# AI Employees Guide (OSINT)

TraceAtlas ships a team of AI employees for open-source intelligence work. This
page is the starting point: which employee to use, how to check they are ready,
and how to run them from the browser or the command line.

Every employee follows the same rules:

- **Evidence first.** Each finding cites the record IDs and source IDs it came from.
- **Supplied records only.** The 140 specialists analyze the records you give them.
  They make zero network calls and zero model calls.
- **Human decides.** Results are drafts. Identity matches, attribution, scope changes
  and report release always go to a person.
- **Never does:** contact a subject, change scope, grant itself authority, run code,
  install tools, use credentials or bypass logins.

## Which employee do I need?

| You want to… | Use | Where |
|---|---|---|
| Analyze records you already have (phone numbers, domains, posts, transactions…) | One of the **140 specialist employees** | Browser: `/employees` · CLI: `traceatlas-employees` |
| Run several specialists over one case | **Team coordinator** | `traceatlas-employees team` |
| Collect public data for an authorized target (domain, IP, username, CVE…) and get a cited report | **Autonomous investigation employee** | Browser: console home page · CLI: `traceatlas employee investigate` |
| Ask questions over your own case documents with a local model | **Local AI employee (RAG + knowledge graph)** | Browser: `/agent` |
| Plan a research task, get it approved, then run it once | **Research employee** | `traceatlas employee assign / decide / run` ([details](AI_EMPLOYEE.md)) |
| Run the governed workforce pipeline | **Workforce** | `traceatlas workforce …` ([architecture](AI_WORKFORCE_ARCHITECTURE.md)) |

Not sure which specialist fits? Describe the need in plain words:

```bash
traceatlas-employees find "phone number used by a scam caller"
# → PHONEINT, SCAMINT, FRAUDINT
```

## 1. Check that everything is ready

```bash
python -m pip install .
traceatlas-employees doctor
```

`doctor` runs all 140 employees on their synthetic sample records, validates the
140 discipline procedures and 11 manager/team-lead procedures, and confirms that
no network or model call happened. It prints `"status": "READY"` (exit code 0) or
`NOT_READY` (exit code 1) with a `fix` for each failed check.

Optional checks show as `WARN` and never block readiness:

| Check | Why it matters | Fix |
|---|---|---|
| `workforce-flag` | Needed for persistent case tasks and the browser console | `TRACEATLAS_WORKFORCE_ENABLED=1` |
| `local-ai-review` | Needed only for optional AI review drafts | Install [Ollama](https://ollama.com) and pull a model such as `qwen2.5:7b` |

Run `doctor` from a source checkout to include the sample recipes; an installed
wheel does not ship them and reports that as a warning.

## 2. Use the employees in the browser

```bash
export TRACEATLAS_WORKFORCE_ENABLED=1        # PowerShell: $env:TRACEATLAS_WORKFORCE_ENABLED = "1"
traceatlas --workspace ./cases employee serve
```

Open <http://127.0.0.1:8765/employees> (or follow **140 OSINT specialist employees**
from the console header).

1. Describe what you need, or filter the full list.
2. Pick an employee. The page shows what it does, when it escalates to a human
   and what it never does.
3. Click **Load synthetic sample** to see the input format, then replace it with
   your authorized records.
4. Tick the authorization box and click **Run analysis**.
5. Review cited findings, issues and limitations, then download the draft JSON.

The console listens on `127.0.0.1` only. Requests need the page's session token,
and the analysis is not stored. For case-bound, stored work use the canonical
workflow below. For a password-protected local gateway see
[Secure gateway deployment](ENTERPRISE_SINGLE_IP_GATEWAY.md).

## 3. Use the employees from the command line

Quick, non-persistent analysis:

```bash
traceatlas-employees roster                      # all 140, grouped
traceatlas-employees sample DNSINT > dns.json    # synthetic input to copy
traceatlas-employees analyze DNSINT --input dns.json --output dns-review.json
traceatlas-employees team --input examples/employees/all140.json --output team-review.json
```

The same commands work without installing: `python "EMPLOYEES PYTHON.py" doctor`.

Case-bound, approved and stored (canonical lifecycle):

```bash
export TRACEATLAS_WORKFORCE_ENABLED=1
W="--workspace .traceatlas"
traceatlas-employees $W case --case my-case --title "DNS review" --purpose "Supplied-record analysis"
traceatlas-employees $W authorize --case my-case --actor analyst --purpose "Review submitted records" --jurisdiction IN --authorized
#   → copy authorization.context_id
traceatlas-employees $W plan DNSINT --context AUTH_ID --input case-records.json
#   → copy task.task_id and the top-level envelope_digest
traceatlas-employees $W approve --task TASK_ID --actor analyst --envelope-digest DIGEST --rationale "Approve these exact records" --authorized
traceatlas-employees $W run --task TASK_ID --authorized
```

In the case-bound flow, leave `task_id` out of the input file; the lifecycle
assigns it. Changing the input bytes after approval invalidates the task.

Optional local AI review of a finished draft (needs Ollama):

```bash
traceatlas-employees reason --input dns-review.json --model qwen2.5:7b --authorized
```

Model text is kept separate from the cited findings and is always an unreviewed draft.

## Input format

```json
{
  "case_id": "my-case",
  "task_id": "standalone-1",
  "discipline": "PHONEINT",
  "objective": "Check whether the supplied numbers are duplicates",
  "as_of": "2026-12-11T00:00:00+05:30",
  "sources": [{"source_id": "S1", "uri": "https://example.org/report"}],
  "records": [{"record_id": "R1", "source_id": "S1", "data": {"number": "+91 98765 43210"}}]
}
```

Each employee expects its own `data` fields. `traceatlas-employees sample LABEL`
and [EMPLOYEE_INPUTS.md](../EMPLOYEE_INPUTS.md) show the exact shape for all 140.
Limits: 2 MiB JSON, 500 records, 500 findings.

Result `status` values: `ANALYSIS_COMPLETE`, `PARTIAL` (findings plus open issues),
`INVALID_DATA`, `INSUFFICIENT_DATA` (no records).

## The 140 specialist employees

### Discovery / OSINT (9)

| Employee | What it does with your records |
|---|---|
| `OSINT` | Compare typed source assertions and declared origin coverage. |
| `WEBINT` | Review captured web pages for declared ownership, contact, technology and change signals. |
| `SEARCHINT` | Deduplicate supplied search results and compare rankings, snippets and source coverage. |
| `DORKINT` | Review supplied search-operator queries and their captured results for exposure leads. |
| `ARCHIVEINT` | Order archived page captures and compare content changes across snapshots. |
| `NEWSINT` | Deduplicate supplied news items and compare outlets, dates and repeated claims. |
| `DATASETINT` | Profile supplied datasets for schema, duplicates, coverage gaps and provenance fields. |
| `EVENTINT` | Normalize supplied event reports and cluster them by time, place and actors. |
| `TIMELINEINT` | Build an ordered timeline from timestamped records and flag ordering conflicts. |

### Human / Social / Information (21)

| Employee | What it does with your records |
|---|---|
| `SOCMINT` | Review captured public social posts and profiles for activity, links and claimed identity. |
| `HUMINT` | Structure supplied human-source reports and keep hearsay chains and reliability visible. |
| `COMINT` | Review lawfully supplied communication metadata and transcripts for parties and timing. |
| `DECEPTIONINT` | Flag inconsistencies and deception indicators across supplied statements. |
| `TEXTINT` | Extract entities, quotes and near-duplicate passages from supplied text. |
| `LANGINT` | Identify languages and translation gaps in supplied text without inferring identity. |
| `NARRATIVEINT` | Group supplied posts into recurring narratives and trace their earliest appearances. |
| `DISINFOINT` | Compare supplied claims with cited evidence and flag coordinated false-content signals. |
| `MISINFOINT` | Track how a supplied claim spreads and where corrections or contradictions exist. |
| `PROPINT` | Review supplied content for propaganda techniques and repeated messaging. |
| `SENTIMENTINT` | Score sentiment in supplied text with the method and limits stated. |
| `MEMEINT` | Group supplied memes and images by shared text, templates and first appearance. |
| `FORUMINT` | Review captured forum threads for authorship, replies and topic changes. |
| `MESSENGERINT` | Check exported messenger messages (e.g. Telegram) for edit/reply timing anomalies and forwards. |
| `EMAILINT` | Inspect supplied email addresses and headers for syntax, routing hops and consistency. |
| `PHONEINT` | Normalize supplied phone numbers and find duplicates without asserting owner or location. |
| `USERNAMEINT` | Compare supplied usernames across platforms (mixed scripts, same handle); matches stay hypotheses. |
| `IDENTITYINT` | Compare supplied identity attributes and keep any person match for human review. |
| `PERSONAINT` | Compare supplied online personas for shared attributes and contradictions. |
| `RELATIONINT` | Build a relationship graph from supplied records with each edge cited. |
| `NETWORKINT` | Analyze supplied relationship networks for clusters, brokers and isolated nodes. |

### Cyber / Threat (14)

| Employee | What it does with your records |
|---|---|
| `CYBINT` | Summarize supplied cyber observations into assets, indicators and open questions. |
| `CTI` | Structure supplied threat reports into actors, indicators, techniques and sources. |
| `IOCINT` | Normalize and deduplicate supplied indicators (IPs, domains, hashes, URLs). |
| `TTPINT` | Map supplied behaviour descriptions to ATT&CK techniques with cited evidence. |
| `THREATACTORINT` | Compare supplied threat-actor reports, aliases and attributed activity. |
| `CAMPAIGNINT` | Group supplied incidents into campaigns by shared indicators and timing. |
| `MALINT` | Review supplied static malware reports and hashes; never executes samples. |
| `EXPLOITINT` | Review supplied exploit references against declared affected versions. |
| `VULNINT` | Match supplied software inventories to supplied advisories and CVE records. |
| `INCIDENTINT` | Order supplied incident records and separate confirmed facts from assumptions. |
| `LOGINT` | Parse supplied log lines into events and flag gaps, anomalies and clock issues. |
| `DFIRINT` | Build a forensic event timeline from supplied artefacts with hashes kept. |
| `HUNTINT` | Evaluate supplied hunt hypotheses against supplied telemetry results. |
| `DETECTIONINT` | Review supplied detection rules for coverage, overlap and test results. |

### Network / Infrastructure (16)

| Employee | What it does with your records |
|---|---|
| `SIGINT` | Measure supplied RF sample statistics, threshold occupancy and sampling feasibility. |
| `ELINT` | Calculate supplied pulse-train repetition, duty cycle and jitter descriptors. |
| `DOMAININT` | Normalize IDNA registrations and compare temporal ownership assertions. |
| `DNSINT` | Validate typed resource records and detect CNAME exclusivity and cycles. |
| `IPINT` | Classify canonical IP literals and test membership in supplied prefixes. |
| `ASNINT` | Validate autonomous-system numbers and consolidate declared prefix inventories. |
| `BGPINT` | Evaluate supplied routes against supplied validated ROA payload assertions. |
| `NETINT` | Find components, articulation candidates and bridges in a declared topology. |
| `INFRAINT` | Join infrastructure assets by declared provider and shared addresses. |
| `CERTINT` | Review decoded certificate validity, identity coverage and digest consistency. |
| `TLSINT` | Review supplied handshake protocol, cipher and certificate-name assertions. |
| `CLOUDINT` | Evaluate explicit public-access, encryption and IAM wildcard inventory fields. |
| `HOSTINT` | Compare supplied host services with explicit approved port baselines and support dates. |
| `ROUTEINT` | Select longest-prefix routes, administrative distance and metric with ECMP ties. |
| `CDNINT` | Review captured HTTP cache directives, age and shared-cache exposure candidates. |
| `MAILINT` | Inspect MX, SPF, DKIM and DMARC inventories without sending mail or resolving DNS. |

### Software / Engineering (15)

| Employee | What it does with your records |
|---|---|
| `TECHINT` | Summarize supplied technical specifications and compare declared capabilities. |
| `REPOINT` | Review supplied repository metadata for owners, activity and release history. |
| `PACKAGEINT` | Review supplied package metadata for maintainers, versions and install scripts. |
| `SBOMINT` | Check supplied SBOMs for components, licences and missing versions. |
| `DEPENDENCYINT` | Build a dependency graph from supplied manifests and flag risky depth or pins. |
| `CODEINT` | Review supplied source code for secrets, licences and notable patterns statically. |
| `DEVINT` | Review supplied developer activity records for contributors and timing. |
| `CICDINT` | Review supplied CI/CD configs for unpinned actions, secrets and permissions. |
| `APPINT` | Review supplied app metadata for permissions, SDKs and publisher details. |
| `MOBILEINT` | Review supplied mobile app manifests for permissions, trackers and endpoints. |
| `IOTINT` | Compare supplied IoT device records with a supplied firmware catalog. |
| `OTINT` | Review supplied operational-technology asset inventories statically. |
| `ICSINT` | Review supplied industrial control system inventories and exposure fields statically. |
| `APIINT` | Review supplied API specs and captures for auth, exposure and versioning. |
| `CWEINT` | Map supplied weakness findings to CWE categories with cited evidence. |

### Media / Evidence / Verification (15)

| Employee | What it does with your records |
|---|---|
| `MASINT` | Compare supplied measurement signatures against declared reference values. |
| `GEOINT` | Transform supplied coordinates and check geographic bounds and place consistency. |
| `IMINT` | Compute pixel statistics and fingerprints from supplied images to spot duplicates and edits. |
| `VIDINT` | Review supplied video metadata, frames and upload history for verification. |
| `AUDINT` | Review supplied audio metadata and transcripts for timing and speakers. |
| `DOCINT` | Review supplied documents for authorship, revisions and embedded metadata. |
| `METADATAINT` | Extract and compare file metadata (EXIF, author, timestamps) from supplied files. |
| `TRUSTINT` | Score supplied sources on declared reliability criteria with reasons shown. |
| `SOURCEINT` | Trace supplied items to their original source and record the chain. |
| `PROVENANCEINT` | Build a provenance chain for supplied content and flag breaks. |
| `CORROBORATIONINT` | Check whether supplied claims are backed by independent sources. |
| `CONTRADICTIONINT` | Find records that contradict each other and keep both sides visible. |
| `VERIFICATIONINT` | Run a structured verification checklist over supplied claims. |
| `HYPOTHESISINT` | Compare competing hypotheses against supplied evidence (ACH style). |
| `FALSIFICATIONINT` | Look for supplied evidence that would disprove each stated hypothesis. |

### Corporate / Economic (17)

| Employee | What it does with your records |
|---|---|
| `FININT` | Check balance identities, operating margins and liquidity using declared financial periods. |
| `CORPINT` | Reconcile jurisdiction-scoped corporate identifiers and active registry-status assertions. |
| `ORGINT` | Build supplied organizational reporting graphs and identify hierarchy cycles. |
| `TRADEINT` | Aggregate declared trade flows by direction, commodity, currency and quantity unit. |
| `JOBINT` | Deduplicate job postings and summarize declared skill demand and comparable pay ranges. |
| `OWNERSHIPINT` | Calculate declared direct ownership totals and bounded multiplicative ownership paths. |
| `PROCUREMENTINT` | Compare published bid records within exact tenders and currencies. |
| `CONTRACTINT` | Check supplied contract intervals, milestone coverage and payment arithmetic. |
| `ADDRESSINT` | Normalize structured address components and identify exact normalized duplicates. |
| `PROPERTYINT` | Reconcile parcel-scoped title assertions and declared valuations without name-only joins. |
| `ASSETINT` | Compute declared straight-line carrying values and reconcile asset serial identities. |
| `TAXINT` | Recalculate supplied tax line arithmetic with explicitly declared rates and rounding. |
| `INSOLVENCYINT` | Order supplied proceeding events and flag simultaneous incompatible status assertions. |
| `MNAINT` | Order declared acquisition milestones and distinguish announced from completed deals. |
| `MARKETINT` | Compute supplied market shares and concentration only within comparable currency/period cells. |
| `COMPETITORINT` | Compare declared product feature sets within a supplied comparison cohort. |
| `CUSTOMERINT` | Calculate declared-period customer retention and currency-separated revenue cohorts. |

### Fraud / Exposure (12)

| Employee | What it does with your records |
|---|---|
| `EXPOSUREINT` | Review supplied exposure findings for affected assets and sensitivity. |
| `BREACHINT` | Review supplied breach records for affected fields and dates; never uses credentials. |
| `CREDINT` | Assess supplied credential-exposure records for scope only; never tests or uses them. |
| `FRAUDINT` | Flag fraud indicators across supplied transactions, identities and documents. |
| `SCAMINT` | Flag supplied messages with off-domain links and scam wording; compare contact points. |
| `PAYMENTINT` | Reconcile supplied payment records and flag mismatches or unusual flows. |
| `CRYPTOINT` | Check supplied blockchain transfers between declared addresses for reciprocal or circular flows. |
| `MARKETPLACEINT` | Review supplied marketplace listings for sellers, prices and duplicates. |
| `BRANDINT` | Find supplied lookalike domains, listings or accounts that misuse a brand. |
| `ADINT` | Review supplied advertising records for advertisers, targeting and spend. |
| `COMPLAINTINT` | Group supplied complaints by entity, issue and period. |
| `REPUTATIONINT` | Summarize supplied reviews and mentions with sentiment and sources. |

### Supply Chain / Transport (7)

| Employee | What it does with your records |
|---|---|
| `SUPPLYCHAININT` | Map supplied supplier relationships and flag single points of failure. |
| `VENDORINT` | Review supplied vendor records for ownership, certifications and risks. |
| `LOGISTICSINT` | Order supplied shipment records and flag route or timing anomalies. |
| `TRANSPORTINT` | Review supplied transport records for routes, operators and schedules. |
| `MARITIMEINT` | Review supplied vessel and AIS records for identity, gaps and port calls. |
| `AVIATIONINT` | Review supplied flight and aircraft records for registration and route history. |
| `RAILINT` | Review supplied rail operation records for routes, rolling stock and timing. |

### Research / Government / Policy (14)

| Employee | What it does with your records |
|---|---|
| `ACADEMICINT` | Deduplicate supplied publications by DOI and compare authors and affiliations. |
| `REGINT` | Compare supplied regulatory filings and rules against declared obligations. |
| `LEGALINT` | Order supplied court and legal records and separate allegations from rulings. |
| `SANCTIONSINT` | Compare supplied entities with supplied sanctions lists; matches need review. |
| `GOVINT` | Review supplied government records, notices and officials' roles. |
| `POLICYINT` | Compare supplied policy documents for changes, commitments and dates. |
| `DIPLOINT` | Review supplied diplomatic statements and agreements for positions and timing. |
| `NGOINT` | Review supplied NGO records for registration, funding and programmes. |
| `EDUINT` | Review supplied education-sector records for institutions and accreditation. |
| `PATENTINT` | Review supplied patent records for assignees, families and claims. |
| `IPRINT` | Review supplied intellectual-property records for owners and disputes. |
| `STANDARDSINT` | Compare supplied artefacts against declared standards requirements. |
| `RNDINT` | Summarize supplied R&D records for projects, funding and outputs. |
| `INNOVATIONINT` | Track supplied innovation signals (patents, papers, launches) by entity. |

## What "ready" does and does not mean

`READY` means the software works on this machine: every employee runs, cites its
records and stays offline. It does not mean any live data source is qualified,
that sample results are real, or that a finding is true. Source authenticity and
factual accuracy are never claimed; a person reviews every draft.

See also: [Employee input recipes](../EMPLOYEE_INPUTS.md) ·
[Discipline employees reference](../EMPLOYEES_README.md) ·
[Research employee](AI_EMPLOYEE.md) ·
[Local AI employee library](integrations/LOCAL_AI_EMPLOYEE_LIBRARY.md) ·
[Workforce architecture](AI_WORKFORCE_ARCHITECTURE.md)
