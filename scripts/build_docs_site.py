#!/usr/bin/env python3
"""Build the static documentation site data under public/docs/.

Reads every Markdown file in docs/ plus the key root guides, then writes:

* public/docs/content/<repo path>.md  - byte-identical copies served to the browser
* public/docs/manifest.json           - titles, categories, headings, summaries, links
* public/docs/search-index.json       - normalized full text for client-side search

The site itself (index.html, docs.css, docs.js, markdown.js) is hand-written
and only reads these files; no Markdown is executed or turned into HTML here.

Usage:
  python scripts/build_docs_site.py          # write/refresh the site data
  python scripts/build_docs_site.py --check  # exit 1 if the data is stale
"""
from __future__ import annotations

import argparse
import hashlib
import json
import posixpath
import re
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "public" / "docs"
REPO_URL = "https://github.com/shivammittal2403/TraceAtlas-Automator"
ROOT_GUIDES = ("README.md", "EMPLOYEES_README.md", "EMPLOYEE_INPUTS.md", "OSINT_README.md")
MAX_FILE_BYTES = 2 * 1024 * 1024

# Ordered categories. The first rule that matches a repository path wins.
CATEGORIES = [
    ("start", "Start here", "Overview, current status and the fastest way in."),
    ("employees", "AI employees & workforce", "Specialist employees, coordination, agents, prompts and models."),
    ("domains", "Domain employee procedures", "One procedure per managed OSINT discipline."),
    ("sources", "Sources & collection", "Source fabric, live connectors, qualification and collection engines."),
    ("analysis", "Analysis & evidence", "Evidence custody, entities, graphs, timelines, verification and CTI."),
    ("integrations", "Integrations & tools", "Upstream tools, connectors, packages and capability contracts."),
    ("architecture", "Architecture & data", "System design, data model, APIs and deployment topology."),
    ("operations", "Security & operations", "Security, privacy, deployment, runbooks and governance."),
    ("program", "Program, roadmap & audits", "Roadmaps, maturity, gap analyses, audits and session reports."),
    ("reference", "Reference", "Everything else."),
]
START = {"docs/AI_EMPLOYEES_GUIDE.md", "docs/README.md", "docs/CURRENT_STATE.md", "docs/FEATURES.md",
         "docs/USE_CASES.md", "docs/USER_FLOW.md", "docs/WORKFLOW.md", "docs/PRD.md", *ROOT_GUIDES}
START_ORDER = ["docs/AI_EMPLOYEES_GUIDE.md", "README.md", "docs/README.md", "docs/CURRENT_STATE.md",
               "EMPLOYEES_README.md", "EMPLOYEE_INPUTS.md", "OSINT_README.md", "docs/FEATURES.md",
               "docs/USE_CASES.md", "docs/USER_FLOW.md", "docs/WORKFLOW.md", "docs/PRD.md"]
RULES = [
    ("domains", r"^docs/managed140/domains/"),
    ("employees", r"^docs/(managed140/|AI_|AGENT|AUTONOMOUS_|DISCIPLINE_|OLLAMA_|QUERY_EMPLOYEE|WORKFORCE_|"
                  r"PROMPT_REGISTRY|MODEL_ROUTING|MEMORY|NEXT_BEST_ACTION|EXTERNAL_|PERSON_OSINT)"),
    ("program", r"^docs/(program/|audit/|ROADMAP|PHASES|COMPETITIVE_ROADMAP|MIGRATION_PLAN|MATURITY_|"
                r"ACCEPTANCE_GATES|GAP_ANALYSIS|VERIFIED_GAP|COMPLETION_AUDIT|UPSTREAM_REVIEW|REMEDIATION_|"
                r"IMPLEMENTATION_REPORT|BLUEPRINT_|[A-Z_]*LEDGER)"),
    ("integrations", r"^docs/(integrations/|third_party/|packages/|INTEGRATIONS|CAPABILITY_MATRIX|.*_INTEGRATION|"
                     r"OPENCTI_|API_MEGA_LIST|WORKER_INTEGRATIONS|SUPPLIED_INTEGRATION|ZIP_INTEGRATION|COLRF_)"),
    ("sources", r"^docs/(sources/|SOURCE_|LIVE_SOURCE|INTELLIGENCE_HUB|INTELLIGENCE_SUITE|CONNECTOR_SDK|"
                r"COUNTRY_PACKS|DARKINT|DATASET_INTELLIGENCE|SPIDER_ENGINE|TOOL_FABRIC|RESEARCH_ENGINE|"
                r"RECON_HTML|METHOD_COVERAGE)"),
    ("analysis", r"^docs/(evidence/|EVIDENCE_|ENTITY_|FUSION|MEDIA_FUSION|GRAPH_MODEL|KNOWLEDGE_GRAPH|"
                 r"TIMELINE_ENGINE|PATTERN_ENGINE|VERIFICATION_ENGINE|INFORMATION_GAP|COMPETING_HYPOTHESES|"
                 r"REPLAY|GOLDEN_INVESTIGATIONS|CTI_|MALWARE_ANALYSIS|UNIVERSAL_INTELLIGENCE)"),
    ("architecture", r"^docs/(supabase/|worker/|modules/|project/|schemas/|ARCHITECTURE|PRODUCTION_ARCHITECTURE|"
                     r"MCP_ARCHITECTURE|DATA_MODEL|DATABASE_SCHEMA|API\.md|DESIGN|DOCS_SITE)"),
    ("operations", r"^docs/(SECURITY|THREAT_MODEL|PRIVACY|RESPONSIBLE_AI|SENSITIVE_WORKFLOWS|DEPLOYMENT|"
                   r"ENTERPRISE_SINGLE_IP|RUNBOOK|DISASTER_RECOVERY|OBSERVABILITY|COST_CONTROL|FAILURE_HANDLING|"
                   r"SUPPLY_CHAIN|CHANGE_CONTROL|REPOSITORY_GOVERNANCE|RULES|TEST_STRATEGY|AGENTS)"),
]
TITLE_OVERRIDES = {
    "README.md": "Project README",
    "docs/README.md": "Documentation index",
    "docs/CURRENT_STATE.md": "Current state (latest first)",
    "docs/AI_EMPLOYEES_GUIDE.md": "AI Employees Guide",
}
LINK = re.compile(r"(!?)\[((?:[^\[\]]|\[[^\]]*\])*)\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
FENCE = re.compile(r"^(```|~~~)")


def categorize(path: str) -> str:
    if path in START:
        return "start"
    for key, pattern in RULES:
        if re.match(pattern, path):
            return key
    return "reference"


def split_frontmatter(text: str) -> tuple[dict[str, str], str]:
    if not text.startswith("---\n"):
        return {}, text
    end = text.find("\n---", 4)
    if end < 0:
        return {}, text
    meta = {}
    for line in text[4:end].splitlines():
        if ":" in line and not line.startswith((" ", "-")):
            key, value = line.split(":", 1)
            meta[key.strip()] = value.strip().strip("'\"")
    return meta, text[end + 4:].lstrip("\n")


def strip_code(text: str) -> str:
    out, fenced = [], False
    for line in text.splitlines():
        if FENCE.match(line.strip()):
            fenced = not fenced
            continue
        if not fenced:
            out.append(line)
    return "\n".join(out)


def plain(text: str) -> str:
    text = re.sub(r"!\[[^\]]*\]\([^)]*\)", " ", text)
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"<[^>]{1,200}>", " ", text)
    text = re.sub(r"[`*_>#|~]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def slugify(text: str) -> str:
    # Mirrors markdown.js so heading anchors match between build and browser.
    value = plain(text).lower()
    value = re.sub(r"[^\w\- ]+", "", value, flags=re.UNICODE)
    return re.sub(r"\s+", "-", value.strip()) or "section"


def title_for(path: str, meta: dict[str, str], body: str) -> str:
    if path in TITLE_OVERRIDES:
        return TITLE_OVERRIDES[path]
    match = re.search(r"^#\s+(.+?)\s*#*\s*$", strip_code(body), re.M)
    if path.startswith("docs/packages/openosint/") and match:
        return "OpenOSINT · " + plain(match.group(1))[:120]
    if path.startswith("docs/managed140/domains/"):
        return Path(path).parent.name + " procedure"
    if match:
        return plain(match.group(1))[:140]
    if meta.get("title"):
        return meta["title"][:140]
    return Path(path).stem.replace("_", " ").title()


def summary_for(body: str) -> str:
    for block in re.split(r"\n\s*\n", strip_code(body)):
        block = block.strip()
        if not block or block.startswith(("#", "|", "<", "---", "- ", "* ", "1.")):
            continue
        text = plain(block)
        if len(text) > 40:
            return text[:220] + ("…" if len(text) > 220 else "")
    return ""


def headings_for(body: str) -> list[dict[str, object]]:
    rows, seen = [], {}
    for line in strip_code(body).splitlines():
        match = re.match(r"^(#{1,6})\s+(.+?)\s*#*\s*$", line)
        if not match:
            continue
        text = plain(match.group(2))
        slug = slugify(match.group(2))
        seen[slug] = seen.get(slug, 0) + 1
        if seen[slug] > 1:
            slug = f"{slug}-{seen[slug] - 1}"
        if len(match.group(1)) in (2, 3):  # ids dedupe across all levels, as in markdown.js
            rows.append({"level": len(match.group(1)), "text": text[:120], "id": slug})
    return rows[:80]


def resolve_links(path: str, body: str, known: set[str]) -> tuple[list[str], list[str]]:
    internal, broken = set(), set()
    base = posixpath.dirname(path)
    for match in LINK.finditer(strip_code(body)):
        target = match.group(3)
        if re.match(r"^(?:[a-z][a-z0-9+.-]*:|#|//)", target, re.I):
            continue
        file_part = target.split("#", 1)[0].split("?", 1)[0]
        if not file_part:
            continue
        resolved = posixpath.normpath(posixpath.join(base, file_part))
        if resolved in known:
            internal.add(resolved)
        elif not (ROOT / resolved).exists():
            broken.add(target)
    return sorted(internal), sorted(broken)


def collect() -> list[Path]:
    files = sorted(p for p in (ROOT / "docs").rglob("*.md") if p.is_file() and not p.is_symlink())
    files += [ROOT / name for name in ROOT_GUIDES if (ROOT / name).is_file()]
    return files


def build(output: Path) -> dict[str, object]:
    files = collect()
    known = {p.relative_to(ROOT).as_posix() for p in files}
    docs, search = [], []
    for file in files:
        rel = file.relative_to(ROOT).as_posix()
        raw = file.read_bytes()
        if len(raw) > MAX_FILE_BYTES:
            raise ValueError("Document exceeds the size limit: " + rel)
        text = raw.decode("utf-8", errors="replace").replace("\r\n", "\n")
        meta, body = split_frontmatter(text)
        internal, broken = resolve_links(rel, body, known)
        words = len(plain(strip_code(body)).split())
        doc = {
            "path": rel,
            "title": title_for(rel, meta, body),
            "category": categorize(rel),
            "summary": summary_for(body),
            "headings": headings_for(body),
            "words": words,
            "minutes": max(1, round(words / 220)),
            "links": internal,
            "broken_links": broken,
            "sha256": hashlib.sha256(raw).hexdigest(),
        }
        docs.append(doc)
        search.append({"path": rel, "text": plain(strip_code(body)).lower()[:60000]})
        destination = output / "content" / rel
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(raw)

    order = {path: index for index, path in enumerate(START_ORDER)}
    category_index = {key: index for index, (key, _, _) in enumerate(CATEGORIES)}
    docs.sort(key=lambda d: (category_index[d["category"]], order.get(d["path"], 999), d["title"].lower(), d["path"]))
    counts = {key: sum(1 for d in docs if d["category"] == key) for key, _, _ in CATEGORIES}
    manifest = {
        "schema": "traceatlas.docs-site.v1",
        "repository": REPO_URL,
        "home": "docs/AI_EMPLOYEES_GUIDE.md",
        "categories": [{"id": key, "title": title, "description": text, "count": counts[key]}
                       for key, title, text in CATEGORIES if counts[key]],
        "documents": docs,
        "totals": {"documents": len(docs), "words": sum(d["words"] for d in docs)},
    }
    (output / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, separators=(",", ":")) + "\n",
                                          encoding="utf-8")
    (output / "search-index.json").write_text(json.dumps(search, ensure_ascii=False, separators=(",", ":")) + "\n",
                                              encoding="utf-8")
    return manifest


def _generated(directory: Path) -> dict[str, bytes]:
    files = {}
    for name in ("manifest.json", "search-index.json"):
        if (directory / name).is_file():
            files[name] = (directory / name).read_bytes()
    content = directory / "content"
    if content.is_dir():
        for path in content.rglob("*"):
            if path.is_file():
                files[path.relative_to(directory).as_posix()] = path.read_bytes()
    return files


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="Fail if generated site data is out of date")
    args = parser.parse_args(argv)
    if args.check:
        with tempfile.TemporaryDirectory() as temp:
            manifest = build(Path(temp))
            expected, actual = _generated(Path(temp)), _generated(SITE)
        if expected != actual:
            stale = sorted(set(expected) ^ set(actual) | {k for k in expected if actual.get(k) != expected[k]})
            print(json.dumps({"status": "STALE", "files": stale[:20], "fix": "python scripts/build_docs_site.py"}))
            return 1
        print(json.dumps({"status": "CURRENT", "documents": manifest["totals"]["documents"]}))
        return 0
    if (SITE / "content").exists():
        shutil.rmtree(SITE / "content")
    SITE.mkdir(parents=True, exist_ok=True)
    manifest = build(SITE)
    broken = sum(len(d["broken_links"]) for d in manifest["documents"])
    print(json.dumps({"status": "BUILT", "documents": manifest["totals"]["documents"],
                      "words": manifest["totals"]["words"], "broken_links": broken,
                      "categories": {c["id"]: c["count"] for c in manifest["categories"]}}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
