"""One-command readiness check and lookup for the OSINT discipline employees.

``doctor()`` answers "can every AI employee actually work on this machine?" by
running each employee over its synthetic recipe offline, validating the
Markdown procedures, and reporting optional pieces (workforce flag, local
Ollama, console assets) separately from required ones. It never contacts an
external service; the only network probe is the loopback Ollama health check.

``find_employees()`` ranks employees for a plain-language need ("phone number",
"domain history") so an analyst can pick the right specialist.
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any

from .discipline_engines import invoke_employee
from .discipline_registry import employee_catalog

MAX_RECIPE_BYTES = 512 * 1024
RECIPE_DIR = "examples/employees/recipes"

# Everyday words analysts use, mapped to discipline labels. Extends matching
# beyond the label and the analyzer description.
SYNONYMS: dict[str, tuple[str, ...]] = {
    "phone": ("PHONEINT",),
    "mobile": ("PHONEINT", "MOBILEINT"),
    "email": ("EMAILINT", "MAILINT", "BREACHINT"),
    "mail": ("EMAILINT", "MAILINT"),
    "username": ("USERNAMEINT", "SOCMINT", "IDENTITYINT"),
    "handle": ("USERNAMEINT", "SOCMINT"),
    "account": ("USERNAMEINT", "IDENTITYINT", "PERSONAINT"),
    "social": ("SOCMINT", "USERNAMEINT", "FORUMINT"),
    "telegram": ("MESSENGERINT",),
    "whatsapp": ("MESSENGERINT",),
    "domain": ("DOMAININT", "DNSINT", "CERTINT"),
    "whois": ("DOMAININT",),
    "website": ("WEBINT", "DOMAININT", "ARCHIVEINT"),
    "dns": ("DNSINT",),
    "ip": ("IPINT", "ASNINT", "BGPINT"),
    "server": ("HOSTINT", "INFRAINT", "IPINT"),
    "certificate": ("CERTINT", "TLSINT"),
    "image": ("IMINT", "GEOINT", "METADATAINT"),
    "photo": ("IMINT", "GEOINT", "METADATAINT"),
    "video": ("VIDINT", "IMINT"),
    "audio": ("AUDINT",),
    "location": ("GEOINT", "ADDRESSINT"),
    "address": ("ADDRESSINT", "PROPERTYINT"),
    "map": ("GEOINT",),
    "company": ("CORPINT", "ORGINT", "OWNERSHIPINT"),
    "business": ("CORPINT", "ORGINT"),
    "owner": ("OWNERSHIPINT", "CORPINT"),
    "money": ("FININT", "CRYPTOINT", "PAYMENTINT"),
    "payment": ("PAYMENTINT", "FRAUDINT"),
    "crypto": ("CRYPTOINT",),
    "bitcoin": ("CRYPTOINT",),
    "wallet": ("CRYPTOINT",),
    "breach": ("BREACHINT", "EXPOSUREINT", "CREDINT"),
    "leak": ("BREACHINT", "EXPOSUREINT"),
    "password": ("CREDINT", "BREACHINT"),
    "malware": ("MALINT", "IOCINT"),
    "vulnerability": ("VULNINT", "EXPLOITINT", "CWEINT"),
    "cve": ("VULNINT", "EXPLOITINT"),
    "threat": ("CTI", "THREATACTORINT", "IOCINT"),
    "hacker": ("THREATACTORINT", "CAMPAIGNINT"),
    "incident": ("INCIDENTINT", "DFIRINT"),
    "log": ("LOGINT",),
    "news": ("NEWSINT", "NARRATIVEINT"),
    "fake": ("DISINFOINT", "MISINFOINT", "SCAMINT"),
    "rumour": ("MISINFOINT", "NARRATIVEINT"),
    "rumor": ("MISINFOINT", "NARRATIVEINT"),
    "propaganda": ("PROPINT", "DISINFOINT"),
    "scam": ("SCAMINT", "FRAUDINT"),
    "fraud": ("FRAUDINT", "SCAMINT"),
    "brand": ("BRANDINT", "REPUTATIONINT"),
    "ship": ("MARITIMEINT",),
    "vessel": ("MARITIMEINT",),
    "flight": ("AVIATIONINT",),
    "aircraft": ("AVIATIONINT",),
    "train": ("RAILINT",),
    "court": ("LEGALINT",),
    "law": ("LEGALINT", "REGINT"),
    "sanction": ("SANCTIONSINT",),
    "tender": ("PROCUREMENTINT", "CONTRACTINT"),
    "job": ("JOBINT",),
    "patent": ("PATENTINT", "IPRINT"),
    "paper": ("ACADEMICINT",),
    "document": ("DOCINT", "METADATAINT"),
    "pdf": ("DOCINT", "METADATAINT"),
    "code": ("CODEINT", "REPOINT"),
    "github": ("CODEINT", "REPOINT"),
    "package": ("PACKAGEINT", "DEPENDENCYINT", "SBOMINT"),
    "app": ("APPINT", "MOBILEINT"),
    "cloud": ("CLOUDINT",),
    "archive": ("ARCHIVEINT",),
    "timeline": ("TIMELINEINT", "EVENTINT"),
    "verify": ("VERIFICATIONINT", "CORROBORATIONINT", "PROVENANCEINT"),
    "source": ("SOURCEINT", "PROVENANCEINT", "TRUSTINT"),
    "dork": ("DORKINT", "SEARCHINT"),
    "search": ("SEARCHINT", "DORKINT"),
}


STOPWORDS = frozenset("""a an and are as at be by for from has have i in into is it its me my of on or our
that the their this to was we what which who with about find check review analyse analyze investigate
need want look please using""".split())


def repository_root() -> Path | None:
    candidate = Path(__file__).resolve().parents[3]
    return candidate if (candidate / RECIPE_DIR).is_dir() else None


def load_recipe(discipline: str) -> dict[str, Any] | None:
    """Return the synthetic sample input for one employee, if shipped."""
    label = str(discipline).strip().upper()
    if not re.fullmatch(r"[A-Z0-9]{2,40}", label):
        raise ValueError("Unknown discipline label")
    root = repository_root()
    if root is None:
        return None
    path = root / RECIPE_DIR / (label + ".json")
    if not path.is_file() or path.is_symlink():
        return None
    raw = path.read_bytes()
    if len(raw) > MAX_RECIPE_BYTES:
        raise ValueError("Recipe exceeds the bounded size")
    value = json.loads(raw)
    if not isinstance(value, dict) or value.get("discipline") != label:
        raise ValueError("Recipe identity does not match " + label)
    return value


def _profiles() -> dict[str, str]:
    path = Path(__file__).resolve().parent / "data" / "employee_profiles.json"
    try:
        return json.loads(path.read_text(encoding="utf-8")).get("descriptions", {})
    except (OSError, ValueError):
        return {}


def roster() -> list[dict[str, Any]]:
    """Compact, UI-friendly list of every employee."""
    profiles = _profiles()
    rows = []
    for row in employee_catalog()["employees"]:
        employee = row.get("employee") or {}
        rows.append({
            "discipline": row["discipline"],
            "group_id": row["group_id"],
            "group": row["group_name"],
            "name": employee.get("name") or row["discipline"],
            "method": row.get("analysis_method") or profiles.get(row["discipline"]) or employee.get("objective", ""),
            "implemented": bool(row["implemented"]),
            "collection_mode": row["collection_mode"],
            "escalates_on": list(employee.get("escalation_policy", [])),
            "prohibited": list(employee.get("prohibited_actions", [])),
        })
    return rows


def find_employees(query: str, limit: int = 8) -> dict[str, Any]:
    if not isinstance(query, str) or not 2 <= len(query.strip()) <= 300:
        raise ValueError("Describe the need in 2-300 characters")
    words = [w for w in re.findall(r"[a-z0-9]+", query.lower()) if len(w) > 1 and w not in STOPWORDS]
    boosted: dict[str, int] = {}
    for word in words:
        stem = word.rstrip("s") if len(word) > 3 else word
        for label in SYNONYMS.get(word, ()) + SYNONYMS.get(stem, ()):
            boosted[label] = boosted.get(label, 0) + 6
    scored = []
    for row in roster():
        haystack = " ".join((row["discipline"], row["name"], row["method"], row["group"])).lower()
        score = boosted.get(row["discipline"], 0)
        for word in words:
            if row["discipline"].lower().startswith(word):
                score += 5
            if re.search(r"\b" + re.escape(word), haystack):
                score += 2
        if score:
            scored.append((score, row["discipline"], row))
    scored.sort(key=lambda item: (-item[0], item[1]))
    if scored:  # drop incidental word hits once strong matches exist
        floor = max(2, scored[0][0] / 4)
        scored = [item for item in scored if item[0] >= floor]
    matches = [{"score": s, **{k: r[k] for k in ("discipline", "name", "group", "method")}}
               for s, _, r in scored[:max(1, min(int(limit), 25))]]
    return {"schema": "traceatlas.discipline.find.v1", "query": query.strip(), "matches": matches,
            "note": "Suggestions only; the analyst chooses the employee and supplies authorized records."}


def _check(name, ok, detail, *, required=True, fix=""):
    state = "PASS" if ok else ("FAIL" if required else "WARN")
    row = {"check": name, "status": state, "required": required, "detail": detail}
    if not ok and fix:
        row["fix"] = fix
    return row


def doctor(*, run_recipes: bool = True, probe_ollama: bool = True) -> dict[str, Any]:
    started = time.monotonic()
    checks = []
    catalog = employee_catalog()
    labels = [row["discipline"] for row in catalog["employees"]]
    checks.append(_check(
        "employee-catalog", catalog["implemented"] == catalog["requested"] and catalog["remaining"] == 0,
        f"{catalog['implemented']}/{catalog['requested']} employees implemented"))

    from .discipline_skills import skill_inventory
    skills = skill_inventory()
    checks.append(_check("discipline-procedures", skills["guides_available"] == skills["requested"],
                         f"{skills['guides_available']}/{skills['requested']} Markdown procedures validated"))
    from .coordination_skills import coordination_skill_inventory
    coordination = coordination_skill_inventory()
    checks.append(_check("manager-and-team-lead-procedures", coordination["validated"] == coordination["count"],
                         f"{coordination['validated']}/{coordination['count']} coordination procedures validated"))

    recipe_results: dict[str, int] = {}
    failures: list[dict[str, str]] = []
    network = models = 0
    if run_recipes:
        root = repository_root()
        if root is None:
            checks.append(_check("recipe-smoke-run", False, "Sample recipes are not shipped with this installation",
                                 required=False, fix="Run doctor from a source checkout to exercise every employee"))
        else:
            for label in labels:
                try:
                    recipe = load_recipe(label)
                    if recipe is None:
                        raise ValueError("recipe missing")
                    recipe.setdefault("task_id", "doctor-" + label.lower())
                    result = invoke_employee(recipe)
                    status = result["status"]
                    network += int(result.get("network_calls", 0) or 0)
                    models += int(result.get("model_calls", 0) or 0)
                    recipe_results[status] = recipe_results.get(status, 0) + 1
                    if status not in {"ANALYSIS_COMPLETE", "PARTIAL"}:
                        failures.append({"discipline": label, "error": status})
                    elif not result.get("findings"):
                        failures.append({"discipline": label, "error": "no cited findings"})
                except Exception as exc:  # report every employee, never stop early
                    failures.append({"discipline": label, "error": type(exc).__name__ + ": " + str(exc)[:160]})
            checks.append(_check("recipe-smoke-run", not failures,
                                 f"{len(labels) - len(failures)}/{len(labels)} employees produced cited findings "
                                 f"from their sample records", fix="See recipe_failures"))
            checks.append(_check("offline-guarantee", network == 0 and models == 0,
                                 f"{network} network and {models} model calls during analysis"))

    enabled = os.environ.get("TRACEATLAS_WORKFORCE_ENABLED") == "1"
    checks.append(_check("workforce-flag", enabled,
                         "TRACEATLAS_WORKFORCE_ENABLED=1 " + ("is set" if enabled else "is not set"),
                         required=False,
                         fix="Set TRACEATLAS_WORKFORCE_ENABLED=1 for persistent case tasks and the console"))
    static = Path(__file__).resolve().parents[1] / "employee" / "static"
    assets = all((static / name).is_file() for name in ("console.html", "employees.html", "employees.js"))
    checks.append(_check("console-assets", assets, "Local console pages " + ("present" if assets else "missing")))
    if probe_ollama:
        from ..employee.vendor_library import ollama_status
        status = ollama_status()
        detail = (f"Local Ollama reachable with {len(status['models'])} model(s)" if status["available"]
                  else "Local Ollama not reachable at " + status["endpoint"])
        checks.append(_check("local-ai-review", status["available"], detail, required=False,
                             fix="Optional: install Ollama and pull a model (e.g. qwen2.5:7b) for AI review drafts"))

    required_ok = all(c["status"] == "PASS" for c in checks if c["required"])
    return {
        "schema": "traceatlas.discipline.doctor.v1",
        "status": "READY" if required_ok else "NOT_READY",
        "employees": len(labels),
        "groups": len({row["group_id"] for row in catalog["employees"]}),
        "checks": checks,
        "recipe_status_counts": recipe_results,
        "recipe_failures": failures,
        "seconds": round(time.monotonic() - started, 2),
        "limitations": [
            "Sample recipes are synthetic; READY means the software works, not that any live source is qualified.",
            "Findings are drafts that require human review before use.",
        ],
    }
