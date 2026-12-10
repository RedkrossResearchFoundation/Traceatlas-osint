"""Single-user loopback console for the local autonomous investigator."""
from __future__ import annotations

import io
import json
import os
import re
import secrets
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from ..engine import Engine
from ..policy import PolicyError
from ..filesystem import path_component
from ..workforce.service import workforce_enabled
from .autonomous import AutonomousInvestigator
from .vendor_library import shared_library, ollama_status
from .agent_runtime import AgentMemory, LocalAIEmployee, ToolRegistry


def make_server(workspace: Path, port=8765, *, enabled=None):
    enabled = workforce_enabled() if enabled is None else enabled
    if not enabled:
        raise PolicyError("Set TRACEATLAS_WORKFORCE_ENABLED=1 before starting the console")
    token = secrets.token_urlsafe(32)
    # The reverse proxy proves its internal origin with a per-deployment secret.
    # Without it the original direct loopback-only single-user mode remains.
    gateway_token = os.environ.get("TRACEATLAS_CONSOLE_GATEWAY_TOKEN", "")
    gateway_origin = os.environ.get("TRACEATLAS_CONSOLE_GATEWAY_ORIGIN", "")
    if gateway_token and (len(gateway_token) < 32 or len(gateway_token) > 256
                          or any(c.isspace() for c in gateway_token)):
        raise PolicyError("Gateway token must be 32-256 non-whitespace characters")
    if gateway_origin and not gateway_token:
        raise PolicyError("Gateway origin requires a configured internal token")
    if gateway_token and gateway_origin != "http://127.0.0.1:8780":
        raise PolicyError("Gateway origin must name the dedicated local loopback gateway")
    jobs_lock = threading.Lock()
    agent_lock = threading.Lock()
    active = set()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass  # Case identifiers, objectives and URLs do not enter HTTP logs.

        def respond(self, status, value, content_type="application/json"):
            raw = json.dumps(value).encode() if content_type == "application/json" else value
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'")
            self.end_headers()
            self.wfile.write(raw)

        def validate_origin(self):
            expected = f"127.0.0.1:{self.server.server_port}"
            if self.headers.get("Host") != expected:
                raise PolicyError("Use the displayed 127.0.0.1 console URL")
            if gateway_token:
                supplied = self.headers.get("X-TraceAtlas-Internal-Token", "")
                if not secrets.compare_digest(supplied, gateway_token):
                    raise PolicyError("Missing gateway authentication")
            origin = self.headers.get("Origin")
            allowed_origins = {"http://" + expected}
            if gateway_token:
                allowed_origins.add(gateway_origin)
            if origin and origin not in allowed_origins:
                raise PolicyError("Cross-origin access rejected")

        def do_GET(self):
            engine = None
            try:
                self.validate_origin()
                url = urlsplit(self.path)
                if url.path == "/":
                    raw = (Path(__file__).parent / "static" / "console.html").read_bytes()
                    return self.respond(200, raw, "text/html; charset=utf-8")
                if url.path == "/api/session":
                    return self.respond(200, {"csrf_token": token})
                if url.path in {"/agent", "/agent.js", "/agent.css"}:
                    static = Path(__file__).parent / "static"
                    name, kind = {
                        "/agent": ("agent.html", "text/html; charset=utf-8"),
                        "/agent.js": ("agent.js", "application/javascript; charset=utf-8"),
                        "/agent.css": ("agent.css", "text/css; charset=utf-8"),
                    }[url.path]
                    return self.respond(200, (static / name).read_bytes(), kind)
                if url.path == "/api/agent/tools":
                    return self.respond(200, {
                        "schema": "traceatlas.local-employee.tools.v1",
                        "tools": ToolRegistry.manifest(),
                        "source_collection": "separate-explicit-authorized-investigation",
                        "max_steps": 5,
                    })
                if url.path in {"/api/agent/documents", "/api/agent/run"}:
                    params = parse_qs(url.query)
                    case = path_component(params.get("case", [""])[0])
                    engine = Engine(workspace)
                    if not engine.db.get_case(case):
                        raise ValueError("Unknown case")
                    memory = AgentMemory(workspace)
                    if url.path == "/api/agent/documents":
                        return self.respond(200, memory.list_documents(case))
                    return self.respond(200, memory.get_run(case, params.get("id", [""])[0]))
                if url.path in {"/employees", "/employees.js"}:
                    static = Path(__file__).parent / "static"
                    name, kind = {
                        "/employees": ("employees.html", "text/html; charset=utf-8"),
                        "/employees.js": ("employees.js", "application/javascript; charset=utf-8"),
                    }[url.path]
                    return self.respond(200, (static / name).read_bytes(), kind)
                if url.path in {"/api/employees", "/api/employees/find", "/api/employees/sample",
                                "/api/employees/procedure"}:
                    from ..workforce import employee_readiness as staff
                    params = parse_qs(url.query)
                    if url.path == "/api/employees":
                        return self.respond(200, {"schema": "traceatlas.discipline.roster.v1",
                                                  "employees": staff.roster()})
                    if url.path == "/api/employees/find":
                        return self.respond(200, staff.find_employees(params.get("q", [""])[0]))
                    label = params.get("discipline", [""])[0].strip().upper()
                    if label not in {row["discipline"] for row in staff.roster()}:
                        raise ValueError("Unknown employee")
                    if url.path == "/api/employees/sample":
                        recipe = staff.load_recipe(label)
                        if recipe is None:
                            return self.respond(404, {"error": "No sample input in this installation"})
                        return self.respond(200, recipe)
                    from ..workforce.discipline_skills import get_skill_guide
                    return self.respond(200, get_skill_guide(label))
                if url.path == "/library.js":
                    raw = (Path(__file__).parent / "static" / "library.js").read_bytes()
                    return self.respond(200, raw, "application/javascript; charset=utf-8")
                if url.path == "/api/library/status":
                    return self.respond(200, shared_library().status())
                if url.path == "/api/ollama/status":
                    return self.respond(200, ollama_status())
                if url.path == "/api/library/search":
                    params = parse_qs(url.query)
                    query = params.get("q", [""])[0]
                    kind = params.get("kind", ["all"])[0]
                    limit = int(params.get("limit", ["12"])[0])
                    return self.respond(200, shared_library().search(query, kind=kind, limit=limit))
                if url.path == "/api/library/reference":
                    params = parse_qs(url.query)
                    return self.respond(200, shared_library().reference(params.get("ref", [""])[0]))
                if url.path not in {"/api/cases", "/api/investigation"}:
                    return self.respond(404, {"error": "Not found"})
                engine = Engine(workspace)
                if url.path == "/api/cases":
                    cases = [dict(r) for r in engine.db.conn.execute("SELECT id,title,purpose FROM cases ORDER BY created_at DESC LIMIT 100")]
                    return self.respond(200, {"cases": cases})
                query = parse_qs(url.query)
                service = AutonomousInvestigator(engine.db, workspace, enabled=enabled)
                result = service.get(query.get("case", [""])[0], query.get("id", [""])[0])
                return self.respond(200, result)
            except (PolicyError, ValueError, KeyError):
                self.respond(400, {"error": "Invalid request, case or investigation"})
            except Exception:
                self.respond(500, {"error": "Local storage error; inspect the case before retrying"})
            finally:
                if engine:
                    engine.close()

        def do_POST(self):
            engine = None
            try:
                # Consume only a bounded, framed body before rejecting headers.
                # Closing with unread client bytes can discard the 403 response
                # on Windows. Parsing and storage still follow origin/CSRF checks.
                self.connection.settimeout(5)
                lengths = self.headers.get_all('Content-Length', [])
                if self.headers.get('Transfer-Encoding') or len(lengths) != 1 or not re.fullmatch(r'[0-9]{1,5}', lengths[0]):
                    raise ValueError('Invalid request framing')
                length = int(lengths[0])
                limit = {"/api/agent/document": 49152, "/api/employees/analyze": 98304}.get(self.path, 16384)
                if not 0 < length <= limit:
                    raise ValueError('Invalid body size')
                raw_body = self.rfile.read(length)
                if len(raw_body) != length:
                    raise ValueError('Incomplete request body')
                self.validate_origin()
                if not secrets.compare_digest(self.headers.get("X-TraceAtlas-CSRF", ""), token):
                    return self.respond(403, {"error": "Invalid console session"})
                if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                    raise ValueError("JSON required")
                body = json.loads(raw_body)
                if not isinstance(body, dict):
                    raise ValueError("Object required")
                if self.path == "/api/employees/analyze":
                    # Offline, non-persistent analysis of analyst-supplied records.
                    if body.get("authorized") is not True:
                        raise PolicyError("Confirm you are authorized to analyze these records")
                    from ..workforce.discipline_engines import invoke_employee
                    from ..workforce.employee_readiness import roster
                    label = str(body.get("discipline", "")).strip().upper()
                    if label not in {row["discipline"] for row in roster()}:
                        raise ValueError("Unknown employee")
                    data = body.get("input")
                    if not isinstance(data, dict):
                        raise ValueError("Input must be a JSON object")
                    if data.get("discipline", label) != label:
                        raise ValueError("Input discipline differs from the selected employee")
                    data = {**data, "discipline": label}
                    data.setdefault("task_id", "console-" + label.lower())
                    if not agent_lock.acquire(blocking=False):
                        return self.respond(409, {"error": "Another local AI task is running"})
                    try:
                        result = invoke_employee(data)
                    finally:
                        agent_lock.release()
                    return self.respond(200, result)
                if self.path == "/api/library/plan":
                    result = shared_library().plan(
                        body.get("objective"), model=body.get("model") or "qwen2.5:7b",
                        use_ollama=body.get("use_ollama") is True)
                    return self.respond(200, result)
                engine = Engine(workspace)
                service = AutonomousInvestigator(engine.db, workspace, enabled=enabled)
                case = path_component(body.get("case_id", ""))
                if self.path in {"/api/agent/document", "/api/agent/edge", "/api/agent/run"}:
                    if not engine.db.get_case(case) or body.get("authorized") is not True:
                        raise PolicyError("Existing case and explicit analyst authorization required")
                    employee = LocalAIEmployee(workspace)
                    if self.path == "/api/agent/document":
                        result = employee.memory.add_document(case, body.get("title"), body.get("text"))
                        return self.respond(201, result)
                    if self.path == "/api/agent/edge":
                        result = employee.memory.add_edge(case, body.get("document_id"),
                            body.get("subject"), body.get("predicate"), body.get("object"))
                        return self.respond(201, result)
                    if not agent_lock.acquire(blocking=False):
                        return self.respond(409, {"error": "Another local AI task is running"})
                    try:
                        result = employee.run(case, body.get("objective"),
                            model=body.get("model") or "qwen2.5:7b",
                            max_steps=body.get("max_steps", 3),
                            allowed_tools=body.get("allowed_tools"))
                    finally:
                        agent_lock.release()
                    return self.respond(200, result)
                if self.path == "/api/cases":
                    if not isinstance(case, str) or not re.fullmatch(r"[A-Za-z0-9_-]{2,64}", case):
                        raise ValueError("Invalid case identifier")
                    title, purpose = body.get("title"), body.get("purpose")
                    if not isinstance(title, str) or not 2 <= len(title) <= 160 or not isinstance(purpose, str) or not 10 <= len(purpose) <= 1000:
                        raise ValueError("Case title and lawful purpose are required")
                    engine.db.create_case(case, title, purpose)
                    return self.respond(201, {"case_id": case})
                if self.path in {"/api/investigate", "/api/resume"}:
                    with jobs_lock:
                        if active:
                            return self.respond(409, {"error": "One investigation is already running in this console"})
                        if self.path == "/api/investigate":
                            # HTTP input never supplies a local filesystem seed.
                            # The legacy local CLI retains explicit file/path use.
                            seeds = body.get("seeds")
                            kinds = {k: k for k in ("domain", "ip", "username", "hash", "cve", "doi", "package")}
                            if not isinstance(seeds, list) or not 1 <= len(seeds) <= 8:
                                raise PolicyError("One to eight supported public identifiers are required")
                            normalized = []
                            for seed in seeds:
                                if not isinstance(seed, dict) or seed.get("type") not in kinds:
                                    raise PolicyError("Local filesystem seeds are not accepted by the console")
                                normalized.append({"type": kinds[seed["type"]], "value": seed.get("value")})
                            current = service.create(case, body.get("objective"), normalized,
                                actor=body.get("actor"), authorized=body.get("authorized") is True,
                                attestations=body.get("attestations"), subject_type=body.get("subject_type", "asset"),
                                subject_label=body.get("subject_label", ""), max_actions=body.get("max_actions", 8),
                                runtime_seconds=body.get("runtime_seconds", 120), model=body.get("model") or None,
                                source_fabric=body.get("source_fabric") is True,
                                agentic_ollama=body.get("agentic_ollama") is True)
                        else:
                            current = service.get(case, body.get("investigation_id", ""))
                            if not body.get("authorized") is True or body.get("actor") != current["manifest"]["actor"]:
                                raise PolicyError("The authorizing analyst is required")
                        identifier = current["id"]
                        active.add(identifier)
                    def run():
                        worker = None
                        try:
                            worker = Engine(workspace)
                            AutonomousInvestigator(worker.db, workspace, enabled=enabled).run(case, identifier,
                                actor=body.get("actor"), authorized=body.get("authorized") is True, resume=True)
                        except Exception as exc:
                            if worker:
                                # Pre-dispatch errors also need a visible, resumable checkpoint.
                                worker.db.conn.execute("UPDATE autonomous_investigations SET status='interrupted' WHERE id=? AND status='ready'", (identifier,))
                                worker.db.conn.commit()
                                AutonomousInvestigator(worker.db, workspace, enabled=enabled)._event(
                                    identifier, "console_worker_stopped", {"error_type": type(exc).__name__})
                        finally:
                            if worker:
                                worker.close()
                            with jobs_lock:
                                active.discard(identifier)
                    threading.Thread(target=run, daemon=True).start()
                    return self.respond(202, {"investigation_id": identifier, "case_id": case})
                if self.path == "/api/cancel":
                    current = service.cancel(case, body.get("investigation_id", ""), actor=body.get("actor"), authorized=body.get("authorized") is True)
                    return self.respond(200, {"cancel_requested": bool(current["cancel_requested"])})
                if self.path == "/api/export":
                    result = service.export(case, body.get("investigation_id", ""), workspace / "reports")
                    folder = Path(result["directory"])
                    output = io.BytesIO()
                    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
                        for path in folder.rglob("*"):
                            if path.is_file():
                                archive.write(path, path.relative_to(folder).as_posix())
                    return self.respond(200, output.getvalue(), "application/zip")
                self.respond(404, {"error": "Not found"})
            except (PolicyError, ValueError, KeyError, TypeError) as exc:
                self.respond(400, {"error": str(exc)[:250]})
            except Exception:
                self.respond(500, {"error": "Local operation failed; inspect saved status before retrying"})
            finally:
                if engine:
                    engine.close()

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def serve(workspace, port=8765):
    server = make_server(Path(workspace), port)
    print(f"TraceAtlas local investigation console: http://127.0.0.1:{server.server_port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
