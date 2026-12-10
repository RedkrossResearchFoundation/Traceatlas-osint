"""Readiness doctor, specialist lookup and console access for the 140 OSINT employees."""
from __future__ import annotations

import http.client
import io
import json
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from traceatlas.employee.console import make_server
from traceatlas.workforce import employee_readiness as staff
from traceatlas.workforce.discipline_cli import main as employees_cli


def _no_network(*args, **kwargs):
    raise AssertionError("Employee analysis attempted a network connection")


class ReadinessTests(unittest.TestCase):
    def test_doctor_runs_every_employee_offline(self):
        with patch("socket.create_connection", _no_network):
            report = staff.doctor(probe_ollama=False)
        self.assertEqual(report["status"], "READY", report["checks"])
        self.assertEqual(report["employees"], 140)
        self.assertEqual(report["groups"], 10)
        self.assertEqual(report["recipe_failures"], [])
        self.assertEqual(sum(report["recipe_status_counts"].values()), 140)
        offline = next(c for c in report["checks"] if c["check"] == "offline-guarantee")
        self.assertEqual(offline["status"], "PASS")
        # Optional pieces never make the core NOT_READY.
        self.assertTrue(all(c["required"] is False for c in report["checks"] if c["status"] == "WARN"))

    def test_every_employee_has_a_plain_language_profile(self):
        rows = staff.roster()
        self.assertEqual(len(rows), 140)
        for row in rows:
            with self.subTest(discipline=row["discipline"]):
                self.assertTrue(row["method"].strip())
                self.assertNotEqual(row["method"], "Analyze supplied " + row["discipline"] + " records")

    def test_find_suggests_relevant_specialists(self):
        cases = {
            "phone number used by a scam caller": "PHONEINT",
            "who owns this company": "CORPINT",
            "telegram channel": "MESSENGERINT",
            "bitcoin wallet": "CRYPTOINT",
            "ship went dark": "MARITIMEINT",
            "check the domain history": "DOMAININT",
        }
        labels = {row["discipline"] for row in staff.roster()}
        for query, expected in cases.items():
            with self.subTest(query=query):
                matches = [m["discipline"] for m in staff.find_employees(query)["matches"]]
                self.assertEqual(matches[0], expected)
                self.assertLessEqual(set(matches), labels)
        with self.assertRaises(ValueError):
            staff.find_employees("x")

    def test_synonyms_only_name_real_employees(self):
        labels = {row["discipline"] for row in staff.roster()}
        self.assertLessEqual({label for group in staff.SYNONYMS.values() for label in group}, labels)

    def test_sample_rejects_unsafe_labels(self):
        self.assertEqual(staff.load_recipe("dnsint")["discipline"], "DNSINT")
        for bad in ("../etc/passwd", "DNS INT", ""):
            with self.assertRaises(ValueError):
                staff.load_recipe(bad)

    def test_cli_doctor_and_find(self):
        output = io.StringIO()
        with redirect_stdout(output):
            code = employees_cli(["doctor", "--no-ollama"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output.getvalue())["status"], "READY")
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(employees_cli(["find", "crypto", "wallet"]), 0)
        self.assertEqual(json.loads(output.getvalue())["matches"][0]["discipline"], "CRYPTOINT")


class ConsoleEmployeeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.server = make_server(Path(self.tmp.name), port=0, enabled=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def request(self, method, path, body=None, csrf=""):
        con = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=30)
        headers = {"Host": "127.0.0.1:" + str(self.server.server_port)}
        payload = None if body is None else json.dumps(body).encode()
        if payload is not None:
            headers["Content-Type"] = "application/json"
            headers["X-TraceAtlas-CSRF"] = csrf
        con.request(method, path, body=payload, headers=headers)
        response = con.getresponse()
        raw = response.read()
        con.close()
        kind = response.headers.get("Content-Type", "")
        return response.status, (json.loads(raw) if kind.startswith("application/json") else raw)

    def test_pages_roster_find_sample_and_procedure(self):
        for path in ("/employees", "/employees.js"):
            status, data = self.request("GET", path)
            self.assertEqual(status, 200)
            self.assertTrue(data)
        status, roster = self.request("GET", "/api/employees")
        self.assertEqual(status, 200)
        self.assertEqual(len(roster["employees"]), 140)
        status, found = self.request("GET", "/api/employees/find?q=domain+history")
        self.assertEqual(found["matches"][0]["discipline"], "DOMAININT")
        status, sample = self.request("GET", "/api/employees/sample?discipline=DNSINT")
        self.assertEqual((status, sample["discipline"]), (200, "DNSINT"))
        status, guide = self.request("GET", "/api/employees/procedure?discipline=DNSINT")
        self.assertEqual(status, 200)
        self.assertIn("DNSINT", guide["markdown"])
        self.assertEqual(self.request("GET", "/api/employees/sample?discipline=../x")[0], 400)

    def test_analyze_requires_session_and_authorization_and_stays_offline(self):
        _, sample = self.request("GET", "/api/employees/sample?discipline=DNSINT")
        body = {"discipline": "DNSINT", "input": sample, "authorized": True}
        self.assertEqual(self.request("POST", "/api/employees/analyze", body)[0], 403)
        _, session = self.request("GET", "/api/session")
        token = session["csrf_token"]
        self.assertEqual(self.request("POST", "/api/employees/analyze", {**body, "authorized": False}, token)[0], 400)
        self.assertEqual(self.request("POST", "/api/employees/analyze", {**body, "discipline": "PHONEINT"}, token)[0], 400)
        self.assertEqual(self.request("POST", "/api/employees/analyze", {**body, "discipline": "NOPEINT"}, token)[0], 400)
        with patch("urllib.request.urlopen", _no_network), patch("http.client.HTTPSConnection.connect", _no_network):
            status, result = self.request("POST", "/api/employees/analyze", body, token)
        self.assertEqual(status, 200)
        self.assertEqual(result["status"], "ANALYSIS_COMPLETE")
        self.assertTrue(result["findings"])
        self.assertEqual((result["network_calls"], result["model_calls"]), (0, 0))
        self.assertTrue(result["requires_human_review"])


if __name__ == "__main__":
    unittest.main()
