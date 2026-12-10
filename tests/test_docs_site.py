"""The static documentation site covers every doc and stays in sync with docs/."""
from __future__ import annotations

import importlib.util
import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "public" / "docs"
SPEC = importlib.util.spec_from_file_location("build_docs_site", ROOT / "scripts" / "build_docs_site.py")
BUILDER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILDER)


class DocsSiteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads((SITE / "manifest.json").read_text(encoding="utf-8"))
        cls.paths = {doc["path"] for doc in cls.manifest["documents"]}

    def test_generated_data_is_current(self):
        output = io.StringIO()
        with redirect_stdout(output):
            code = BUILDER.main(["--check"])
        self.assertEqual(code, 0, "Run python scripts/build_docs_site.py: " + output.getvalue())

    def test_every_markdown_document_is_published(self):
        expected = {p.relative_to(ROOT).as_posix() for p in (ROOT / "docs").rglob("*.md")}
        expected |= {name for name in BUILDER.ROOT_GUIDES if (ROOT / name).is_file()}
        self.assertEqual(self.paths, expected)
        self.assertEqual(self.manifest["totals"]["documents"], len(expected))
        for path in self.paths:
            self.assertTrue((SITE / "content" / path).is_file(), path)

    def test_links_resolve_and_categories_are_populated(self):
        broken = {doc["path"]: doc["broken_links"] for doc in self.manifest["documents"] if doc["broken_links"]}
        self.assertEqual(broken, {})
        for doc in self.manifest["documents"]:
            self.assertLessEqual(set(doc["links"]), self.paths, doc["path"])
            self.assertTrue(doc["title"].strip(), doc["path"])
        ids = [c["id"] for c in self.manifest["categories"]]
        self.assertEqual(ids[0], "start")
        self.assertTrue(all(c["count"] > 0 for c in self.manifest["categories"]))
        self.assertEqual(self.manifest["home"], "docs/AI_EMPLOYEES_GUIDE.md")
        self.assertIn(self.manifest["home"], self.paths)
        domains = [d for d in self.manifest["documents"] if d["category"] == "domains"]
        self.assertEqual(len(domains), 140)

    def test_categorization_and_titles(self):
        by_path = {doc["path"]: doc for doc in self.manifest["documents"]}
        self.assertEqual(by_path["docs/AI_EMPLOYEES_GUIDE.md"]["category"], "start")
        self.assertEqual(by_path["docs/CURRENT_STATE.md"]["title"], "Current state (latest first)")
        self.assertEqual(by_path["docs/SOURCE_FABRIC.md"]["category"], "sources")
        self.assertEqual(by_path["docs/SECURITY.md"]["category"], "operations")
        self.assertEqual(by_path["docs/CAPABILITY_MATRIX.md"]["category"], "integrations")
        self.assertEqual(BUILDER.slugify("3. Use the employees — from the `CLI`!"), "3-use-the-employees-from-the-cli")

    def test_site_shell_is_csp_compatible_and_routed(self):
        page = (SITE / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("<style", page)
        self.assertNotIn(" style=", page)
        self.assertNotRegex(page, r"<script(?![^>]*\bsrc=)")
        for asset in ("docs.css", "docs.js", "markdown.js"):
            self.assertTrue((SITE / asset).is_file())
        script = (SITE / "docs.js").read_text(encoding="utf-8")
        self.assertNotIn("innerHTML", script)
        self.assertNotIn("insertAdjacentHTML", script)
        rewrites = json.loads((ROOT / "vercel.json").read_text(encoding="utf-8"))["rewrites"]
        self.assertIn({"source": "/docs/", "destination": "/public/docs/index.html"}, rewrites)
        self.assertIn('href="/docs/"', (ROOT / "public" / "index.html").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
