# Documentation website

TraceAtlas publishes every Markdown document in `docs/`, plus the root guides
(`README.md`, `EMPLOYEES_README.md`, `EMPLOYEE_INPUTS.md`, `OSINT_README.md`), as
a searchable website at **`/docs/`**. It uses the same stack as the rest of the
public frontend: static HTML, CSS and vanilla JavaScript served from `public/`,
deployed on Vercel under the unchanged strict Content-Security-Policy.

## What it offers

- **Home** with the recommended starting pages, all sections and the ground rules.
- **Sidebar** grouped into sections (Start here, AI employees & workforce, Domain
  employee procedures, Sources & collection, Analysis & evidence, Integrations &
  tools, Architecture & data, Security & operations, Program, roadmap & audits),
  with page counts and a title filter.
- **Full-text search** (`Ctrl K`, `⌘K` or `/`) over titles, headings and body text,
  with section filters, highlighted matches and keyboard navigation.
- **Readable pages**: tables, code blocks with copy buttons, callouts, task lists,
  heading anchors, an "On this page" outline that follows your scroll, previous/next
  links and "View source on GitHub".
- Internal Markdown links open inside the site; links to code or data files open on GitHub.
- Dark and light themes, mobile drawer navigation and print styles.

## Run it locally

```bash
python scripts/build_docs_site.py          # refresh public/docs/manifest.json, search index and content
python -m http.server 8000 --directory public
# open http://127.0.0.1:8000/docs/
```

The authenticated local gateway serves it at `http://127.0.0.1:8780/docs/`
because it serves `public/` ([gateway](ENTERPRISE_SINGLE_IP_GATEWAY.md)).

## Keeping it in sync

Edit Markdown in `docs/` (or the root guides) as usual, then run
`python scripts/build_docs_site.py`. CI runs `python scripts/build_docs_site.py --check`
and fails when the published data is stale, so the site never drifts from the
repository. New `.md` files are picked up automatically; categories come from
path rules in `scripts/build_docs_site.py`.

## How it works

| Piece | Role |
|---|---|
| `scripts/build_docs_site.py` | Copies the Markdown into `public/docs/content/`, writes `manifest.json` (titles, sections, headings, summaries, link map) and `search-index.json`. Reports broken links. |
| `public/docs/markdown.js` | Dependency-free parser that turns Markdown into a plain data tree. It never produces HTML strings. |
| `public/docs/docs.js` | Router, sidebar, search, outline and renderer. Builds DOM with `textContent`; raw HTML in Markdown is reduced to text, script-like link schemes are dropped and remote images become labelled links. |
| `public/docs/docs.css` | Styles matching the RedKross workbench palette; no external fonts or assets. |

## Tests

- `node --test tests/test_docs_parser.cjs`: parser rules, link safety and heading-id
  agreement with the generator for every page.
- `node tests/test_docs_ui.cjs`: real browser under the production CSP: home, guide,
  internal links, anchors, search, all pages render, hostile Markdown stays inert,
  theme toggle and mobile layout, with zero external requests.
- `tests/test_docs_site.py`: generated data is current, every document is published,
  links resolve and the page shell is CSP-compatible.
