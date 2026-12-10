/* TraceAtlas Docs single-page app.
 * Reads manifest.json and Markdown copies produced by scripts/build_docs_site.py.
 * Every piece of document text reaches the page through textContent or a
 * vetted attribute; document content is never parsed as HTML.
 */
(() => {
  "use strict";
  const MD = window.TADocsMarkdown;
  const BASE = "/docs/";
  const el = id => document.getElementById(id);
  const state = {manifest: null, byPath: new Map(), order: [], categories: new Map(), index: null,
                 current: null, results: [], selected: 0, scope: "all", observer: null};

  /* ------------------------------------------------------------ helpers */
  function h(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs)) {
      if (value === null || value === undefined || value === false) continue;
      if (key === "class") node.className = value;
      else if (key === "text") node.textContent = value;
      else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
      else node.setAttribute(key, value === true ? "" : String(value));
    }
    for (const child of children.flat()) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }
  const route = (path, anchor) => "#/" + path.split("/").map(encodeURIComponent).join("/") + (anchor ? "?s=" + encodeURIComponent(anchor) : "");
  const repoBlob = path => state.manifest.repository + "/blob/main/" + path.split("/").map(encodeURIComponent).join("/");
  const repoTree = path => state.manifest.repository + "/tree/main/" + path.split("/").map(encodeURIComponent).join("/");
  const fmt = n => n >= 1000 ? (n / 1000).toFixed(n >= 10000 ? 0 : 1) + "k" : String(n);
  const store = {
    get(key) { try { return localStorage.getItem(key); } catch { return null; } },
    set(key, value) { try { localStorage.setItem(key, value); } catch { /* storage unavailable */ } }
  };

  /* -------------------------------------------------------------- theme */
  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    el("theme-toggle").setAttribute("aria-label", theme === "dark" ? "Switch to light theme" : "Switch to dark theme");
  }
  applyTheme(store.get("ta-docs-theme") || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark"));
  el("theme-toggle").addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    applyTheme(next); store.set("ta-docs-theme", next);
  });

  /* ---------------------------------------------------------- inline DOM */
  function renderInline(nodes, ctx) {
    const out = [];
    for (const node of nodes) {
      switch (node.t) {
        case "text": out.push(document.createTextNode(node.v)); break;
        case "code": out.push(h("code", {text: node.v})); break;
        case "strong": out.push(h("strong", {}, renderInline(node.c, ctx))); break;
        case "em": out.push(h("em", {}, renderInline(node.c, ctx))); break;
        case "del": out.push(h("del", {}, renderInline(node.c, ctx))); break;
        case "br": out.push(h("br")); break;
        case "image": out.push(renderImage(node, ctx)); break;
        case "link": out.push(renderLink(node, ctx)); break;
        default: break;
      }
    }
    return out;
  }

  function linkTarget(href, ctx) {
    const target = MD.resolveLink(href, ctx.path);
    if (target.kind === "external") return {href: target.href, external: true};
    if (target.kind === "anchor") return {href: route(ctx.path, target.anchor), anchor: target.anchor};
    if (target.kind === "relative") {
      if (state.byPath.has(target.path)) return {href: route(target.path, target.anchor)};
      if (target.directory || !/\.[a-z0-9]{1,8}$/i.test(target.path)) return {href: repoTree(target.path), external: true};
      return {href: repoBlob(target.path) + (target.anchor ? "#" + encodeURIComponent(target.anchor) : ""), external: true};
    }
    return null;
  }

  function renderLink(node, ctx) {
    const content = renderInline(node.c, ctx);
    const target = linkTarget(node.href, ctx);
    if (!target) return h("span", {class: "unlinked", title: "Link removed"}, content);
    const attrs = {href: target.href};
    if (target.external) Object.assign(attrs, {target: "_blank", rel: "noopener noreferrer"});
    const a = h("a", attrs, content);
    if (target.anchor !== undefined) a.addEventListener("click", event => { event.preventDefault(); scrollToAnchor(target.anchor, true); });
    return a;
  }

  function renderImage(node, ctx) {
    // Images are not copied into the site and the CSP blocks remote images,
    // so each image becomes a labelled link to its source.
    const target = linkTarget(node.src, ctx);
    const label = "Image: " + (node.alt || "untitled");
    return target ? h("a", {class: "image-ref", href: target.href, target: "_blank", rel: "noopener noreferrer"}, "▣ ", label)
                  : h("span", {class: "image-ref"}, "▣ ", label);
  }

  /* --------------------------------------------------------- code blocks */
  const KEYWORDS = /\b(?:def|class|return|import|from|if|elif|else|for|while|in|try|except|finally|with|as|async|await|const|let|var|function|new|export|true|false|null|None|True|False|echo|export|set|cd|python|python3|pip|npm|node|traceatlas|traceatlas-employees|git)\b/;
  function highlight(pre, text, lang) {
    if (!/^(?:bash|sh|shell|console|powershell|ps1|python|py|js|javascript|ts|typescript|json|yaml|yml|toml|text|)$/.test(lang) || text.length > 40000) {
      pre.textContent = text; return;
    }
    const comment = /^(?:python|py|bash|sh|shell|console|powershell|ps1|yaml|yml|toml)$/.test(lang) ? /^#.*/ : /^\/\/.*/;
    const pattern = /("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')|(#[^\n]*|\/\/[^\n]*)|([A-Za-z_][\w-]*)/g;
    let last = 0, match;
    while ((match = pattern.exec(text))) {
      if (match.index > last) pre.append(text.slice(last, match.index));
      const [token, string, note, word] = match;
      if (string) pre.append(h("span", {class: "s", text: token}));
      else if (note && comment.test(note) && (match.index === 0 || /\s/.test(text[match.index - 1]))) pre.append(h("span", {class: "c", text: token}));
      else if (word && KEYWORDS.test(word) && word.length === token.length) pre.append(h("span", {class: "k", text: token}));
      else pre.append(token);
      last = match.index + token.length;
    }
    if (last < text.length) pre.append(text.slice(last));
  }

  function renderCode(node) {
    const pre = h("pre", {tabindex: "0"});
    highlight(pre, node.text, node.lang);
    const copy = h("button", {type: "button", text: "Copy"});
    copy.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(node.text); copy.textContent = "Copied"; }
      catch { copy.textContent = "Select & copy"; }
      setTimeout(() => { copy.textContent = "Copy"; }, 1600);
    });
    return h("div", {class: "code"}, h("div", {class: "code-head"}, h("span", {text: node.lang || "text"}), copy), pre);
  }

  /* ---------------------------------------------------------- block DOM */
  function renderBlocks(nodes, ctx) {
    const out = [];
    for (const node of nodes) {
      switch (node.t) {
        case "heading": {
          const heading = h("h" + node.level, {id: node.id}, renderInline(node.c, ctx));
          if (node.level > 1) {
            const anchor = h("a", {class: "anchor", href: route(ctx.path, node.id), "aria-label": "Link to this section", text: "#"});
            anchor.addEventListener("click", event => { event.preventDefault(); scrollToAnchor(node.id, true); });
            heading.prepend(anchor);
          }
          out.push(heading); break;
        }
        case "paragraph": out.push(h("p", {class: node.muted ? "muted" : null}, renderInline(node.c, ctx))); break;
        case "code": out.push(renderCode(node)); break;
        case "hr": out.push(h("hr")); break;
        case "blockquote": {
          const quote = h("blockquote", {class: node.kind || null});
          if (node.kind) quote.append(h("span", {class: "callout-title", text: node.kind}));
          quote.append(...renderBlocks(node.blocks, ctx));
          out.push(quote); break;
        }
        case "list": {
          const list = h(node.ordered ? "ol" : "ul", {start: node.ordered && node.start !== 1 ? node.start : null});
          for (const item of node.items) {
            const blocks = renderBlocks(item.blocks, ctx);
            const content = !node.loose && blocks[0] && blocks[0].tagName === "P"
              ? [...blocks.shift().childNodes, ...blocks] : blocks;
            if (item.task === null) list.append(h("li", {}, content));
            else list.append(h("li", {class: "task"},
              h("span", {class: "box" + (item.task ? " done" : ""), role: "img", "aria-label": item.task ? "done" : "open"}),
              h("div", {}, content)));
          }
          out.push(list); break;
        }
        case "table": {
          const cls = i => node.align[i] || null;
          const table = h("table", {},
            h("thead", {}, h("tr", {}, node.head.map((cell, i) => h("th", {class: cls(i), scope: "col"}, renderInline(cell, ctx))))),
            h("tbody", {}, node.rows.map(row => h("tr", {}, row.map((cell, i) => h("td", {class: cls(i)}, renderInline(cell, ctx)))))));
          out.push(h("div", {class: "table-wrap", tabindex: "0"}, table)); break;
        }
        case "frontmatter":
          out.push(h("dl", {class: "frontmatter"}, node.entries.flatMap(([k, v]) => [h("dt", {text: k}), h("dd", {text: v})])));
          break;
        default: break;
      }
    }
    return out;
  }

  /* ------------------------------------------------------------- sidebar */
  function buildNav() {
    const nav = el("nav");
    nav.replaceChildren();
    const open = new Set(JSON.parse(store.get("ta-docs-open") || '["start","employees"]'));
    for (const category of state.manifest.categories) {
      const docs = state.manifest.documents.filter(d => d.category === category.id);
      const group = h("div", {class: "nav-group" + (open.has(category.id) ? " open" : ""), "data-category": category.id});
      const toggle = h("button", {type: "button", "aria-expanded": String(open.has(category.id))},
        h("span", {class: "chev", "aria-hidden": "true"}), category.title, h("span", {class: "count", text: docs.length}));
      toggle.addEventListener("click", () => {
        const now = !group.classList.contains("open");
        group.classList.toggle("open", now);
        toggle.setAttribute("aria-expanded", String(now));
        now ? open.add(category.id) : open.delete(category.id);
        store.set("ta-docs-open", JSON.stringify([...open]));
      });
      const list = h("ul", {}, docs.map(doc => h("li", {"data-title": doc.title.toLowerCase() + " " + doc.path.toLowerCase()},
        h("a", {href: route(doc.path), "data-path": doc.path, text: doc.title}))));
      group.append(toggle, list);
      nav.append(group);
    }
  }

  function markNav(path) {
    for (const link of el("nav").querySelectorAll("a[aria-current]")) link.removeAttribute("aria-current");
    if (!path) return;
    const link = el("nav").querySelector('a[data-path="' + CSS.escape(path) + '"]');
    if (!link) return;
    link.setAttribute("aria-current", "page");
    const group = link.closest(".nav-group");
    if (group && !group.classList.contains("open")) group.querySelector("button").click();
    const box = link.getBoundingClientRect(), side = el("sidebar").getBoundingClientRect();
    if (box.top < side.top + 60 || box.bottom > side.bottom - 20) link.scrollIntoView({block: "center"});
  }

  el("nav-filter").addEventListener("input", event => {
    const query = event.target.value.trim().toLowerCase();
    for (const group of el("nav").querySelectorAll(".nav-group")) {
      let shown = 0;
      for (const li of group.querySelectorAll("li")) {
        const hit = !query || li.dataset.title.includes(query);
        li.hidden = !hit; shown += hit;
      }
      group.hidden = shown === 0;
      group.classList.toggle("open", Boolean(query) ? shown > 0 : group.querySelector("button").getAttribute("aria-expanded") === "true");
    }
  });

  function setNavOpen(open) {
    document.body.classList.toggle("nav-open", open);
    el("scrim").hidden = !open;
    el("menu-toggle").setAttribute("aria-expanded", String(open));
  }
  el("menu-toggle").addEventListener("click", () => setNavOpen(!document.body.classList.contains("nav-open")));
  el("scrim").addEventListener("click", () => setNavOpen(false));

  /* ----------------------------------------------------------------- toc */
  function buildToc(doc, headings) {
    const toc = el("toc");
    toc.replaceChildren();
    if (state.observer) state.observer.disconnect();
    if (!doc) return;
    if (headings.length > 1) {
      toc.append(h("h2", {text: "On this page"}),
        h("ol", {}, headings.map(item => {
          const a = h("a", {href: route(doc.path, item.id), "data-id": item.id, text: item.text});
          a.addEventListener("click", event => { event.preventDefault(); scrollToAnchor(item.id, true); });
          return h("li", {class: "l" + item.level}, a);
        })));
      const links = new Map([...toc.querySelectorAll("a[data-id]")].map(a => [a.dataset.id, a]));
      state.observer = new IntersectionObserver(entries => {
        for (const entry of entries) {
          if (!entry.isIntersecting) continue;
          for (const a of links.values()) a.classList.remove("active");
          links.get(entry.target.id)?.classList.add("active");
        }
      }, {rootMargin: "-70px 0px -70% 0px"});
      for (const item of headings) { const node = document.getElementById(item.id); if (node) state.observer.observe(node); }
    }
    const actions = h("div", {class: "toc-actions"},
      h("a", {href: repoBlob(doc.path), target: "_blank", rel: "noopener noreferrer", text: "View source on GitHub ↗"}),
      h("a", {href: BASE + "content/" + doc.path.split("/").map(encodeURIComponent).join("/"), target: "_blank", rel: "noopener", text: "Open raw Markdown"}),
      h("button", {type: "button", text: "Back to top ↑", onclick: () => { scrollTo({top: 0, behavior: "smooth"}); el("main").focus({preventScroll: true}); }}));
    toc.append(actions);
  }

  function scrollToAnchor(id, push) {
    const target = document.getElementById(id) || document.getElementById(MD.slugify(id));
    if (!target) return;
    target.scrollIntoView({behavior: push ? "smooth" : "auto", block: "start"});
    if (push && state.current) history.replaceState(null, "", route(state.current.path, target.id));
  }

  /* ---------------------------------------------------------------- views */
  function card(doc, opts = {}) {
    const category = state.categories.get(doc.category);
    return h("a", {class: "card" + (opts.feature ? " feature" : ""), href: route(doc.path)},
      h("span", {class: "kicker", text: opts.kicker || category.title}),
      h("h3", {text: doc.title}),
      doc.summary ? h("p", {text: doc.summary}) : null,
      h("div", {class: "meta", text: doc.minutes + " min read · " + doc.path}));
  }

  function viewHome() {
    const m = state.manifest;
    const pick = path => state.byPath.get(path);
    const starters = ["docs/AI_EMPLOYEES_GUIDE.md", "README.md", "docs/CURRENT_STATE.md", "EMPLOYEES_README.md",
                      "docs/SOURCE_FABRIC.md", "docs/SECURITY.md"].map(pick).filter(Boolean);
    document.title = "TraceAtlas Docs — evidence-first OSINT and AI employees";
    return h("div", {class: "home"},
      h("section", {class: "hero"},
        h("div", {class: "eyebrow", text: "TraceAtlas Automator · Documentation"}),
        h("h1", {}, "Evidence-first OSINT,", h("br"), h("em", {text: "run by AI employees."})),
        h("p", {text: "Everything about the platform in one place: 140 specialist employees, sources and collection, evidence custody, integrations, security and operations. Every page here is generated from the repository's own Markdown."}),
        h("div", {class: "hero-actions"},
          h("a", {class: "btn primary", href: route("docs/AI_EMPLOYEES_GUIDE.md"), text: "Start with AI employees →"}),
          h("button", {class: "btn", type: "button", text: "Search the docs", onclick: openSearch}),
          h("a", {class: "btn", href: route("docs/CURRENT_STATE.md"), text: "Current status"})),
        h("div", {class: "stats"},
          h("div", {}, h("b", {text: m.totals.documents}), h("span", {text: "Pages"})),
          h("div", {}, h("b", {text: fmt(m.totals.words)}), h("span", {text: "Words"})),
          h("div", {}, h("b", {text: "140"}), h("span", {text: "OSINT employees"})),
          h("div", {}, h("b", {text: m.categories.length}), h("span", {text: "Sections"})))),
      h("div", {class: "section-title"}, h("h2", {text: "Start here"}), h("span", {text: "Most useful first"})),
      h("div", {class: "cards"}, starters.map((doc, i) => card(doc, {feature: i === 0, kicker: i === 0 ? "Recommended" : null}))),
      h("div", {class: "section-title"}, h("h2", {text: "Browse by section"}), h("span", {text: m.categories.length + " sections"})),
      h("div", {class: "cards"}, m.categories.map(category => h("a", {class: "card", href: "#/section/" + category.id},
        h("span", {class: "kicker", text: category.count + " pages"}),
        h("h3", {text: category.title}),
        h("p", {text: category.description})))),
      h("div", {class: "section-title"}, h("h2", {text: "Ground rules every employee follows"})),
      h("div", {class: "rules"},
        h("div", {}, h("b", {text: "Evidence first"}), "Each finding cites its records and sources."),
        h("div", {}, h("b", {text: "Authorized only"}), "Scoped cases, approved targets, explicit consent."),
        h("div", {}, h("b", {text: "Human decides"}), "Identity, attribution and release go to a person."),
        h("div", {}, h("b", {text: "Never does"}), "Contact subjects, bypass logins, use credentials or exploit.")));
  }

  function viewSection(id) {
    const category = state.categories.get(id);
    if (!category) return viewMissing();
    document.title = category.title + " · TraceAtlas Docs";
    const docs = state.manifest.documents.filter(d => d.category === id);
    return h("div", {},
      h("nav", {class: "crumbs", "aria-label": "Breadcrumb"}, h("a", {href: "#/", text: "Docs"}), "/", h("span", {text: category.title})),
      h("div", {class: "prose"}, h("h1", {text: category.title}), h("p", {class: "muted", text: category.description + " · " + docs.length + " pages"})),
      h("div", {class: "doc-list"}, docs.map(doc => card(doc, {kicker: doc.minutes + " min read"}))));
  }

  function viewMissing(path) {
    document.title = "Not found · TraceAtlas Docs";
    return h("div", {class: "empty"},
      h("h1", {text: "Page not found"}),
      h("p", {text: path ? "No document at " + path + "." : "That section does not exist."}),
      h("p", {}, h("a", {href: "#/", text: "Back to the docs home"}), " · ", h("button", {class: "btn", type: "button", text: "Search", onclick: openSearch})));
  }

  async function viewDoc(path, anchor) {
    const doc = state.byPath.get(path);
    if (!doc) return {node: viewMissing(path)};
    const response = await fetch(BASE + "content/" + path.split("/").map(encodeURIComponent).join("/"), {cache: "no-cache"});
    if (!response.ok) throw new Error("Could not load " + path + " (" + response.status + ")");
    const markdown = await response.text();
    const tree = MD.parse(markdown);
    const ctx = {path};
    const category = state.categories.get(doc.category);
    const article = h("article", {class: "prose"}, renderBlocks(tree, ctx));
    if (!tree.some(n => n.t === "heading" && n.level === 1)) article.prepend(h("h1", {text: doc.title}));
    const position = state.order.indexOf(path);
    const prev = state.byPath.get(state.order[position - 1]);
    const next = state.byPath.get(state.order[position + 1]);
    document.title = doc.title + " · TraceAtlas Docs";
    const node = h("div", {},
      h("nav", {class: "crumbs", "aria-label": "Breadcrumb"},
        h("a", {href: "#/", text: "Docs"}), "/", h("a", {href: "#/section/" + category.id, text: category.title}), "/", h("span", {text: doc.title})),
      article,
      h("div", {class: "doc-meta"},
        h("span", {text: doc.minutes + " min read"}), h("span", {text: doc.words.toLocaleString() + " words"}),
        h("span", {text: doc.path}), h("a", {href: repoBlob(doc.path), target: "_blank", rel: "noopener noreferrer", text: "Edit on GitHub ↗"})),
      h("nav", {class: "pager", "aria-label": "Previous and next"},
        prev ? h("a", {class: "prev", href: route(prev.path)}, h("small", {text: "← Previous"}), h("span", {text: prev.title})) : null,
        next ? h("a", {class: "next", href: route(next.path)}, h("small", {text: "Next →"}), h("span", {text: next.title})) : null));
    // Move the metadata row right under the title.
    const title = article.querySelector("h1");
    if (title) title.after(node.querySelector(".doc-meta"));
    return {node, doc, headings: MD.headings(tree), anchor};
  }

  /* --------------------------------------------------------------- router */
  function parseHash() {
    const raw = location.hash.replace(/^#\/?/, "");
    const [pathPart, query = ""] = raw.split("?");
    const anchor = new URLSearchParams(query).get("s") || "";
    const path = pathPart.split("/").map(part => { try { return decodeURIComponent(part); } catch { return part; } }).join("/");
    return {path, anchor};
  }

  async function render() {
    const {path, anchor} = parseHash();
    setNavOpen(false);
    const view = el("view");
    if (state.current && state.current.path === path && anchor) { scrollToAnchor(anchor, false); return; }
    try {
      let result;
      if (!path) result = {node: viewHome()};
      else if (path.startsWith("section/")) result = {node: viewSection(path.slice(8))};
      else result = await viewDoc(path, anchor);
      view.replaceChildren(result.node);
      state.current = result.doc || null;
      document.querySelector(".layout").classList.toggle("no-toc", !result.doc);
      markNav(result.doc ? result.doc.path : null);
      buildToc(result.doc, result.headings || []);
      if (result.anchor) requestAnimationFrame(() => scrollToAnchor(result.anchor, false));
      else scrollTo(0, 0);
    } catch (error) {
      view.replaceChildren(h("div", {class: "empty"}, h("h1", {text: "Could not load this page"}), h("p", {text: error.message})));
      buildToc(null, []);
    }
  }
  addEventListener("hashchange", render);

  /* --------------------------------------------------------------- search */
  async function loadIndex() {
    if (state.index) return state.index;
    const response = await fetch(BASE + "search-index.json");
    const rows = await response.json();
    state.index = new Map(rows.map(row => [row.path, row.text]));
    return state.index;
  }

  function buildScopes() {
    const host = el("search-scopes");
    host.replaceChildren();
    const scopes = [{id: "all", title: "All"}, ...state.manifest.categories];
    for (const scope of scopes) {
      host.append(h("button", {type: "button", "aria-pressed": String(state.scope === scope.id), text: scope.title.replace(/ &.*$/, ""),
        onclick: () => { state.scope = scope.id; buildScopes(); runSearch(); }}));
    }
  }

  function snippet(text, terms) {
    let at = -1;
    for (const term of terms) { const i = text.indexOf(term); if (i !== -1 && (at === -1 || i < at)) at = i; }
    if (at === -1) return text.slice(0, 160);
    const start = Math.max(0, at - 60);
    return (start ? "…" : "") + text.slice(start, start + 180) + "…";
  }

  function highlightText(text, terms) {
    const fragment = document.createDocumentFragment();
    const lower = text.toLowerCase();
    let i = 0;
    while (i < text.length) {
      let best = -1, len = 0;
      for (const term of terms) { const j = lower.indexOf(term, i); if (j !== -1 && (best === -1 || j < best)) { best = j; len = term.length; } }
      if (best === -1) { fragment.append(text.slice(i)); break; }
      if (best > i) fragment.append(text.slice(i, best));
      fragment.append(h("mark", {text: text.slice(best, best + len)}));
      i = best + len;
    }
    return fragment;
  }

  async function runSearch() {
    const list = el("search-results");
    const query = el("search-input").value.trim().toLowerCase();
    const terms = query.split(/\s+/).filter(t => t.length > 1);
    list.replaceChildren();
    if (!terms.length) {
      list.append(h("li", {class: "hint", text: "Type to search titles, headings and full text. Try “phone”, “evidence custody” or “Ollama”."}));
      state.results = []; return;
    }
    const index = await loadIndex();
    const scored = [];
    for (const doc of state.manifest.documents) {
      if (state.scope !== "all" && doc.category !== state.scope) continue;
      const title = doc.title.toLowerCase(), heads = doc.headings.map(x => x.text.toLowerCase()).join(" "), body = index.get(doc.path) || "";
      let score = 0, ok = true;
      for (const term of terms) {
        const inTitle = title.includes(term), inHeads = heads.includes(term), inPath = doc.path.toLowerCase().includes(term);
        let count = 0, at = body.indexOf(term);
        while (at !== -1 && count < 25) { count++; at = body.indexOf(term, at + term.length); }
        if (!inTitle && !inHeads && !inPath && !count) { ok = false; break; }
        score += (inTitle ? 30 : 0) + (inHeads ? 10 : 0) + (inPath ? 6 : 0) + Math.min(count, 25);
      }
      if (ok) {
        if (title.startsWith(terms[0])) score += 15;
        if (doc.category === "start") score += 5;
        const heading = doc.headings.find(x => terms.every(t => x.text.toLowerCase().includes(t)));
        scored.push({doc, score, heading, text: snippet(body, terms)});
      }
    }
    scored.sort((a, b) => b.score - a.score || a.doc.title.localeCompare(b.doc.title));
    state.results = scored.slice(0, 40);
    state.selected = 0;
    if (!state.results.length) { list.append(h("li", {class: "hint", text: "No pages match “" + query + "”. Try fewer or different words."})); return; }
    state.results.forEach((result, i) => {
      const href = route(result.doc.path, result.heading ? result.heading.id : "");
      list.append(h("li", {role: "option", "aria-selected": String(i === 0), id: "result-" + i},
        h("a", {href, onclick: closeSearch},
          h("span", {class: "r-cat", text: state.categories.get(result.doc.category).title + (result.heading ? " · " + result.heading.text : "")}),
          h("span", {class: "r-title"}, highlightText(result.doc.title, terms)),
          h("span", {class: "r-snippet"}, highlightText(result.text, terms)),
          h("span", {class: "r-path", text: result.doc.path}))));
    });
  }

  function moveSelection(delta) {
    if (!state.results.length) return;
    state.selected = (state.selected + delta + state.results.length) % state.results.length;
    for (const li of el("search-results").querySelectorAll("li[role=option]")) li.setAttribute("aria-selected", String(li.id === "result-" + state.selected));
    el("result-" + state.selected)?.scrollIntoView({block: "nearest"});
  }

  let lastFocus = null;
  function openSearch() {
    lastFocus = document.activeElement;
    el("search-modal").hidden = false;
    document.body.classList.add("search-open");
    el("search-input").focus();
    el("search-input").select();
    buildScopes();
    runSearch();
    loadIndex().catch(() => {});
  }
  function closeSearch() {
    el("search-modal").hidden = true;
    document.body.classList.remove("search-open");
    if (lastFocus && lastFocus.focus) lastFocus.focus({preventScroll: true});
  }
  let timer = 0;
  el("search-input").addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(runSearch, 90); });
  el("search-input").addEventListener("keydown", event => {
    if (event.key === "ArrowDown") { event.preventDefault(); moveSelection(1); }
    else if (event.key === "ArrowUp") { event.preventDefault(); moveSelection(-1); }
    else if (event.key === "Enter") {
      const pick = state.results[state.selected];
      if (pick) { location.hash = route(pick.doc.path, pick.heading ? pick.heading.id : ""); closeSearch(); }
    }
  });
  el("search-open").addEventListener("click", openSearch);
  el("search-close").addEventListener("click", closeSearch);
  el("search-modal").addEventListener("click", event => { if (event.target === el("search-modal")) closeSearch(); });
  addEventListener("keydown", event => {
    const typing = /^(?:INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName || "");
    if ((event.key === "k" && (event.ctrlKey || event.metaKey)) || (event.key === "/" && !typing)) { event.preventDefault(); openSearch(); }
    else if (event.key === "Escape") { if (!el("search-modal").hidden) closeSearch(); else setNavOpen(false); }
  });

  /* ----------------------------------------------------------------- boot */
  fetch(BASE + "manifest.json").then(r => { if (!r.ok) throw new Error("manifest " + r.status); return r.json(); }).then(manifest => {
    state.manifest = manifest;
    for (const doc of manifest.documents) state.byPath.set(doc.path, doc);
    state.order = manifest.documents.map(d => d.path);
    for (const category of manifest.categories) state.categories.set(category.id, category);
    el("repo-link").href = manifest.repository;
    el("search-input").placeholder = "Search " + manifest.totals.documents + " pages: employees, evidence, sources…";
    buildNav();
    render();
  }).catch(error => {
    el("view").replaceChildren(h("div", {class: "empty"}, h("h1", {text: "Documentation data is missing"}),
      h("p", {text: "Run python scripts/build_docs_site.py and reload. (" + error.message + ")"})));
  });
})();
