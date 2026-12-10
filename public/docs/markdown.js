/* TraceAtlas docs: dependency-free Markdown parser producing a plain data tree.
 *
 * The parser never produces HTML strings. docs.js turns the tree into DOM nodes
 * with textContent, so document text cannot inject markup or script. Raw HTML in
 * Markdown is reduced to its text, except for a few harmless layout tags.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.TADocsMarkdown = api;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const KNOWN_TAGS = /^(?:a|abbr|b|br|code|del|details|div|em|h[1-6]|hr|i|img|kbd|li|ol|p|picture|pre|s|small|source|span|strong|sub|summary|sup|table|tbody|td|th|thead|tr|u|ul|video)$/i;
  const FENCE = /^(\s{0,3})(`{3,}|~{3,})\s*([\w+#.-]*)?.*$/;
  const HEADING = /^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$/;
  const HR = /^\s{0,3}([-*_])(?:\s*\1){2,}\s*$/;
  const LIST = /^(\s*)([-*+]|\d{1,9}[.)])\s+(.*)$/;
  const TABLE_SEP = /^\s*\|?\s*:?-{1,}:?\s*(\|\s*:?-{1,}:?\s*)*\|?\s*$/;
  const QUOTE = /^\s{0,3}>\s?(.*)$/;

  function plain(text) {
    return String(text)
      .replace(/!\[[^\]]*\]\([^)]*\)/g, " ")
      .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1")
      .replace(/<[^>]{1,200}>/g, " ")
      .replace(/[`*_>#|~]+/g, " ")
      .replace(/\s+/g, " ")
      .trim();
  }

  // Mirrors slugify() in scripts/build_docs_site.py.
  function slugify(text) {
    const value = plain(text).toLowerCase().replace(/[^\p{L}\p{N}_\- ]+/gu, "").trim().replace(/\s+/g, "-");
    return value || "section";
  }

  function splitFrontmatter(text) {
    if (!text.startsWith("---\n")) return {entries: [], body: text};
    const end = text.indexOf("\n---", 4);
    if (end < 0) return {entries: [], body: text};
    const entries = [];
    for (const line of text.slice(4, end).split("\n")) {
      const at = line.indexOf(":");
      if (at > 0 && !/^[\s-]/.test(line)) entries.push([line.slice(0, at).trim(), line.slice(at + 1).trim().replace(/^['"]|['"]$/g, "")]);
    }
    return {entries, body: text.slice(end + 4).replace(/^\n+/, "")};
  }

  /* ---------------------------------------------------------------- inline */

  function stripTag(raw) {
    const match = /^<\/?\s*([a-zA-Z][\w-]*)/.exec(raw);
    return match && KNOWN_TAGS.test(match[1]) ? match[1].toLowerCase() : null;
  }

  function findClosing(text, start, delimiter) {
    let index = start;
    while ((index = text.indexOf(delimiter, index)) !== -1) {
      if (text[index - 1] !== "\\" && text[index - 1] !== " " && index > start) return index;
      index += delimiter.length;
    }
    return -1;
  }

  function matchBracket(text, open) {
    let depth = 0;
    for (let i = open; i < text.length; i++) {
      if (text[i] === "\\") { i++; continue; }
      if (text[i] === "[") depth++;
      else if (text[i] === "]" && --depth === 0) return i;
    }
    return -1;
  }

  function parseDestination(text, open) {
    // text[open] === "("; returns [href, endIndex] or null.
    let depth = 0;
    for (let i = open; i < text.length; i++) {
      if (text[i] === "\\") { i++; continue; }
      if (text[i] === "(") depth++;
      else if (text[i] === ")" && --depth === 0) {
        let inner = text.slice(open + 1, i).trim();
        const titled = /^(\S+)\s+["'(].*["')]$/.exec(inner);
        if (titled) inner = titled[1];
        inner = inner.replace(/^<|>$/g, "");
        return [inner, i];
      }
    }
    return null;
  }

  function inline(text) {
    const out = [];
    let buffer = "";
    const flush = () => { if (buffer) { out.push({t: "text", v: buffer}); buffer = ""; } };
    let i = 0;
    while (i < text.length) {
      const ch = text[i];
      const rest = text.slice(i);
      if (ch === "\\" && i + 1 < text.length && /[\\`*_{}\[\]()#+\-.!|<>~]/.test(text[i + 1])) {
        buffer += text[i + 1]; i += 2; continue;
      }
      if (ch === "\n") {
        if (/ {2,}$/.test(buffer) || buffer.endsWith("\\")) {
          buffer = buffer.replace(/(?: {2,}|\\)$/, ""); flush(); out.push({t: "br"});
        } else buffer += " ";
        i++; continue;
      }
      if (ch === "`") {
        const run = /^`+/.exec(rest)[0];
        const end = text.indexOf(run, i + run.length);
        if (end !== -1) {
          flush();
          out.push({t: "code", v: text.slice(i + run.length, end).replace(/^ (.*) $/, "$1")});
          i = end + run.length; continue;
        }
      }
      if (ch === "!" && text[i + 1] === "[") {
        const close = matchBracket(text, i + 1);
        if (close !== -1 && text[close + 1] === "(") {
          const dest = parseDestination(text, close + 1);
          if (dest) { flush(); out.push({t: "image", alt: plain(text.slice(i + 2, close)), src: dest[0]}); i = dest[1] + 1; continue; }
        }
      }
      if (ch === "[") {
        const close = matchBracket(text, i);
        if (close !== -1 && text[close + 1] === "(") {
          const dest = parseDestination(text, close + 1);
          if (dest) { flush(); out.push({t: "link", href: dest[0], c: inline(text.slice(i + 1, close))}); i = dest[1] + 1; continue; }
        }
      }
      if (ch === "<") {
        const auto = /^<((?:https?:\/\/|mailto:)[^\s<>]+)>/i.exec(rest);
        if (auto) { flush(); out.push({t: "link", href: auto[1], c: [{t: "text", v: auto[1]}]}); i += auto[0].length; continue; }
        const tag = /^<\/?[a-zA-Z][\w-]*(?:\s[^<>]*)?\/?>/.exec(rest);
        if (tag) {
          const name = stripTag(tag[0]);
          if (name) { flush(); if (name === "br") out.push({t: "br"}); i += tag[0].length; continue; }
        }
      }
      if ((ch === "h" || ch === "H") && /^https?:\/\/[^\s<>()]+/i.test(rest) && !/[\w/]$/.test(buffer)) {
        let url = /^https?:\/\/[^\s<>()]+/i.exec(rest)[0].replace(/[.,;:!?'"]+$/, "");
        flush(); out.push({t: "link", href: url, c: [{t: "text", v: url}]}); i += url.length; continue;
      }
      const strong = /^(\*\*|__)/.exec(rest);
      if (strong && rest[2] && rest[2] !== " ") {
        const end = findClosing(text, i + 2, strong[1]);
        if (end !== -1 && (strong[1] === "**" || !/\w/.test(text[end + 2] || ""))) {
          flush(); out.push({t: "strong", c: inline(text.slice(i + 2, end))}); i = end + 2; continue;
        }
      }
      if (rest.startsWith("~~")) {
        const end = findClosing(text, i + 2, "~~");
        if (end !== -1) { flush(); out.push({t: "del", c: inline(text.slice(i + 2, end))}); i = end + 2; continue; }
      }
      if ((ch === "*" || ch === "_") && rest[1] && rest[1] !== " " && rest[1] !== ch) {
        const wordBefore = /\w$/.test(buffer);
        if (!(ch === "_" && wordBefore)) {
          const end = findClosing(text, i + 1, ch);
          if (end !== -1 && !(ch === "_" && /\w/.test(text[end + 1] || ""))) {
            flush(); out.push({t: "em", c: inline(text.slice(i + 1, end))}); i = end + 1; continue;
          }
        }
      }
      buffer += ch; i++;
    }
    flush();
    return out;
  }

  /* ----------------------------------------------------------------- blocks */

  function splitRow(line) {
    let row = line.trim();
    if (row.startsWith("|")) row = row.slice(1);
    if (row.endsWith("|") && !row.endsWith("\\|")) row = row.slice(0, -1);
    const cells = [];
    let cell = "", code = false;
    for (let i = 0; i < row.length; i++) {
      const ch = row[i];
      if (ch === "\\" && row[i + 1] === "|") { cell += "|"; i++; continue; }
      if (ch === "`") code = !code;
      if (ch === "|" && !code) { cells.push(cell.trim()); cell = ""; continue; }
      cell += ch;
    }
    cells.push(cell.trim());
    return cells;
  }

  function startsBlock(line) {
    return HEADING.test(line) || FENCE.test(line) || HR.test(line) || QUOTE.test(line) || LIST.test(line);
  }

  function indentOf(line) {
    const match = /^[ \t]*/.exec(line)[0];
    return match.replace(/\t/g, "    ").length;
  }

  function dedent(line, amount) {
    let removed = 0, i = 0;
    while (i < line.length && removed < amount && (line[i] === " " || line[i] === "\t")) {
      removed += line[i] === "\t" ? 4 : 1; i++;
    }
    return line.slice(i);
  }

  function blocks(lines, state) {
    const out = [];
    let i = 0;
    while (i < lines.length) {
      const line = lines[i];
      if (!line.trim()) { i++; continue; }

      const fence = FENCE.exec(line);
      if (fence) {
        const marker = fence[2], body = [];
        i++;
        while (i < lines.length && !new RegExp("^\\s{0,3}" + marker[0] + "{" + marker.length + ",}\\s*$").test(lines[i])) {
          body.push(dedent(lines[i], fence[1].length)); i++;
        }
        i++;
        out.push({t: "code", lang: (fence[3] || "").toLowerCase(), text: body.join("\n")});
        continue;
      }

      const heading = HEADING.exec(line);
      if (heading) {
        const base = slugify(heading[2]);
        state.slugs[base] = (state.slugs[base] || 0) + 1;
        const id = state.slugs[base] > 1 ? base + "-" + (state.slugs[base] - 1) : base;
        out.push({t: "heading", level: heading[1].length, id, text: plain(heading[2]), c: inline(heading[2])});
        i++; continue;
      }

      if (HR.test(line)) { out.push({t: "hr"}); i++; continue; }

      if (QUOTE.test(line)) {
        const inner = [];
        while (i < lines.length && lines[i].trim() && (QUOTE.test(lines[i]) || !startsBlock(lines[i]))) {
          const match = QUOTE.exec(lines[i]);
          inner.push(match ? match[1] : lines[i]); i++;
        }
        const quoted = blocks(inner, state);
        const first = quoted[0];
        let kind = "";
        if (first && first.t === "paragraph" && first.c[0] && first.c[0].t === "text") {
          const tag = /^\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*/i.exec(first.c[0].v);
          if (tag) { kind = tag[1].toLowerCase(); first.c[0] = {t: "text", v: first.c[0].v.slice(tag[0].length)}; }
        }
        out.push({t: "blockquote", kind, blocks: quoted});
        continue;
      }

      if (line.includes("|") && i + 1 < lines.length && TABLE_SEP.test(lines[i + 1]) && lines[i + 1].includes("-")) {
        const head = splitRow(line);
        const align = splitRow(lines[i + 1]).map(c => c.startsWith(":") && c.endsWith(":") ? "center" : c.endsWith(":") ? "right" : c.startsWith(":") ? "left" : "");
        i += 2;
        const rows = [];
        while (i < lines.length && lines[i].trim() && lines[i].includes("|")) {
          const cells = splitRow(lines[i]);
          rows.push(head.map((_, k) => inline(cells[k] || ""))); i++;
        }
        out.push({t: "table", align, head: head.map(c => inline(c)), rows});
        continue;
      }

      const item = LIST.exec(line);
      if (item) {
        const ordered = /\d/.test(item[2]);
        const baseIndent = indentOf(line);
        const list = {t: "list", ordered, start: ordered ? parseInt(item[2], 10) : 1, items: [], loose: false};
        while (i < lines.length) {
          const current = LIST.exec(lines[i]);
          if (!current || indentOf(lines[i]) !== baseIndent || /\d/.test(current[2]) !== ordered) break;
          const contentIndent = baseIndent + current[2].length + 1;
          const body = [current[3]];
          i++;
          let sawBlank = false;
          while (i < lines.length) {
            const next = lines[i];
            if (!next.trim()) {
              const following = lines.slice(i + 1).find(l => l.trim());
              if (following !== undefined && indentOf(following) >= contentIndent) { body.push(""); i++; sawBlank = true; continue; }
              break;
            }
            if (indentOf(next) >= Math.min(contentIndent, baseIndent + 2)) { body.push(dedent(next, contentIndent)); i++; continue; }
            if (!startsBlock(next) && !(next.includes("|") && TABLE_SEP.test(lines[i + 1] || "")) && body[body.length - 1].trim()) {
              body.push(next.trim()); i++; continue; // lazy continuation
            }
            break;
          }
          if (sawBlank) list.loose = true;
          let task = null;
          const box = /^\[([ xX])\]\s+/.exec(body[0]);
          if (box) { task = box[1] !== " "; body[0] = body[0].slice(box[0].length); }
          list.items.push({task, blocks: blocks(body, state)});
          while (i < lines.length && !lines[i].trim()) {
            const following = lines.slice(i + 1).find(l => l.trim());
            const sibling = following !== undefined && LIST.exec(following);
            if (sibling && indentOf(following) === baseIndent) { i++; list.loose = true; } else break;
          }
        }
        out.push(list);
        continue;
      }

      if (/^\s{0,3}<\/?[a-zA-Z]/.test(line) && stripTag(line.trim())) {
        const html = [];
        while (i < lines.length && lines[i].trim()) { html.push(lines[i]); i++; }
        const text = html.join(" ").replace(/<[^>]{0,400}>/g, " ").replace(/\s+/g, " ").trim();
        if (text) out.push({t: "paragraph", muted: true, c: inline(text)});
        continue;
      }

      const para = [line.trim()];
      i++;
      while (i < lines.length && lines[i].trim() && !startsBlock(lines[i]) &&
             !(lines[i].includes("|") && TABLE_SEP.test(lines[i + 1] || ""))) {
        para.push(lines[i].replace(/^\s+/, "")); i++;
      }
      out.push({t: "paragraph", c: inline(para.join("\n"))});
    }
    return out;
  }

  function parse(markdown) {
    const normalized = String(markdown).replace(/\r\n?/g, "\n");
    const {entries, body} = splitFrontmatter(normalized);
    const state = {slugs: {}};
    const tree = blocks(body.split("\n"), state);
    if (entries.length) tree.unshift({t: "frontmatter", entries});
    return tree;
  }

  function headings(tree, levels = [2, 3]) {
    const found = [];
    const walk = nodes => {
      for (const node of nodes) {
        if (node.t === "heading" && levels.includes(node.level)) found.push({level: node.level, id: node.id, text: node.text});
        if (node.blocks) walk(node.blocks);
        if (node.items) node.items.forEach(item => walk(item.blocks));
      }
    };
    walk(tree);
    return found;
  }

  /** Classify a link target relative to the current document path. */
  function resolveLink(href, currentPath) {
    const value = String(href || "").trim();
    if (!value) return {kind: "none"};
    if (/^(?:javascript|data|vbscript|file):/i.test(value.replace(/[\s\u0000-\u001f]/g, ""))) return {kind: "unsafe"};
    if (/^(?:https?:|mailto:)/i.test(value)) return {kind: "external", href: value};
    if (/^[a-z][a-z0-9+.-]*:/i.test(value) || value.startsWith("//")) return {kind: "unsafe"};
    if (value.startsWith("#")) return {kind: "anchor", path: currentPath, anchor: decodeURIComponent(value.slice(1))};
    const hashAt = value.indexOf("#");
    const file = (hashAt >= 0 ? value.slice(0, hashAt) : value).split("?")[0];
    const anchor = hashAt >= 0 ? decodeURIComponent(value.slice(hashAt + 1)) : "";
    const base = currentPath.includes("/") ? currentPath.slice(0, currentPath.lastIndexOf("/")).split("/") : [];
    const parts = file.startsWith("/") ? [] : base.slice();
    for (const part of file.split("/")) {
      if (!part || part === ".") continue;
      if (part === "..") { if (parts.length) parts.pop(); else return {kind: "outside"}; }
      else parts.push(decodeURIComponent(part));
    }
    return {kind: "relative", path: parts.join("/"), anchor, directory: file.endsWith("/")};
  }

  return {parse, inline, headings, slugify, plain, resolveLink, splitFrontmatter};
});
