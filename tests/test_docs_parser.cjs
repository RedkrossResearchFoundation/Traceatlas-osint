// Unit tests for the documentation Markdown parser (public/docs/markdown.js).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const md = require('../public/docs/markdown.js');

const find = (nodes, type) => nodes.find(node => node.t === type);
const text = nodes => nodes.map(n => n.v ?? (n.c ? text(n.c) : '')).join('');

test('headings get stable, deduplicated ids', () => {
  const tree = md.parse('# Title\n\n## Quick start\n\n## Quick start\n\n### Ünïcode & `code`\n');
  assert.deepEqual(tree.filter(n => n.t === 'heading').map(n => n.id), ['title', 'quick-start', 'quick-start-1', 'ünïcode-code']);
});

test('fenced code keeps content verbatim, including markdown-looking lines', () => {
  const tree = md.parse('```bash\n# not a heading\n| a | b |\n<script>x</script>\n```\n');
  assert.equal(tree.length, 1);
  assert.deepEqual(tree[0], {t: 'code', lang: 'bash', text: '# not a heading\n| a | b |\n<script>x</script>'});
});

test('nested and task lists', () => {
  const list = find(md.parse('- one\n  - nested\n- [x] done\n- [ ] open\n\n1. first\n2. second\n'), 'list');
  assert.equal(list.items.length, 3);
  assert.equal(find(list.items[0].blocks, 'list').items.length, 1);
  assert.equal(list.items[1].task, true);
  assert.equal(list.items[2].task, false);
});

test('lazy continuation lines stay in the list item', () => {
  const list = find(md.parse('- a wrapped\nline of text\n- next'), 'list');
  assert.equal(list.items.length, 2);
  assert.equal(text(list.items[0].blocks[0].c), 'a wrapped line of text');
});

test('tables with alignment and pipes inside code spans', () => {
  const table = find(md.parse('| A | B |\n|:--|--:|\n| `x|y` | **b** |\n'), 'table');
  assert.deepEqual(table.align, ['left', 'right']);
  assert.equal(table.rows[0][0][0].v, 'x|y');
  assert.equal(table.rows[0][1][0].t, 'strong');
});

test('callouts and blockquotes', () => {
  const quote = find(md.parse('> [!WARNING]\n> Be careful\n'), 'blockquote');
  assert.equal(quote.kind, 'warning');
  assert.equal(text(quote.blocks[0].c), 'Be careful');
});

test('raw HTML is reduced to text and placeholders survive', () => {
  const tree = md.parse('<div align="center"><b onclick="x()">Hello</b></div>\n\nUse <case-id> here.');
  assert.equal(text(tree[0].c), 'Hello');
  assert.equal(text(tree[1].c), 'Use <case-id> here.');
});

test('inline formatting, links and snake_case words', () => {
  const nodes = md.inline('**bold** *em* ~~gone~~ `code` [link](docs/A.md#x) snake_case_name https://example.org.');
  assert.deepEqual(nodes.map(n => n.t), ['strong', 'text', 'em', 'text', 'del', 'text', 'code', 'text', 'link', 'text', 'link', 'text']);
  assert.equal(nodes[9].v, ' snake_case_name ');
  assert.equal(nodes[10].href, 'https://example.org');
});

test('link resolution blocks script schemes and normalizes paths', () => {
  for (const bad of ['javascript:alert(1)', ' JaVaScRiPt:alert(1)', 'java\tscript:x', 'data:text/html,x', 'vbscript:x', '//evil.example']) {
    assert.equal(md.resolveLink(bad, 'docs/A.md').kind, 'unsafe', bad);
  }
  assert.deepEqual(md.resolveLink('../README.md#quick-start', 'docs/A.md'), {kind: 'relative', path: 'README.md', anchor: 'quick-start', directory: false});
  assert.deepEqual(md.resolveLink('#x', 'docs/A.md'), {kind: 'anchor', path: 'docs/A.md', anchor: 'x'});
  assert.equal(md.resolveLink('../../../etc/passwd', 'docs/A.md').kind, 'outside');
  assert.equal(md.resolveLink('https://example.org', 'docs/A.md').kind, 'external');
});

test('frontmatter becomes a metadata block', () => {
  const tree = md.parse('---\nid: dnsint\nversion: 1.0.1\n---\n# DNSINT\n');
  assert.deepEqual(tree[0], {t: 'frontmatter', entries: [['id', 'dnsint'], ['version', '1.0.1']]});
  assert.equal(tree[1].t, 'heading');
});

test('every generated document parses and heading ids match the manifest', () => {
  const root = path.resolve(__dirname, '../public/docs');
  const manifest = JSON.parse(fs.readFileSync(path.join(root, 'manifest.json'), 'utf8'));
  assert.ok(manifest.documents.length > 300);
  for (const doc of manifest.documents) {
    const tree = md.parse(fs.readFileSync(path.join(root, 'content', doc.path), 'utf8'));
    assert.deepEqual(md.headings(tree).map(h => h.id), doc.headings.map(h => h.id), doc.path);
  }
});
