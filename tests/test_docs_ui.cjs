// Documentation site browser regression under the unchanged production CSP.
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright');
const root = path.resolve(__dirname, '../public');
const config = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../vercel.json')));
const csp = config.headers[0].headers.find(h => h.key === 'Content-Security-Policy').value;
const shots = process.env.DOCS_SCREENSHOTS || '';

(async () => {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://localhost');
    let name = decodeURIComponent(url.pathname);
    if (name.endsWith('/')) name += 'index.html';
    const file = path.resolve(root, '.' + name);
    if (!file.startsWith(root + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) {
      res.writeHead(404); res.end(); return;
    }
    const type = ({'.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.md': 'text/markdown; charset=utf-8'})[path.extname(file)] || 'text/html';
    res.writeHead(200, {'Content-Type': type, 'Content-Security-Policy': csp});
    res.end(fs.readFileSync(file));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  let browser;
  try {
    browser = await chromium.launch({headless: true, args: ['--no-sandbox']});
    const page = await browser.newPage({viewport: {width: 1440, height: 960}, colorScheme: 'dark'});
    const errors = [], external = [], violations = [];
    page.on('pageerror', error => errors.push(error.message));
    page.on('console', msg => { if (msg.type() === 'error') violations.push(msg.text()); });
    await page.route('**/*', route => {
      const url = new URL(route.request().url());
      if (url.hostname !== '127.0.0.1') { external.push(url.origin); return route.abort(); }
      return route.continue();
    });
    const base = `http://127.0.0.1:${server.address().port}`;
    const manifest = JSON.parse(fs.readFileSync(path.join(root, 'docs/manifest.json')));

    // Home: hero, cards, full navigation.
    await page.goto(base + '/docs/');
    await page.waitForSelector('.hero h1');
    assert.equal(await page.locator('.nav-group').count(), manifest.categories.length);
    assert.equal(await page.locator('.nav-group li a').count(), manifest.totals.documents);
    if (shots) await page.screenshot({path: path.join(shots, 'docs-home.png'), fullPage: false});

    // Guide: rendered headings, tables, code, TOC and internal link routing.
    await page.locator('.hero-actions .btn.primary').click();
    await page.waitForSelector('article.prose h1');
    assert.equal((await page.locator('article h1').textContent()).trim(), 'AI Employees Guide (OSINT)');
    assert((await page.locator('article table').count()) >= 10, 'roster tables rendered');
    assert((await page.locator('article .code pre').count()) >= 4, 'code blocks rendered');
    assert((await page.locator('#toc li').count()) >= 5, 'table of contents built');
    assert.equal(await page.locator('#nav a[aria-current="page"]').getAttribute('data-path'), 'docs/AI_EMPLOYEES_GUIDE.md');
    if (shots) await page.screenshot({path: path.join(shots, 'docs-guide.png'), fullPage: false});
    await page.locator('article a', {hasText: 'EMPLOYEE_INPUTS.md'}).first().click();
    await page.waitForFunction(() => location.hash.startsWith('#/EMPLOYEE_INPUTS.md'));
    await page.waitForFunction(() => document.querySelector('article h1')?.textContent.trim() === 'Employee input recipes');

    // Section anchors from the TOC scroll and update the address.
    await page.goto(base + '/docs/#/docs/AI_EMPLOYEES_GUIDE.md?s=input-format');
    await page.waitForSelector('#input-format');
    await page.waitForFunction(() => document.getElementById('input-format').getBoundingClientRect().top < 200);

    // Search: keyboard shortcut, results, open with Enter.
    await page.keyboard.press('Control+k');
    await page.waitForSelector('#search-modal:not([hidden])');
    await page.locator('#search-input').fill('envelope digest');
    await page.waitForSelector('#search-results li[role=option]');
    assert((await page.locator('#search-results mark').count()) > 0, 'matches highlighted');
    const firstHref = await page.locator('#search-results li[role=option] a').first().getAttribute('href');
    await page.keyboard.press('Enter');
    await page.waitForSelector('#search-modal', {state: 'hidden'});
    await page.waitForFunction(href => location.hash === href, firstHref);

    // Every document renders without a script error (smoke over the full set).
    for (const doc of manifest.documents) {
      await page.evaluate(p => { location.hash = '#/' + p.split('/').map(encodeURIComponent).join('/'); }, doc.path);
      await page.waitForFunction(p => document.querySelector('#nav a[aria-current="page"]')?.dataset.path === p, doc.path);
    }

    // Hostile Markdown stays inert text.
    await page.route('**/docs/content/docs/SECURITY.md', route => route.fulfill({contentType: 'text/markdown', body:
      '# Injection fixture\n\n<script>window.injected=1</script>\n\n<img src=x onerror="window.injected=1">\n\n' +
      '[click](javascript:window.injected=1) [data](data:text/html,x) <b onclick="window.injected=1">bold</b>\n\n' +
      '![remote](https://fixture.invalid/x.png)\n\n| a | b |\n|---|---|\n| <i>x</i> | `<svg onload=1>` |\n'}));
    await page.goto(base + '/docs/#/docs/SECURITY.md');
    await page.waitForSelector('article h1');
    assert.equal(await page.evaluate(() => window.injected), undefined);
    assert.equal(await page.locator('article script, article img, article svg, article [onclick], article [onerror]').count(), 0);
    assert.equal(await page.locator('article a[href^="javascript:"], article a[href^="data:"]').count(), 0);
    await page.unroute('**/docs/content/docs/SECURITY.md');

    // Missing page and theme toggle.
    await page.goto(base + '/docs/#/docs/NOPE.md');
    await page.waitForSelector('.empty h1');
    const before = await page.evaluate(() => document.documentElement.dataset.theme);
    await page.locator('#theme-toggle').click();
    assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), before === 'dark' ? 'light' : 'dark');
    await page.locator('#theme-toggle').click();

    // Mobile: drawer navigation, no horizontal overflow.
    await page.setViewportSize({width: 390, height: 844});
    await page.goto(base + '/docs/#/docs/AI_EMPLOYEES_GUIDE.md');
    await page.waitForSelector('article h1');
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'no horizontal overflow');
    await page.locator('#menu-toggle').click();
    await page.waitForFunction(() => document.body.classList.contains('nav-open'));
    await page.waitForTimeout(350); // drawer slide-in
    if (shots) await page.screenshot({path: path.join(shots, 'docs-mobile.png'), fullPage: false});

    assert.deepEqual(external, []);
    assert.deepEqual(errors, []);
    assert.deepEqual(violations.filter(v => !/404/.test(v)), []);
    console.log(JSON.stringify({passed: true, pages_rendered: manifest.totals.documents, categories: manifest.categories.length,
                                external_requests: 0, browser_errors: 0, csp: 'unchanged', injection: 'rejected', mobile_overflow: false}));
  } finally {
    if (browser) await browser.close();
    await new Promise(resolve => server.close(resolve));
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
