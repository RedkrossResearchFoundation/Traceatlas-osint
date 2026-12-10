/* TraceAtlas OSINT specialist employees: same-origin, CSRF-protected, text-only rendering. */
(() => {
  "use strict";
  const base = location.pathname.startsWith("/employee/") ? "/employee" : "";
  const el = id => document.getElementById(id);
  let staff = [];
  let current = null;
  let lastResult = null;

  function text(host, value, tag = "p", cls = "") {
    const node = document.createElement(tag);
    node.textContent = String(value ?? "");
    if (cls) node.className = cls;
    host.append(node);
    return node;
  }
  function fail(error) { el("error").textContent = error.message || String(error); }

  async function api(path, payload) {
    const options = {};
    if (payload) {
      const session = await (await fetch(base + "/api/session")).json();
      options.method = "POST";
      options.headers = {"Content-Type": "application/json", "X-TraceAtlas-CSRF": session.csrf_token};
      options.body = JSON.stringify(payload);
    }
    const response = await fetch(base + path, options);
    const body = await response.json();
    if (!response.ok) throw Error(body.error || "Request failed");
    return body;
  }

  function renderRoster() {
    const filter = el("filter").value.trim().toLowerCase();
    const host = el("roster");
    host.replaceChildren();
    let group = "";
    for (const row of staff) {
      const hay = (row.discipline + " " + row.name + " " + row.method + " " + row.group).toLowerCase();
      if (filter && !hay.includes(filter)) continue;
      if (row.group !== group) { group = row.group; text(host, group, "h3"); }
      const button = document.createElement("button");
      button.type = "button";
      button.className = "emp";
      button.setAttribute("role", "listitem");
      button.setAttribute("aria-current", String(current?.discipline === row.discipline));
      text(button, row.discipline, "b");
      text(button, row.method, "small");
      button.addEventListener("click", () => select(row.discipline));
      host.append(button);
    }
    if (!host.children.length) text(host, "No employee matches that filter.", "p", "muted");
  }

  function select(label) {
    current = staff.find(row => row.discipline === label) || null;
    if (!current) return;
    el("error").textContent = "";
    el("title").textContent = current.discipline + " · " + current.group;
    el("method").textContent = current.method;
    el("guards").textContent = "Escalates to a human on: " + (current.escalates_on.join(", ") || "none") +
      ". Never does: " + (current.prohibited.join(", ") || "none") + ".";
    el("work").hidden = false;
    el("result").hidden = true;
    el("procedure-box").hidden = true;
    el("input").value = "";
    renderRoster();
    history.replaceState(null, "", "#" + current.discipline);
  }

  async function find() {
    const host = el("suggestions");
    host.replaceChildren();
    try {
      const found = await api("/api/employees/find?q=" + encodeURIComponent(el("need").value));
      if (!found.matches.length) text(host, "No suggestion. Try other words or browse the list.", "p", "muted");
      for (const match of found.matches) {
        const button = document.createElement("button");
        button.type = "button";
        button.className = "emp";
        text(button, match.discipline, "b");
        text(button, match.method, "small");
        button.addEventListener("click", () => select(match.discipline));
        host.append(button);
      }
    } catch (error) { fail(error); }
  }

  async function loadSample() {
    try {
      const sample = await api("/api/employees/sample?discipline=" + encodeURIComponent(current.discipline));
      el("input").value = JSON.stringify(sample, null, 2);
    } catch (error) { fail(error); }
  }

  async function showProcedure() {
    try {
      const guide = await api("/api/employees/procedure?discipline=" + encodeURIComponent(current.discipline));
      el("procedure-text").textContent = guide.markdown;
      el("procedure-box").hidden = false;
      el("procedure-box").open = true;
    } catch (error) { fail(error); }
  }

  function list(host, rows, render) {
    host.replaceChildren();
    if (!rows.length) { text(host, "None.", "p", "muted"); return; }
    for (const row of rows.slice(0, 200)) {
      const div = document.createElement("div");
      div.className = "record";
      render(div, row);
      host.append(div);
    }
    if (rows.length > 200) text(host, (rows.length - 200) + " more in the full JSON.", "p", "muted");
  }

  async function run() {
    el("error").textContent = "";
    let input;
    try { input = JSON.parse(el("input").value); } catch { return fail(Error("Input is not valid JSON")); }
    if (!el("authorized").checked) return fail(Error("Confirm that you are authorized to analyze these records."));
    const button = el("run");
    button.disabled = true;
    try {
      const result = await api("/api/employees/analyze", {discipline: current.discipline, input, authorized: true});
      lastResult = result;
      el("result").hidden = false;
      const status = el("status");
      status.textContent = result.status;
      status.className = "badge" + (result.status === "ANALYSIS_COMPLETE" ? "" : result.status === "PARTIAL" ? " warn" : " bad");
      const findings = result.findings || [], issues = result.issues || [];
      el("n-findings").textContent = findings.length;
      el("n-issues").textContent = issues.length;
      const used = new Set(findings.flatMap(f => f.record_ids || []));
      el("n-records").textContent = used.size;
      el("n-calls").textContent = (result.network_calls ?? 0) + " / " + (result.model_calls ?? 0);
      list(el("findings"), findings, (div, f) => {
        text(div, f.summary || f.statement || f.kind || "Finding", "strong");
        text(div, (f.kind ? f.kind + " · " : "") + "records " + (f.record_ids || []).join(", ") +
          " · sources " + (f.source_ids || []).join(", "), "small");
      });
      list(el("issues"), issues, (div, i) => {
        text(div, i.code ? i.code + ": " + (i.message || "") : (i.message || JSON.stringify(i)));
      });
      list(el("limits"), result.limitations || [], (div, l) => text(div, l));
      el("raw").textContent = JSON.stringify(result, null, 2);
    } catch (error) { fail(error); } finally { button.disabled = false; }
  }

  function download() {
    if (!lastResult) return;
    const blob = new Blob([JSON.stringify(lastResult, null, 2)], {type: "application/json"});
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = (current?.discipline || "employee").toLowerCase() + "-draft.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }

  el("filter").addEventListener("input", renderRoster);
  el("find").addEventListener("click", find);
  el("need").addEventListener("keydown", event => { if (event.key === "Enter") find(); });
  el("sample").addEventListener("click", loadSample);
  el("procedure").addEventListener("click", showProcedure);
  el("run").addEventListener("click", run);
  el("download").addEventListener("click", download);

  api("/api/employees").then(body => {
    staff = body.employees;
    renderRoster();
    const wanted = decodeURIComponent(location.hash.slice(1)).toUpperCase();
    if (wanted) select(wanted);
  }).catch(fail);
})();
