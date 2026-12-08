// The campaigns are read from the API and written into the table as text.
(() => {
  const rows = document.getElementById("research-rows");
  const cell = (tr, text, cls) => tr.appendChild(textEl("td", text, cls));
  async function list() {
    let answer;
    try {
      answer = await apiCall("GET", "/v1/research");
    } catch (err) {
      const tr = document.createElement("tr");
      cell(tr, `The campaigns cannot be read: ${err.message}`, "failed").colSpan = 4;
      rows.replaceChildren(tr);
      return;
    }
    rows.replaceChildren();
    for (const c of answer.campaigns || []) {
      const tr = document.createElement("tr");
      const name = cell(tr, "");
      const a = document.createElement("a"); a.href = "#"; a.textContent = c.name;
      a.addEventListener("click", (e) => { e.preventDefault(); show(c.id); });
      name.append(a, document.createElement("br"));
      name.append(Object.assign(document.createElement("span"), {className: "muted", textContent:
        `by ${c.created_by || "?"} ${c.every_s ? ", every " + Math.round(c.every_s / 3600) + " h" : ""}`}));
      cell(tr, c.state + (c.error ? ": " + c.error : ""), c.state === "failed" ? "failed" : (c.state === "running" ? "progress" : ""));
      const p = c.plan || {};
      cell(tr, `${(p.packages || []).length} packages of ${(p.assets || []).join(", ")}; ${(p.searches || []).join(", ")}; ` +
        `${p.window_days} days; budget ${p.budget ? p.budget.queries + " queries, " + p.budget.articles + " articles" : ""}`, "muted");
      const res = c.results || {};
      const found = cell(tr, c.results ? "" : "—");
      if (c.results) {
        // What the campaign came to, as a funnel: each step a figure over a bar, as wide as
        // its share of what the searches returned; what matches a package in the red of a
        // finding.
        const steps = [[res.queries, "queries"], [res.candidates, "returned"], [res.articles, "new articles"],
          [res.read, "read"], [res.findings, "matching"]];
        const most = Math.max(1, ...steps.map(([n]) => n || 0));
        const funnel = Object.assign(document.createElement("div"), {className: "funnel"});
        for (const [n, label] of steps) {
          const step = Object.assign(document.createElement("div"), {className: "funnel-step" + (label === "matching" ? " matching" : "")});
          const bar = Object.assign(document.createElement("span"), {className: "meter"});
          const fill = document.createElement("span");
          fill.style.width = `${Math.max(3, Math.round(100 * (n || 0) / most))}%`;
          bar.append(fill);
          step.append(Object.assign(document.createElement("b"), {textContent: String(n ?? 0)}), bar,
            Object.assign(document.createElement("span"), {className: "muted", textContent: label}));
          funnel.append(step);
        }
        found.append(funnel);
        const notes = [res.stopped, (res.failures || []).length ? `${res.failures.length} failures` : ""].filter(Boolean);
        if (notes.length) found.append(Object.assign(document.createElement("div"), {className: "muted", textContent: notes.join("; ")}));
      }
      const run = document.createElement("button"); run.type = "button"; run.className = "btn"; run.textContent = "run again";
      run.disabled = c.state === "running" || c.state === "planned";
      run.addEventListener("click", async () => {
        busy(run, "starting…");
        try { await apiCall("POST", `/v1/research/${c.id}/run`); } catch (err) { notice(err.message); }
        list();
      });
      tr.lastChild.append(document.createElement("br"), run);
      rows.append(tr);
    }
    if (!rows.children.length) {
      const tr = document.createElement("tr"); cell(tr, "No campaign yet.", "muted").colSpan = 4; rows.append(tr);
    }
  }
  async function show(id) {
    let a;
    try {
      a = await apiCall("GET", `/v1/research/${id}`);
    } catch (err) {
      notice(err.message);
      return;
    }
    document.getElementById("research-detail-name").textContent = a.campaign.name;
    const body = document.getElementById("research-found");
    body.replaceChildren();
    for (const d of a.discoveries) {
      const tr = document.createElement("tr");
      cell(tr, `${d.search}: ${d.query}`, "muted");
      const td = cell(tr, "");
      if (/^https?:\/\//.test(d.url)) { const l = document.createElement("a"); l.href = d.url; l.rel = "noreferrer noopener"; l.textContent = d.title; td.append(l); }
      else td.textContent = d.title;
      if (d.summary) td.append(Object.assign(document.createElement("div"), {textContent: d.summary}));
      cell(tr, d.state === "extracted" ? (d.vulnerability ? "reports a vulnerability" : "no affected package") : d.state);
      body.append(tr);
    }
    document.getElementById("research-detail").hidden = false;
  }
  const form = document.getElementById("research-form");
  if (form) form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const state = document.getElementById("research-state");
    const asset = document.getElementById("research-asset").value;
    const packages = document.getElementById("research-packages").value.split(",").map((s) => s.trim()).filter(Boolean);
    const assets = packages.length ? {packages} : asset === "*" ? {all: true}
      : {repository: asset.split("|")[0], branch: asset.split("|")[1]};
    // A branch chosen is researched in its own project; otherwise in the one chosen.
    const chosen = document.getElementById("research-asset").selectedOptions[0];
    const project = (!packages.length && chosen.dataset.project) || document.getElementById("research-project").value;
    const body = {project, assets, window_days: Number(document.getElementById("research-window").value),
      budget: {queries: Number(document.getElementById("research-queries").value), articles: Number(document.getElementById("research-articles").value)},
      every: document.getElementById("research-every").value};
    const back = busy(form, "planning…");
    try {
      const a = await apiCall("POST", "/v1/research", body);
      state.className = "muted";
      state.textContent = `planned: ${(a.plan.packages || []).length} packages; it runs within a minute`;
    } catch (err) {
      state.className = "failed";
      state.textContent = err.message;
    } finally {
      back();
    }
    list();
  });
  list();
  setInterval(list, 15000);
  // A campaign is a project's: the projects where the reader may run research, offered
  // only when there is a choice.
  (async () => {
    const select = document.getElementById("research-project");
    if (!select) return;
    const projects = await projectsWith("research");
    select.replaceChildren(...projects.map((p) => Object.assign(document.createElement("option"), {value: p.slug, textContent: p.slug})));
    select.closest(".project-field").hidden = projects.length < 2;
  })();
})();
