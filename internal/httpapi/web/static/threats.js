// The filters narrow and order the rows in the page; they are kept in the address, so a
// view can be shared, and the dashboard's figures link to theirs.  A branch chosen narrows
// the maturity and triage filters to that branch.
(() => {
  const form = document.getElementById("threat-filters");
  const body = document.getElementById("threat-rows");
  const none = document.getElementById("threat-none");
  const rows = [...body.querySelectorAll(".threat-row")];
  const count = document.getElementById("threat-count");
  const rank = {critical: 4, high: 3, medium: 2, low: 1};
  const branchesOf = (row) => row.dataset.branches.trim().split(/\s+/).filter(Boolean)
    .map((b) => { const [name, maturity, decided] = b.split("|"); return {name, maturity, decided: decided === "decided"}; });
  // A threat is one line, its branches, packages, triage and sources on a line under it that
  // a click unfolds.  The line says the most mature of its branches, and how many there are.
  // The branches each line names are read once, the filters reading them on every change.
  const branchesBy = new Map(rows.map((row) => [row, branchesOf(row)]));
  const order = ["HIGH", "MEDIUM", "LOW", "OK"];
  for (const row of rows) {
    const branches = branchesBy.get(row);
    const worst = order.find((m) => branches.some((b) => b.maturity === m));
    const cell = row.querySelector(".worst-maturity");
    if (worst) cell.append(Object.assign(document.createElement("span"), {className: `maturity ${worst}`, textContent: worst}));
    row.querySelector(".branch-count").textContent = `${branches.length} ${branches.length === 1 ? "branch" : "branches"}`;
  }
  // A line's detail is fetched the first time it unfolds, with the page's query so that it
  // keeps to the project or branch the page shows, and is kept under the line from then on.
  // The page would otherwise carry the detail of every threat, which is most of its weight.
  const details = new Map();
  const detail = (row) => details.get(row);
  function load(row) {
    const tr = document.createElement("tr");
    tr.className = "threat-row-detail";
    const cell = Object.assign(document.createElement("td"), {colSpan: 7});
    cell.append(Object.assign(document.createElement("p"), {className: "muted", textContent: "Loading…"}));
    tr.append(document.createElement("td"), cell);
    row.after(tr);
    details.set(row, tr);
    fetch(`/threats/${encodeURIComponent(row.dataset.id)}/detail${location.search}`, {credentials: "same-origin"})
      .then(async (r) => {
        const text = await r.text();
        if (!r.ok) {
          let said;
          try { said = JSON.parse(text).error; } catch { /* not the API's error */ }
          throw new Error(said || `${r.status}`);
        }
        cell.innerHTML = text;
        paintDates(cell);
        paintBars(cell);
        bindTriage(cell);
      })
      .catch((err) => {
        details.delete(row);
        cell.replaceChildren(Object.assign(document.createElement("p"), {className: "failed",
          textContent: `The detail could not be read: ${err.message}`}));
        setTimeout(() => tr.remove(), 4000);
      });
  }
  const unfold = (row, open) => {
    row.classList.toggle("open", open);
    row.querySelector("button.unfold").setAttribute("aria-expanded", String(open));
    if (open && !detail(row)) load(row);
    if (detail(row)) detail(row).hidden = row.hidden || !open;
  };
  body.addEventListener("click", (e) => {
    const row = e.target.closest(".threat-row");
    if (!row || (e.target.closest("a, input, select, label") && !e.target.closest("button.unfold"))) return;
    unfold(row, !row.classList.contains("open"));
  });
  const names = [...new Set(rows.flatMap((r) => branchesBy.get(r).map((b) => b.name)))].sort();
  for (const n of names) form.on.append(new Option(n, n));
  const params = new URLSearchParams(location.search);
  for (const el of form.elements) {
    if (!el.name || !params.has(el.name)) continue;
    if (el.type === "checkbox") el.checked = params.get(el.name) === "1"; else el.value = params.get(el.name);
  }
  // A change touches only the lines whose visibility changes, and orders them again only
  // when the order asked for changes: moving every line costs more than the rest together.
  let sorted = null;
  function apply() {
    const f = Object.fromEntries(new FormData(form));
    const q = (f.q || "").trim().toLowerCase();
    let shown = 0;
    for (const row of rows) {
      const branches = branchesBy.get(row).filter((b) => !f.on || b.name === f.on);
      const ok = (!q || row.dataset.search.includes(q)) &&
        (!f.severity || row.dataset.severity === f.severity) &&
        (!f.on || branches.length > 0) &&
        (!f.maturity || branches.some((b) => b.maturity === f.maturity)) &&
        (!f.exploited || "exploited" in row.dataset) &&
        (!f.unconfirmed || "unconfirmed" in row.dataset) &&
        (!f.untriaged || branches.some((b) => !b.decided)) &&
        (!f.unread || "unread" in row.dataset) &&
        (!f.alerted || "alerted" in row.dataset) &&
        (!f.followed || "followed" in row.dataset);
      if (row.hidden === ok) row.hidden = !ok;
      const d = detail(row);
      if (d) d.hidden = !ok || !row.classList.contains("open");
      shown += ok;
    }
    if (sorted !== (f.sort || "")) {
      sorted = f.sort || "";
      const by = {
        severity: (a, b) => (rank[b.dataset.severity] || 0) - (rank[a.dataset.severity] || 0),
        epss: (a, b) => (Number(b.dataset.epss) || 0) - (Number(a.dataset.epss) || 0),
      }[f.sort];
      const ordered = [...rows].sort((a, b) => (by ? by(a, b) : 0) || b.dataset.first.localeCompare(a.dataset.first));
      body.prepend(...ordered.flatMap((r) => (detail(r) ? [r, detail(r)] : [r])));
    }
    none.hidden = shown > 0 || rows.length === 0;
    count.textContent = shown === rows.length ? `${rows.length} threats` : `${shown} of ${rows.length} threats`;
    const kept = new URLSearchParams(location.search);
    for (const el of form.elements) {
      if (!el.name) continue;
      const v = el.type === "checkbox" ? (el.checked ? "1" : "") : el.value;
      v ? kept.set(el.name, v) : kept.delete(el.name);
    }
    const query = kept.toString();
    history.replaceState(null, "", location.pathname + (query ? "?" + query : ""));
  }
  // Typing in the search waits for a pause; every other filter applies at once.
  let typing;
  form.addEventListener("input", (e) => {
    clearTimeout(typing);
    if (e.target.name === "q") typing = setTimeout(apply, 120);
    else apply();
  });
  form.addEventListener("submit", (e) => e.preventDefault());
  // Each pill says how many threats it would keep, of all those on the page.
  const has = (key) => rows.filter((r) => key in r.dataset).length;
  const counts = {exploited: has("exploited"), alerted: has("alerted"), unconfirmed: has("unconfirmed"),
    unread: has("unread"), followed: has("followed"),
    untriaged: rows.filter((r) => branchesBy.get(r).some((b) => !b.decided)).length};
  for (const n of form.querySelectorAll("[data-count]")) n.textContent = counts[n.dataset.count];
  // The threats shown, in the order shown, as a CSV file.  A field a spreadsheet would
  // read as a formula is quoted as text.
  document.getElementById("threat-export").addEventListener("click", () => {
    const field = (v) => {
      let s = String(v ?? "");
      if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
      return /[",\n\r]/.test(s) ? `"${s.replaceAll('"', '""')}"` : s;
    };
    const lines = [["threat", "also known as", "severity", "epss", "known exploited", "confirmed", "first seen",
      "branches", "summary", "told by"]];
    for (const row of body.querySelectorAll(".threat-row")) {
      if (row.hidden) continue;
      lines.push([row.querySelector(".threat-id").textContent.trim(), row.dataset.aliases,
        row.dataset.severity, row.dataset.epss, "exploited" in row.dataset ? "yes" : "no",
        "unconfirmed" in row.dataset ? "no" : "yes", row.dataset.first,
        branchesBy.get(row).map((b) => b.name).join(" "), row.querySelector(".summary")?.textContent.trim(),
        row.dataset.told]);
    }
    const csv = lines.map((l) => l.map(field).join(",")).join("\r\n") + "\r\n";
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([csv], {type: "text/csv;charset=utf-8"}));
    link.download = `threats-${new Date().toISOString().slice(0, 10)}.csv`;
    link.click();
    URL.revokeObjectURL(link.href);
  });
  // On a phone the filters fold behind one button, which says how many are set.
  const opener = document.getElementById("filters-open");
  const said = () => {
    const set = [...form.elements].filter((el) => el.name && el.name !== "sort" && (el.type === "checkbox" ? el.checked : el.value)).length;
    opener.textContent = set ? `filters · ${set}` : "filters";
  };
  opener.addEventListener("click", () => {
    const open = form.classList.toggle("open");
    opener.setAttribute("aria-expanded", String(open));
  });
  form.addEventListener("input", said);
  said();
  document.getElementById("review-alerts")?.addEventListener("click", () => {
    form.alerted.checked = true;
    apply();
    form.alerted.focus();
  });
  apply();
})();
