// The SBOM page: what an SBOM holds, read by the server into one shape whatever its format.
// The dependencies are drawn as rings around what the SBOM describes, each component an arc
// as wide as what hangs from it, coloured by the gravest vulnerability the check found in
// it or below it.  An SBOM that records no graph, as a check's own lists every package as a
// direct dependency, is drawn by ecosystem instead.  The components, the vulnerabilities
// and the licences are tables, which sort and filter as every table does.
(() => {
  const {contents: source} = JSON.parse(document.getElementById("page-data").textContent);
  const $ = (id) => document.getElementById(id);
  const svgNS = "http://www.w3.org/2000/svg";
  const severities = ["critical", "high", "medium", "low", "unknown"];
  const graver = (a, b) => !b || (a && severities.indexOf(a) < severities.indexOf(b));
  const el = (tag, text, cls) => {
    const n = document.createElement(tag);
    if (text !== undefined && text !== null) n.textContent = text;
    if (cls) n.className = cls;
    return n;
  };
  const svg = (tag, attrs) => {
    const n = document.createElementNS(svgNS, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    return n;
  };
  const osv = (id) => {
    const a = el("a", id);
    a.href = `https://osv.dev/vulnerability/${encodeURIComponent(id)}`;
    a.target = "_blank";
    a.rel = "noreferrer noopener";
    return a;
  };
  const label = (it) => (it.group ? `${it.group}/` : "") + it.name + (it.version ? ` ${it.version}` : "");

  // The tabs, the one shown kept in the address.
  const tabs = [...document.querySelectorAll(".branch-tabs [data-tab]")];
  const panels = new Map([...document.querySelectorAll("[data-panel]")].map((p) => [p.dataset.panel, p]));
  function show(name) {
    if (!panels.has(name)) name = "chart";
    for (const t of tabs) t.setAttribute("aria-selected", String(t.dataset.tab === name));
    for (const [key, panel] of panels) panel.hidden = key !== name;
    history.replaceState(null, "", location.pathname + location.search + (name === "chart" ? "" : `#${name}`));
  }
  for (const t of tabs) t.addEventListener("click", () => show(t.dataset.tab));
  show(location.hash.slice(1));

  fetch(source, {credentials: "same-origin"})
    .then((r) => r.json().then((body) => {
      if (!r.ok) throw new Error(body.error || `the SBOM could not be read: ${r.status}`);
      return body;
    }))
    .then(draw, (err) => {
      $("sbom-summary").replaceChildren(el("p", err.message, "failed"));
    });

  function draw(c) {
    const byRef = new Map(c.components.map((it) => [it.ref, it]));
    summary(c);
    chart(c, byRef);
    components(c, byRef);
    vulnerabilities(c, byRef);
    counts(c);
  }

  // What the SBOM is, who made it, and what it holds, in figures.
  function summary(c) {
    const box = $("sbom-summary");
    const facts = el("dl", undefined, "band-facts");
    const fact = (term, value) => {
      if (!value) return;
      const d = el("div");
      d.append(el("dt", term), el("dd", value));
      facts.append(d);
    };
    fact("describes", [c.name, c.version].filter(Boolean).join(" "));
    // SPDX names its version with its own name, SPDX-2.3; CycloneDX gives the number alone.
    fact("format", c.format === "spdx" ? c.spec_version.replace("-", " ") : `CycloneDX ${c.spec_version}`);
    fact("made", c.timestamp ? new Date(c.timestamp).toLocaleString() : "");
    fact("by", [...c.tools, ...c.authors].join(", "));
    const withPurl = c.components.filter((it) => it.purl).length;
    const findings = el("div", undefined, "band-findings");
    findings.append(el("b", String(c.components.length)), el("span", ` component${c.components.length === 1 ? "" : "s"}, `, "muted"),
      el("b", String(withPurl)), el("span", " with a purl", "muted"));
    const found = c.found.filter((f) => !f.ignored);
    if (found.length) {
      const bar = el("span", undefined, "sevbar");
      for (const s of severities) {
        const n = found.filter((f) => f.severity === s).length;
        if (!n) continue;
        const part = el("span", undefined, s);
        part.dataset.grow = String(n);
        part.title = `${n} ${s}`;
        bar.append(part);
      }
      findings.append(el("span", " · ", "muted"), el("b", String(found.length)), el("span", " found by the check ", "muted"), bar);
    } else {
      findings.append(el("span", " · nothing found by the check", "muted"));
    }
    if (c.stated.length) findings.append(el("span", ` · ${c.stated.length} stated in the SBOM`, "muted"));
    box.replaceChildren(findings, facts);
    // The bar's parts grow by their counts, painted as every page paints its bars.
    paintBars(box);
  }

  // The tree the rings are drawn from: the SBOM's own graph from what it describes, each
  // component expanded where it is first met, or its components by ecosystem where it holds
  // no graph to follow.
  function tree(c, byRef) {
    const children = new Map();
    const link = (from, to) => {
      if (!byRef.has(to) || from === to) return;
      if (!children.has(from)) children.set(from, []);
      if (!children.get(from).includes(to)) children.get(from).push(to);
    };
    for (const it of c.components) {
      for (const d of it.depends_on) link(it.ref, d);
      if (it.parent) link(it.parent, it.ref);
    }
    const deep = c.components.some((it) => it.ref !== c.root && children.has(it.ref));
    const root = {name: c.name || "the SBOM", item: byRef.get(c.root), children: [], depth: 0};
    if (!deep) {
      const groups = new Map();
      for (const it of c.components) {
        if (it.ref === c.root || it.type === "file") continue;
        const key = it.ecosystem || it.type || "other";
        if (!groups.has(key)) groups.set(key, {name: key, group: true, children: [], depth: 1});
        groups.get(key).children.push({name: label(it), item: it, children: [], depth: 2});
      }
      root.children = [...groups.values()].sort((a, b) => b.children.length - a.children.length);
      const files = c.components.filter((it) => it.type === "file").length;
      return {root, note: "The SBOM records no dependency graph, so its components are drawn by ecosystem." +
        (files ? `  The ${files} files it lists are in the components, not drawn.` : "")};
    }
    // Each component is drawn once, under something that depends on it.  What the SBOM
    // describes counts as a parent only for what nothing else needs, since generators make
    // it depend on every package; the rest hang, breadth first, under their nearest
    // dependant, so that what a package pulls in is drawn under it.
    const needed = new Map();
    for (const [from, tos] of children) {
      if (from === c.root) continue;
      for (const to of tos) needed.set(to, (needed.get(to) || 0) + 1);
    }
    const candidates = c.root && children.has(c.root) ? children.get(c.root)
      : c.components.map((it) => it.ref).filter((ref) => ref !== c.root);
    const placed = new Set([c.root]);
    const queue = [];
    let nodes = 0;
    const limit = 4000;
    for (const ref of candidates) {
      const it = byRef.get(ref);
      if (needed.has(ref) || it.type === "file" || placed.has(ref)) continue;
      const n = {name: label(it), item: it, children: [], depth: 1};
      placed.add(ref);
      root.children.push(n);
      queue.push([n, ref]);
      nodes++;
    }
    while (queue.length && nodes < limit) {
      const [node, ref] = queue.shift();
      if (node.depth >= 10) continue;
      for (const child of children.get(ref) || []) {
        const it = byRef.get(child);
        if (placed.has(child) || it.type === "file") continue;
        const n = {name: label(it), item: it, children: [], depth: node.depth + 1};
        placed.add(child);
        node.children.push(n);
        queue.push([n, child]);
        nodes++;
      }
    }
    const parents = [...placed].filter((ref) => ref !== c.root && (children.get(ref) || []).some((d) => placed.has(d))).length;
    // What the graph does not reach still shows, by ecosystem, in a ring of its own.
    const reached = new Set();
    const walk = (n) => { if (n.item) reached.add(n.item.ref); n.children.forEach(walk); };
    walk(root);
    const loose = new Map();
    for (const it of c.components) {
      if (reached.has(it.ref) || it.ref === c.root || it.type === "file") continue;
      const key = `outside the graph: ${it.ecosystem || it.type || "other"}`;
      if (!loose.has(key)) loose.set(key, {name: key, group: true, children: [], depth: 1});
      loose.get(key).children.push({name: label(it), item: it, children: [], depth: 2});
    }
    root.children.push(...loose.values());
    const files = c.components.filter((it) => it.type === "file").length;
    let note = nodes >= limit ? `The graph is too large to draw whole: the first ${limit} components are shown.`
      : `Each component is drawn under what depends on it; ${parents} of them have dependencies of their own.`;
    if (loose.size) note += "  What the graph does not reach is drawn by ecosystem, outside it.";
    if (files) note += `  The ${files} files the SBOM lists are in the components, not drawn.`;
    return {root, note};
  }

  function chart(c, byRef) {
    const {root, note} = tree(c, byRef);
    $("sbom-chart-note").textContent = note;
    // A node is as wide as its leaves, and as grave as the gravest vulnerability in it or below.
    let depth = 0;
    const measure = (n) => {
      depth = Math.max(depth, n.depth);
      n.size = n.children.length ? 0 : 1;
      n.worst = n.item ? n.item.worst || "" : "";
      for (const child of n.children) {
        measure(child);
        n.size += child.size;
        if (graver(child.worst, n.worst)) n.worst = child.worst;
      }
    };
    measure(root);
    const box = $("sbom-chart");
    box.replaceChildren();
    const inner = 46;
    const ring = depth ? (200 - inner) / depth : 0;
    const arc = (a0, a1, r0, r1) => {
      const big = a1 - a0 > Math.PI ? 1 : 0;
      const p = (a, r) => `${(r * Math.sin(a)).toFixed(2)} ${(-r * Math.cos(a)).toFixed(2)}`;
      if (a1 - a0 >= 2 * Math.PI - 1e-6) {
        // A whole ring is two halves, an arc's ends being one point otherwise.
        return `M${p(0, r1)}A${r1} ${r1} 0 1 1 ${p(Math.PI, r1)}A${r1} ${r1} 0 1 1 ${p(0, r1)}` +
          `M${p(0, r0)}A${r0} ${r0} 0 1 0 ${p(Math.PI, r0)}A${r0} ${r0} 0 1 0 ${p(0, r0)}Z`;
      }
      return `M${p(a0, r1)}A${r1} ${r1} 0 ${big} 1 ${p(a1, r1)}L${p(a1, r0)}A${r0} ${r0} 0 ${big} 0 ${p(a0, r0)}Z`;
    };
    const centre = svg("circle", {r: inner - 2, class: `centre ${root.worst || "clean"}`, tabindex: "0", role: "button"});
    centre.setAttribute("aria-label", root.name);
    const name = svg("text", {class: "centre-name", "text-anchor": "middle", y: "4"});
    name.textContent = root.name.length > 14 ? root.name.slice(0, 13) + "…" : root.name;
    const pick = (n) => detail(n, byRef);
    centre.addEventListener("mouseenter", () => pick(root));
    centre.addEventListener("focus", () => pick(root));
    box.append(centre, name);
    const place = (n, a0, a1) => {
      let a = a0;
      for (const child of n.children) {
        const b = a + (a1 - a0) * child.size / n.size;
        // An arc too thin to see is still counted in its parent's width.
        if (b - a > 0.004) {
          const r0 = inner + (child.depth - 1) * ring, r1 = r0 + ring - 1;
          const path = svg("path", {d: arc(a, b, r0, r1), tabindex: "0", role: "button",
            class: `arc ${child.group ? "group" : ""} ${child.worst || "clean"} depth-${Math.min(child.depth, 6)}`});
          path.setAttribute("aria-label", child.name + (child.worst ? `, ${child.worst}` : ""));
          path.addEventListener("mouseenter", () => pick(child));
          path.addEventListener("focus", () => pick(child));
          path.addEventListener("click", () => pick(child));
          box.append(path);
        }
        place(child, a, b);
        a = b;
      }
    };
    place(root, 0, 2 * Math.PI);
    pick(root);
  }

  // What a component is, beside the chart or under its row.
  function facts(it, byRef) {
    const dl = el("dl", undefined, "sbom-facts");
    const add = (term, value) => {
      if (value === undefined || value === null || value === "" || (Array.isArray(value) && !value.length)) return;
      dl.append(el("dt", term));
      const dd = el("dd");
      if (value instanceof Node) dd.append(value); else dd.textContent = Array.isArray(value) ? value.join(", ") : value;
      dl.append(dd);
    };
    add("type", it.type);
    add("purl", it.purl);
    add("supplier", it.supplier);
    add("scope", it.scope === "excluded" ? "excluded: built or tested with, not shipped" : it.scope);
    add("licences", it.licences);
    add("within", it.parent && byRef.has(it.parent) ? label(byRef.get(it.parent)) : "");
    add("depends on", it.depends_on.length > 12 ? `${it.depends_on.length} components`
      : it.depends_on.map((r) => (byRef.has(r) ? label(byRef.get(r)) : r)));
    if (it.hashes.length) {
      const hashes = el("span", undefined, "mono");
      hashes.textContent = it.hashes.map((h) => `${h.alg} ${h.value}`).join("\n");
      add("hashes", hashes);
    }
    if (it.found.length) {
      const list = el("span");
      it.found.forEach((id, i) => list.append(...(i ? [", "] : []), osv(id)));
      add("found", list);
    }
    return dl;
  }

  function detail(n, byRef) {
    const box = $("sbom-detail");
    const head = el("h3", n.item ? label(n.item) : n.name);
    if (n.worst) head.append(" ", el("span", n.worst, `sev ${n.worst}`));
    box.replaceChildren(head);
    if (n.children.length) {
      box.append(el("p", `${n.size} component${n.size === 1 ? "" : "s"} drawn under it`, "muted"));
    }
    if (n.item) box.append(facts(n.item, byRef));
  }

  // The components, the vulnerable first; a row unfolds into what is known of it.  The
  // table sorts and filters as every table does.
  function components(c, byRef) {
    const rank = (it) => (it.found.length ? severities.indexOf(it.worst || "unknown") : severities.length);
    const sorted = [...c.components].sort((a, b) => rank(a) - rank(b) || label(a).localeCompare(label(b)));
    $("sbom-rows").replaceChildren(...sorted.map((it) => row(it)));
    function row(it) {
      const tr = el("tr", undefined, "sbom-row");
      tr.tabIndex = 0;
      const name = el("td");
      name.append(el("b", (it.group ? `${it.group}/` : "") + it.name));
      const vulns = el("td");
      if (it.found.length) vulns.append(el("span", `${it.found.length} · ${it.worst || "ignored"}`, `sev ${it.worst || "unknown"}`));
      tr.append(name, el("td", it.version, "mono"), el("td", it.type), el("td", it.ecosystem || "—"),
        el("td", it.licences.join(", ") || "—"), vulns);
      const unfold = () => {
        const next = tr.nextElementSibling;
        if (next && next.classList.contains("sbom-unfolded")) {
          next.remove();
          tr.setAttribute("aria-expanded", "false");
          return;
        }
        const more = el("tr", undefined, "sbom-unfolded"), cell = el("td");
        cell.colSpan = 6;
        cell.append(facts(it, byRef));
        more.append(cell);
        tr.after(more);
        tr.setAttribute("aria-expanded", "true");
      };
      tr.addEventListener("click", unfold);
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); unfold(); } });
      return tr;
    }
  }

  function vulnerabilities(c, byRef) {
    const empty = (body, text, span) => {
      const tr = el("tr"), td = el("td", text, "muted");
      td.colSpan = span;
      tr.append(td);
      body.replaceChildren(tr);
    };
    const found = [...c.found].sort((a, b) => severities.indexOf(a.severity) - severities.indexOf(b.severity));
    $("sbom-found").replaceChildren(...found.map((f) => {
      const tr = el("tr", undefined, f.ignored ? "ignored" : "");
      const id = el("td");
      id.append(osv(f.id));
      if (f.summary) id.append(el("div", f.summary, "muted"));
      const sev = el("td");
      sev.append(el("span", f.ignored ? `${f.severity}, ignored` : f.severity, `sev ${f.severity}`));
      tr.append(id, sev, el("td", `${f.package} ${f.version}`, "mono"), el("td", f.fixed || "—", "mono"),
        el("td", f.ref && byRef.has(f.ref) ? label(byRef.get(f.ref)) : "no component matched"));
      return tr;
    }));
    if (!found.length) empty($("sbom-found"), "The check found nothing in these components.", 5);
    $("sbom-stated").replaceChildren(...c.stated.map((s) => {
      const tr = el("tr");
      const id = el("td");
      id.append(osv(s.id));
      const sev = el("td");
      if (s.severity) sev.append(el("span", s.severity, `sev ${s.severity}`));
      const why = el("td", [s.justification, s.detail].filter(Boolean).join(": ") || "—");
      tr.append(id, sev, el("td", (s.state || "—").replaceAll("_", " ")), why,
        el("td", s.affects.map((r) => (byRef.has(r) ? label(byRef.get(r)) : r)).join(", ")));
      return tr;
    }));
    if (!c.stated.length) empty($("sbom-stated"), "The SBOM states no vulnerability.", 5);
  }

  function counts(c) {
    const fill = (id, list) => {
      $(id).replaceChildren(...list.map((x) => {
        const tr = el("tr");
        tr.append(el("td", x.name), el("td", String(x.n), "num"));
        return tr;
      }));
    };
    fill("sbom-licences", c.licences);
    fill("sbom-types", c.types);
    fill("sbom-ecosystems", c.ecosystems);
  }
})();
