// The flow view of the graph page: the vulnerabilities of the latest check of every branch,
// from their ecosystem through their package to their repository, as a Sankey diagram.  A
// band counts distinct (vulnerability, package, repository) triples, so the branches of a
// repository count a vulnerability once.  Suppressed findings are left out.
(() => {
  const flowView = document.getElementById('flow-view');
  const flowState = document.getElementById('flow-state');
  // The order the stripes of a band are stacked in, the worst on top.
  const severities = Object.freeze(['critical', 'high', 'medium', 'low', 'unknown']);
  let data = null;

  const json = async (path) => {
    const r = await fetch(path, {credentials: 'same-origin'});
    if (!r.ok) throw new Error(`${path}: ${r.status}`);
    return r.json();
  };
  const severityOf = (s) => severities.includes(s) ? s : 'unknown';
  const maxPackages = 25;
  const svg = document.getElementById('flow');
  const svgNS = 'http://www.w3.org/2000/svg';
  const el = (tag, attrs = {}, text) => {
    const n = document.createElementNS(svgNS, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    if (text !== undefined) n.textContent = text;
    return n;
  };
  // The geometry of the drawing, in pixels.
  // The outer columns, the ecosystems and the repositories, are spaced out more than the
  // packages.
  // A gap holds a label, whose node may be thinner than it, and the bands share a height
  // of their own, so that they stay readable however many nodes a column has.
  const nodeWidth = 12, gaps = [24, 16, 24], pad = 16, bandsHeight = 320, labelGap = 6;

  // load reads the latest succeeded check of every branch and gathers its unsuppressed
  // findings into triples, each keeping its severity, versions and branches.
  async function load() {
    const {branches} = await json('/v1/vulns');
    const checked = branches.filter((b) => b.latest && b.latest.status === 'succeeded');
    const checks = await Promise.all(checked.map((b) => json(
      `/v1/vulns/${encodeURIComponent(b.branch.repository)}/${encodeURIComponent(b.branch.branch)}/checks/${b.latest.id}`)
      .then((c) => ({b: b.branch, findings: c.findings || []}))));
    const triples = new Map();
    const sbom = new Set();
    for (const {b, findings} of checks) {
      if (b.source === 'sbom') sbom.add(b.repository);
      for (const f of findings) {
        if (f.ignored) continue;
        const key = JSON.stringify([f.osv_id, f.ecosystem, f.package, b.repository]);
        let t = triples.get(key);
        if (!t) {
          t = {osv: f.osv_id, ecosystem: f.ecosystem, package: f.package, repository: b.repository,
            severity: severityOf(f.severity), versions: new Set(), branches: new Set()};
          triples.set(key, t);
        }
        t.versions.add(f.version);
        t.branches.add(b.branch);
      }
    }
    return aggregate([...triples.values()], sbom);
  }

  // aggregate builds the nodes, an ecosystem, a package or a repository, and the links
  // between neighbouring columns, each counting its triples per severity.
  function aggregate(triples, sbom) {
    // Past maxPackages, the packages with the fewest triples are drawn as one node.
    const sizes = new Map();
    for (const t of triples) {
      const k = t.ecosystem + '/' + t.package;
      sizes.set(k, (sizes.get(k) || 0) + 1);
    }
    const kept = new Set([...sizes.entries()].sort((a, b) => b[1] - a[1])
      .slice(0, sizes.size > maxPackages ? maxPackages - 1 : maxPackages).map(([k]) => k));
    const others = sizes.size - kept.size;
    const nodes = new Map();
    const links = new Map();
    const node = (id, column, label) => {
      let n = nodes.get(id);
      if (!n) nodes.set(id, n = {id, column, label, triples: [], sbom: column === 2 && sbom.has(label)});
      return n;
    };
    const link = (from, to, t) => {
      const id = from.id + '\u0000' + to.id;
      let l = links.get(id);
      if (!l) links.set(id, l = {id, from, to, triples: [], counts: Object.fromEntries(severities.map((s) => [s, 0]))});
      l.triples.push(t);
      l.counts[t.severity]++;
    };
    for (const t of triples) {
      const e = node('ecosystem:' + t.ecosystem, 0, t.ecosystem);
      const p = kept.has(t.ecosystem + '/' + t.package)
        ? Object.assign(node('package:' + t.ecosystem + '/' + t.package, 1, t.package), {ecosystem: t.ecosystem})
        : node('package:', 1, `other (${others})`);
      const r = node('repository:' + t.repository, 2, t.repository);
      for (const n of [e, p, r]) n.triples.push(t);
      link(e, p, t);
      link(p, r, t);
    }
    return {triples, nodes: [...nodes.values()], links: [...links.values()]};
  }

  // The bounds of the ordering, so that it ends in a fixed time whatever the data: sweeps
  // and passes of swaps are counted, the exhaustive search runs only on a column whose
  // orders, times the work of counting crossings, fit in a budget of operations, and the
  // whole stops at a deadline, keeping the best order found.
  const sweeps = 8, swapPasses = 20, searchBudget = 2e6, countBudget = 4e6, deadlineMs = 50;

  // order sets each node's rank in its column so that the bands cross little, a crossing
  // weighing the product of the two bands' widths.  It sweeps the columns by the
  // barycentre of their links (Sugiyama), swaps neighbours while that lowers the crossings
  // (Gansner et al.'s transpose), and tries every order of the outer columns small enough.
  function order(nodes, links) {
    const deadline = performance.now() + deadlineMs;
    const late = () => performance.now() > deadline;
    const columns = [0, 1, 2].map((c) => nodes.filter((n) => n.column === c)
      .sort((a, b) => b.triples.length - a.triples.length));
    const rank = (col) => columns[col].forEach((n, i) => { n.rank = i; });
    [0, 1, 2].forEach(rank);
    // Each pair of neighbouring columns, with the links between them.
    const pairs = [links.filter((l) => l.from.column === 0), links.filter((l) => l.from.column === 1)];
    const crossings = (pair) => {
      const ls = pairs[pair];
      let sum = 0;
      for (let a = 0; a < ls.length; a++) {
        for (let b = a + 1; b < ls.length; b++) {
          if ((ls[a].from.rank - ls[b].from.rank) * (ls[a].to.rank - ls[b].to.rank) < 0) {
            sum += ls[a].triples.length * ls[b].triples.length;
          }
        }
      }
      return sum;
    };
    const total = () => crossings(0) + crossings(1);
    // Past countBudget, a count of the crossings alone costs too much: the columns are
    // only swept, and the last sweep is kept.
    const counted = pairs[0].length ** 2 + pairs[1].length ** 2 <= countBudget;
    // The pairs a column's order changes the crossings of.
    const touched = (col) => col === 0 ? [0] : col === 2 ? [1] : [0, 1];
    const cost = (col) => touched(col).reduce((sum, p) => sum + crossings(p), 0);

    let best = counted ? total() : 0;
    let bestOrder = columns.map((c) => [...c]);
    const keep = () => {
      if (!counted) {
        bestOrder = columns.map((c) => [...c]);
        return;
      }
      const now = total();
      if (now < best) {
        best = now;
        bestOrder = columns.map((c) => [...c]);
      }
    };
    const barycentre = (n, side) => {
      let sum = 0, weight = 0;
      for (const l of links) {
        const other = side === 'in' ? (l.to === n && l.from) : (l.from === n && l.to);
        if (!other) continue;
        sum += other.rank * l.triples.length;
        weight += l.triples.length;
      }
      return weight ? sum / weight : n.rank;
    };
    const sweep = (col, side) => {
      for (const n of columns[col]) n.centre = barycentre(n, side);
      columns[col].sort((a, b) => a.centre - b.centre);
      rank(col);
      keep();
    };
    for (let i = 0; i < sweeps && !late(); i++) {
      sweep(1, 'in');
      sweep(2, 'in');
      sweep(1, 'out');
      sweep(0, 'out');
    }
    columns.forEach((c, i) => { columns[i] = [...bestOrder[i]]; rank(i); });

    // swap exchanges neighbours of a column while that lowers its crossings.  Each kept
    // swap lowers a whole number, so the passes would end anyway; they are counted too.
    const swap = (col) => {
      const c = columns[col];
      for (let pass = 0; pass < swapPasses && !late(); pass++) {
        let improved = false;
        for (let i = 0; i + 1 < c.length && !late(); i++) {
          const before = cost(col);
          [c[i], c[i + 1]] = [c[i + 1], c[i]];
          rank(col);
          if (cost(col) < before) improved = true;
          else {
            [c[i], c[i + 1]] = [c[i + 1], c[i]];
            rank(col);
          }
        }
        if (!improved) break;
      }
    };

    // search tries every order of an outer column, by Heap's algorithm, when their number
    // times the work of counting the crossings fits in the budget.
    const search = (col) => {
      const c = columns[col];
      const work = pairs[touched(col)[0]].length ** 2;
      let orders = 1;
      for (let i = 2; i <= c.length; i++) orders *= i;
      if (orders * work > searchBudget) return;
      let lowest = cost(col), kept = [...c];
      const counter = new Array(c.length).fill(0);
      for (let i = 0; i < c.length && !late();) {
        if (counter[i] < i) {
          const j = i % 2 === 0 ? 0 : counter[i];
          [c[j], c[i]] = [c[i], c[j]];
          rank(col);
          const now = cost(col);
          if (now < lowest) {
            lowest = now;
            kept = [...c];
          }
          counter[i]++;
          i = 0;
        } else {
          counter[i] = 0;
          i++;
        }
      }
      columns[col] = kept;
      rank(col);
    };

    if (counted) {
      for (const col of [1, 0, 2, 1]) swap(col);
      search(0);
      search(2);
      swap(1);
    }
    return columns;
  }

  // measure answers the widest of the labels, drawn as they will be.
  function measure(labels, cls) {
    let widest = 0;
    for (const text of labels) {
      const t = el('text', {class: cls}, text);
      svg.append(t);
      widest = Math.max(widest, t.getComputedTextLength());
      t.remove();
    }
    return widest;
  }

  // fit shortens a label to room pixels with what follows it, keeping its end, which tells
  // the packages apart; the tooltip gives it whole.
  function fit(label, after, cls, room) {
    let kept = label.length, shown = label;
    while (kept > 1 && measure([shown + after], cls) > room) shown = '\u2026' + label.slice(-(--kept));
    return shown;
  }

  // band is the outline of a stripe from (x0, y0) to (x1, y1), h high at both ends.
  const band = (x0, y0, x1, y1, h) => {
    const xm = (x0 + x1) / 2;
    return `M${x0},${y0}C${xm},${y0} ${xm},${y1} ${x1},${y1}` +
      `L${x1},${y1 + h}C${xm},${y1 + h} ${xm},${y0 + h} ${x0},${y0 + h}Z`;
  };

  const sbomIcon = (x, y) => {
    const icon = el('svg', {x, y, width: 12, height: 12, viewBox: '0 0 24 24', class: 'flow-sbom'});
    for (const d of ['M12 3v12', 'm17 8-5-5-5 5', 'M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4']) icon.append(el('path', {d}));
    return icon;
  };

  // draw lays out the columns across the box and draws the nodes, the bands and the labels.
  function draw() {
    svg.replaceChildren();
    const {nodes, links, triples} = data;
    if (!triples.length) {
      svg.setAttribute('height', 0);
      return;
    }
    const columns = order(nodes, links);
    const width = svg.getBoundingClientRect().width;
    const height = Math.max(...columns.map((c, i) => gaps[i] * (c.length - 1))) + bandsHeight + 2 * pad;
    svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
    svg.setAttribute('height', height);
    const counted = (n) => `${n.label} ${n.triples.length}`;
    const left = measure(columns[0].map(counted), 'flow-label') + labelGap + pad;
    const right = measure(columns[2].map(counted), 'flow-label') + labelGap + pad + 16;
    const xs = [left, (left + width - right - nodeWidth) / 2, width - right - nodeWidth];
    // One scale for every column: each holds every triple once.
    const k = Math.min(...columns.map((col, c) => (height - 2 * pad - gaps[c] * (col.length - 1)) / triples.length));
    columns.forEach((col, c) => {
      const used = triples.length * k + gaps[c] * (col.length - 1);
      let y = (height - used) / 2;
      for (const n of col) {
        n.x = xs[c];
        n.y = y;
        n.h = n.triples.length * k;
        n.outY = n.inY = y;
        y += n.h + gaps[c];
      }
    });
    // Each node's bands leave it, and reach it, in the order of the nodes at their other end.
    const sorted = [...links].sort((a, b) => a.to.y - b.to.y || a.from.y - b.from.y);
    const bands = el('g', {class: 'flow-bands'});
    for (const l of sorted) {
      l.y0 = l.from.outY;
      l.from.outY += l.triples.length * k;
    }
    for (const l of [...links].sort((a, b) => a.from.y - b.from.y || a.to.y - b.to.y)) {
      l.y1 = l.to.inY;
      l.to.inY += l.triples.length * k;
    }
    for (const l of sorted) {
      const g = el('g', {class: 'flow-link'});
      let offset = 0;
      for (const s of severities) {
        const h = l.counts[s] * k;
        if (!h) continue;
        g.append(el('path', {class: `flow-band ${s}`,
          d: band(l.from.x + nodeWidth, l.y0 + offset, l.to.x, l.y1 + offset, h)}));
        offset += h;
      }
      l.element = g;
      bands.append(g);
    }
    svg.append(bands);
    const labels = el('g');
    for (const n of nodes) {
      n.element = el('rect', {class: 'flow-node', x: n.x, y: n.y, width: nodeWidth, height: Math.max(n.h, 1)});
      svg.append(n.element);
      const y = n.y + n.h / 2;
      const text = el('text', {class: 'flow-label' + (n.column === 1 && n.id !== 'package:' ? ' mono' : ''),
        y, 'dominant-baseline': 'middle', 'data-node': n.id});
      const room = xs[2] - xs[1] - nodeWidth - 2 * labelGap;
      const label = n.column === 1 ? fit(n.label, ' ' + n.triples.length, 'flow-label mono', room) : n.label;
      text.append(label, el('tspan', {class: 'flow-count'}, ' ' + n.triples.length));
      if (n.column === 0) {
        text.setAttribute('x', n.x - labelGap);
        text.setAttribute('text-anchor', 'end');
      } else {
        let x = n.x + nodeWidth + labelGap;
        if (n.sbom) {
          labels.append(sbomIcon(x, y - 6));
          x += 16;
        }
        text.setAttribute('x', x);
      }
      labels.append(text);
    }
    svg.append(labels);
    for (const n of nodes) {
      const href = target(n);
      for (const e of [n.element, ...labels.querySelectorAll(`[data-node="${CSS.escape(n.id)}"]`)]) {
        hover(e, n.triples, `${n.label}: ${n.triples.length}`);
        if (href) {
          e.classList.add('flow-link-to');
          e.addEventListener('click', () => { location.href = href; });
        }
      }
    }
    for (const l of links) hover(l.element, l.triples, `${l.from.label} → ${l.to.label}: ${l.triples.length}`);
  }

  // target answers the page a node opens: a package's installations, a repository's
  // threats.  An ecosystem, and the packages grouped as other, open none.
  const target = (n) => {
    if (n.column === 1 && n.ecosystem) {
      return '/inventory?' + new URLSearchParams({ecosystem: n.ecosystem, package: n.label});
    }
    if (n.column === 2) return '/threats?' + new URLSearchParams({repository: n.label});
    return null;
  };

  // The tooltip is graph.js's, so that it takes the theme the same way.
  const tip = document.getElementById('node-tip');
  const maxLines = 20;
  // describe answers the vulnerabilities of triples, the worst first, a line each.
  function describe(title, triples) {
    const rank = (t) => severities.indexOf(t.severity);
    const sorted = [...triples].sort((a, b) => rank(a) - rank(b) || a.osv.localeCompare(b.osv));
    const lines = sorted.slice(0, maxLines).map((t) =>
      `${t.severity} · ${t.osv} · ${t.package} ${[...t.versions].join(', ')} · ${t.repository} (${[...t.branches].join(', ')})`);
    if (sorted.length > maxLines) lines.push(`and ${sorted.length - maxLines} more`);
    return [title, ...lines].join('\n');
  }
  // hover lights, on the pointer, the bands and the nodes that carry any of triples, and
  // fades the rest.
  function hover(element, triples, title) {
    const carried = new Set(triples);
    const carries = (x) => x.triples.some((t) => carried.has(t));
    element.addEventListener('pointerenter', () => {
      for (const l of data.links) l.element.classList.toggle('faded', !carries(l));
      for (const n of data.nodes) n.element.classList.toggle('faded', !carries(n));
    });
    element.addEventListener('pointermove', (ev) => {
      tip.textContent = describe(title, triples);
      tip.hidden = false;
      tip.style.left = `${ev.clientX + 12}px`;
      tip.style.top = `${ev.clientY + 14}px`;
    });
    element.addEventListener('pointerleave', () => {
      tip.hidden = true;
      for (const e of svg.querySelectorAll('.faded')) e.classList.remove('faded');
    });
  }

  async function showFlow() {
    if (data) { draw(); return; }
    flowState.textContent = 'Reading the latest checks…';
    try {
      data = await load();
    } catch (err) {
      flowState.textContent = 'The checks could not be read: ' + err.message;
      return;
    }
    flowState.textContent = data.triples.length ? '' : 'No unsuppressed vulnerability in the latest checks.';
    draw();
  }
  window.addEventListener('resize', () => { if (data && !flowView.hidden) draw(); });

  // paths.js shows the view, chosen by the page's switch, and tells when it does.
  document.addEventListener('graph:flow', showFlow);
  if (!flowView.hidden) showFlow();
})();
