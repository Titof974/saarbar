// The threat graph explorer: a branch's view of the graph, or what GET /v1/graph answers
// around a node, laid out by a live force simulation, dragged about and expanded a node at
// a time.  Verified
// relationships are drawn solid, proposed ones dashed, disputed ones and contradictions
// red: what a database or a scanner gave is told apart from what a model or a similarity
// suggested.  Beside a branch's view, its affected packages, the worst first.
(() => {
  const svgNS = 'http://www.w3.org/2000/svg';
  const svg = document.getElementById('threat-graph');
  const detail = document.getElementById('graph-detail');
  const state = document.getElementById('graph-state');
  const typeBox = document.getElementById('graph-node-types');
  const assetBox = document.getElementById('graph-asset');
  const nodes = new Map(); // id -> {node, x, y, vx, vy, and fx, fy while held in place}
  const edges = new Map(); // id -> edge
  const hiddenTypes = new Set();
  const hiddenStatus = new Set();
  // Pastel: each type's colour mixed with 40% white, the reds with 20%.
  const colors = {Threat: '#de6a7d', VulnerabilityIdentifier: '#d0afe8', Observation: '#92bce8', Advisory: '#82c5bc',
    Source: '#b2babb', SourceFamily: '#bfc9ca', Claim: '#9eceee', Component: '#f0b27a', ProductVersion: '#f6c89e',
    Asset: '#7dcea0', Organization: '#78b592', Exploit: '#cd6155', Mitigation: '#73c6b6', VexStatement: '#bb8fce',
    ImpactFinding: '#e5cd6e', ResearchCampaign: '#85929e'};
  // The layout is in its own coordinates, centred on 0, 0; the view maps them to the
  // screen, following the nodes as a new graph spreads out, until zoomed with the wheel or
  // panned by dragging.  Nodes, labels and lines grow and shrink with the zoom, as far as a
  // floor that keeps them visible zoomed out.
  const view = {k: 1, x: 0, y: 0};
  let branch = null; // the branch shown, until a node is named instead
  let selected = null;
  const severities = {critical: 4, high: 3, medium: 2, moderate: 2, low: 1};
  // A click expands a node by at most this many new ones: a branch's whole inventory, or
  // a source's every article, is centred on rather than poured into the drawing.
  const maxExpansion = 40;

  const el = (tag, attrs = {}, text) => {
    const n = document.createElementNS(svgNS, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    if (text !== undefined) n.textContent = text;
    return n;
  };
  const html = (tag, text, cls) => {
    const n = document.createElement(tag);
    if (text !== undefined) n.textContent = text;
    if (cls) n.className = cls;
    return n;
  };
  // term links a word to its glossary entry, as the pages' own term links do.
  const term = (id, text, cls = 'term') => {
    const a = html('a', text, cls);
    a.href = '/glossary#' + id;
    return a;
  };

  // load asks for a branch's view ({asset}) or a node's surroundings ({node, depth}),
  // replacing what is drawn or merged into it.
  async function load(params, merge) {
    const q = new URLSearchParams(params);
    if (document.getElementById('graph-history').checked) q.set('history', '1');
    state.textContent = 'loading…';
    let answer;
    try {
      const r = await fetch('/v1/graph?' + q, {credentials: 'same-origin'});
      answer = await r.json();
      if (!r.ok) throw new Error(answer.error || r.status);
    } catch (e) {
      state.textContent = e.message;
      return;
    }
    // An identifier that only repeats its threat's name says nothing the threat does not.
    const named = new Map(answer.nodes.filter((n) => n.type === 'Threat').map((n) => [n.id, n.label]));
    const echoes = new Set(answer.edges.filter((e) => e.type === 'HAS_IDENTIFIER' && named.has(e.from) &&
      answer.nodes.some((n) => n.id === e.to && n.label === named.get(e.from))).map((e) => e.to));
    answer.nodes = answer.nodes.filter((n) => !echoes.has(n.id));
    answer.edges = answer.edges.filter((e) => !echoes.has(e.from) && !echoes.has(e.to));
    const added = answer.nodes.filter((n) => !nodes.has(n.id)).length;
    if (merge && added > maxExpansion) {
      // A branch is shown as its view, not its whole inventory.
      const asset = answer.center.startsWith('asset:') ? answer.center.slice('asset:'.length) : '';
      const centre = html('a', asset ? 'show the branch' : 'centre on it'); centre.href = '#';
      centre.addEventListener('click', (ev) => {
        ev.preventDefault();
        if (asset) { showBranch(asset); return; }
        branch = null;
        document.getElementById('graph-node').value = answer.center;
        history.replaceState(null, '', '?node=' + encodeURIComponent(answer.center));
        load({node: answer.center, depth: 1}, false);
      });
      state.replaceChildren(`${answer.center} has ${added} more neighbours, too many to add here: `, centre);
      return;
    }
    if (!merge) { nodes.clear(); edges.clear(); selected = null; hovered = null; }
    const fresh = [];
    for (const n of answer.nodes) {
      if (nodes.has(n.id)) continue;
      const entry = {node: n, x: 0, y: 0, vx: 0, vy: 0};
      nodes.set(n.id, entry);
      fresh.push(entry);
    }
    for (const e of answer.edges) edges.set(e.id, e);
    const lag = Math.round(answer.lag_seconds / 60);
    state.textContent = `${nodes.size} nodes, ${edges.size} relationships; graph built ${lag} min ago` +
      (answer.truncated ? ', cut at the limit' : '');
    filters();
    start(answer.center, merge, fresh);
    if (!merge) branch ? packages() : detail.replaceChildren(html('p', 'Nothing selected.', 'muted'));
    // The paths view draws the same answer for a branch.
    if (!merge) document.dispatchEvent(new CustomEvent('graph:shown', {detail: {answer, branch}}));
  }

  // The branches of the reader's projects that the server watches, to choose from; the one
  // named in the address, or the last chosen, or the first.
  async function branches() {
    let assets = [];
    try {
      const r = await fetch('/v1/vulns?source=monitored', {credentials: 'same-origin'});
      if (r.ok) {
        assets = (await r.json()).branches.filter((s) => !s.branch.disabled)
          .map((s) => s.branch.repository + '/' + s.branch.branch).sort();
      }
    } catch (e) { /* the server is unreachable */ }
    assetBox.replaceChildren(...assets.map((a) => { const o = html('option', a); o.value = a; return o; }));
    let remembered = '';
    try { remembered = localStorage.getItem('saarbar.graph.asset') || ''; } catch (e) { /* no storage */ }
    return [assetBox.dataset.asset, remembered, assets[0]].find((a) => a && assets.includes(a));
  }
  function showBranch(asset) {
    branch = asset;
    hiddenTypes.add('Mitigation'); // the upgrades are in the list beside
    assetBox.value = asset;
    document.getElementById('graph-node').value = '';
    history.replaceState(null, '', '?asset=' + encodeURIComponent(asset));
    try { localStorage.setItem('saarbar.graph.asset', asset); } catch (e) { /* no storage */ }
    load({asset}, false);
  }
  assetBox.addEventListener('change', () => showBranch(assetBox.value));

  // compare orders two versions by their dotted parts, numerically where both are numbers,
  // a pre-release before its release: near enough for semver and most distributions' versions, to choose an upgrade.
  function compare(a, b) {
    const pa = a.split(/[.\-+~:]/), pb = b.split(/[.\-+~:]/);
    for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
      const x = pa[i] ?? '', y = pb[i] ?? '';
      // A pre-release (5.0.0-beta.30) comes before its release (5.0.0).
      if (x === '' && /\D/.test(y)) return 1;
      if (y === '' && /\D/.test(x)) return -1;
      const d = /^\d+$/.test(x) && /^\d+$/.test(y) ? Number(x) - Number(y) : x.localeCompare(y);
      if (d) return d;
    }
    return 0;
  }

  // The branch's affected packages: how many threats each brings, the worst of them,
  // whether one is known exploited, and the version to upgrade to: for each threat, the
  // least of its fixes above the installed version, and the greatest of those.  The
  // exploited first, then by the worst severity, then by how many.
  function packages() {
    const rowsOf = new Map();
    for (const e of edges.values()) {
      if (e.type !== 'AFFECTS_VERSION' || !nodes.has(e.from) || !nodes.has(e.to)) continue;
      const t = nodes.get(e.from).node, v = nodes.get(e.to).node;
      const row = rowsOf.get(v.id) || {version: v, threats: [], worst: 0, kev: 0, upgrade: '', unfixed: 0};
      row.threats.push(t);
      row.worst = Math.max(row.worst, severities[(t.attrs || {}).severity] || 0);
      if ((t.attrs || {}).kev) row.kev++;
      rowsOf.set(v.id, row);
    }
    const pkg = (id) => id.slice(id.indexOf(':') + 1, id.lastIndexOf('@'));
    for (const row of rowsOf.values()) {
      const installed = row.version.attrs.version;
      for (const t of row.threats) {
        const fixes = [...edges.values()].filter((e) => e.type === 'HAS_MITIGATION' && e.from === t.id &&
          nodes.has(e.to) && pkg(e.to) === pkg(row.version.id)).map((e) => nodes.get(e.to).node.attrs.fixed)
          .filter((f) => compare(f, installed) > 0).sort(compare);
        if (!fixes.length) row.unfixed++;
        else if (!row.upgrade || compare(fixes[0], row.upgrade) > 0) row.upgrade = fixes[0];
      }
    }
    const list = [...rowsOf.values()].sort((a, b) => (b.kev > 0) - (a.kev > 0) || b.worst - a.worst ||
      b.threats.length - a.threats.length || a.version.label.localeCompare(b.version.label));
    const names = Object.fromEntries(Object.entries(severities).map(([k, v]) => [v, k]));
    const table = html('table', undefined, 'graph-packages');
    const head = html('tr');
    for (const h of ['package', 'threats', ['severity', 'worst'], ['fixed-version', 'upgrade to']]) {
      const th = html('th');
      th.append(Array.isArray(h) ? term(...h) : h);
      head.append(th);
    }
    table.append(head);
    for (const row of list) {
      const tr = html('tr');
      const name = html('td', undefined, 'mono');
      const a = html('a', row.version.label); a.href = '#';
      a.addEventListener('click', (ev) => { ev.preventDefault(); select(row.version.id); });
      name.append(a);
      if (row.kev) name.append(' ', term('kev', 'KEV', 'kev'));
      const upgrade = html('td', row.upgrade || 'no fix');
      if (row.upgrade && row.unfixed) upgrade.append(html('div', `${row.unfixed} not fixed by any`, 'muted'));
      tr.append(name, html('td', String(row.threats.length)), html('td', names[row.worst] || '—'), upgrade);
      table.append(tr);
    }
    const unplaced = [...nodes.values()].filter((n) => n.node.type === 'Threat' &&
      ![...edges.values()].some((e) => e.type === 'AFFECTS_VERSION' && e.from === n.node.id)).length;
    detail.replaceChildren(html('h3', `Affected packages of ${branch}`),
      list.length ? table : html('p', 'No threat affects a package it installs.', 'muted'),
      ...(unplaced ? [html('p', `${unplaced} threat${unplaced > 1 ? 's' : ''} with no installed version known, drawn from the branch.`, 'muted')] : []));
  }

  // select shows a node's detail and lights it and its relationships.
  function select(id) {
    selected = id;
    const n = nodes.get(id);
    if (n) showNode(n.node);
    highlight();
  }

  function filters() {
    const types = [...new Set([...nodes.values()].map((n) => n.node.type))].sort();
    typeBox.replaceChildren(...types.map((t) => {
      const label = html('label');
      const box = document.createElement('input');
      box.type = 'checkbox';
      box.checked = !hiddenTypes.has(t);
      box.addEventListener('change', () => { box.checked ? hiddenTypes.delete(t) : hiddenTypes.add(t); build(); heat(0.3); });
      const dot = html('span', '', 'node-key');
      dot.style.background = colors[t] || '#888';
      label.append(box, ' ', dot, ' ' + t);
      return label;
    }));
  }
  for (const box of document.querySelectorAll('[data-status]')) {
    box.addEventListener('change', () => {
      box.checked ? hiddenStatus.delete(box.dataset.status) : hiddenStatus.add(box.dataset.status);
      build();
      heat(0.3);
    });
  }

  const visible = (id) => { const n = nodes.get(id); return n && !hiddenTypes.has(n.node.type); };
  const shown = (e) => visible(e.from) && visible(e.to) && !hiddenStatus.has(e.status);

  // labelOf names a node as drawn: an impact finding by its branch, an advisory as one,
  // so that neither reads as its threat again.
  function labelOf(n) {
    if (n.type === 'ImpactFinding') {
      const rest = n.id.slice('finding:'.length);
      return `${rest.slice(0, rest.lastIndexOf('/'))}: ${n.label}`;
    }
    if (n.type === 'Advisory') return 'advisory ' + n.label;
    return n.label;
  }

  // The drawing: an element per relationship, node and label, made when the graph or the
  // filters change, and moved at each step of the layout.
  const radius = (n) => n.node.type === 'Threat' ? 5 + 1.5 * (severities[(n.node.attrs || {}).severity] || 1) : 6;
  let drawn = {lines: [], circles: [], labels: []};
  let hovered = null;
  let near = new Set(); // the node in focus, hovered or selected, and its neighbours

  // The tooltip of a node or a relationship is drawn as the timeline's rather than by the
  // browser, so that it takes the theme.  It follows the pointer.
  const tip = document.createElement('div');
  tip.id = 'node-tip';
  tip.hidden = true;
  document.body.append(tip);
  function tipOn(target, text) {
    target.setAttribute('aria-label', text);
    target.addEventListener('pointermove', (ev) => {
      tip.textContent = text;
      tip.hidden = false;
      tip.style.left = `${ev.clientX + 12}px`;
      tip.style.top = `${ev.clientY + 14}px`;
    });
    target.addEventListener('pointerleave', () => { tip.hidden = true; });
  }

  function build() {
    const {width, height} = size();
    svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
    const lineG = el('g'), nodeG = el('g'), labelG = el('g');
    drawn = {lines: [], circles: [], labels: []};
    tip.hidden = true;
    for (const e of edges.values()) {
      if (!shown(e)) continue;
      const line = el('line', {class: `edge ${e.status}${e.type === 'CONTRADICTS' ? ' contradicts' : ''}`});
      tipOn(line, `${e.type} (${e.status})`);
      line.addEventListener('click', () => showEdge(e));
      lineG.append(line);
      drawn.lines.push({e, line});
    }
    for (const [id, n] of nodes) {
      if (!visible(id)) continue;
      // A threat is as large as it is severe, ringed when known exploited.
      const attrs = n.node.attrs || {};
      const c = el('circle', {r: radius(n), fill: colors[n.node.type] || '#888', 'data-id': id,
        class: 'node' + (attrs.kev ? ' exploited' : '')});
      tipOn(c, `${n.node.type}: ${labelOf(n.node)}` + (attrs.summary ? `\n${attrs.summary}` : ''));
      c.addEventListener('pointerenter', () => { hovered = id; highlight(); });
      c.addEventListener('pointerleave', () => { hovered = null; highlight(); });
      nodeG.append(c);
      const label = labelOf(n.node).slice(0, 40);
      const text = el('text', {class: 'node-label'}, label);
      labelG.append(text);
      drawn.circles.push({id, n, c});
      drawn.labels.push({id, n, text, length: label.length, degree: 0});
    }
    const degree = new Map();
    for (const {e} of drawn.lines) {
      degree.set(e.from, (degree.get(e.from) || 0) + 1);
      degree.set(e.to, (degree.get(e.to) || 0) + 1);
    }
    for (const l of drawn.labels) l.degree = degree.get(l.id) || 0;
    svg.replaceChildren(lineG, nodeG, labelG);
    highlight();
  }

  // The order labels are given room in: the node in focus and its neighbours, the branch,
  // the packages bringing the most threats, the most severe threats, then the rest.
  function rank(l) {
    const t = l.n.node.type;
    if (near.has(l.id)) return l.id === (hovered || selected) ? 0 : 1;
    if (t === 'Asset' || t === 'Organization') return 2;
    if (t === 'ProductVersion') return 3 - l.degree / 1000;
    if (t === 'Threat') return 4 - (severities[(l.n.node.attrs || {}).severity] || 0) / 10;
    return 5;
  }

  // highlight lights the node in focus and its relationships, and fades the rest: much
  // for a node hovered, less for one selected, whose surroundings stay readable.
  function highlight() {
    const focus = hovered || selected;
    const fade = hovered ? 'faded' : 'dimmed';
    for (const n of svg.querySelectorAll('.faded, .dimmed')) n.classList.remove('faded', 'dimmed');
    near = new Set(focus ? [focus] : []);
    for (const e of edges.values()) {
      if (e.from === focus) near.add(e.to);
      if (e.to === focus) near.add(e.from);
    }
    for (const {e, line} of drawn.lines) {
      const touches = e.from === focus || e.to === focus;
      line.classList.toggle('lit', !!focus && touches);
      if (focus && !touches) line.classList.add(fade);
    }
    for (const {id, c} of drawn.circles) {
      c.classList.toggle('selected', id === selected);
      if (focus && !near.has(id)) c.classList.add(fade);
    }
    for (const {id, text} of drawn.labels) if (focus && !near.has(id)) text.classList.add(fade);
    drawn.labels.sort((a, b) => rank(a) - rank(b));
    render();
  }

  // render places what is drawn where the layout has it, through the view.  Labels are
  // given room in their order, and one that would overlap a label already placed is left
  // out: zooming in makes room for more.
  function render() {
    const s = scale();
    svg.style.setProperty('--z', s);
    svg.style.setProperty('--line-z', Math.min(s, 2.5));
    const ls = Math.max(view.k, 0.8);
    svg.style.setProperty('--label-z', ls);
    for (const {e, line} of drawn.lines) {
      const a = nodes.get(e.from), b = nodes.get(e.to);
      line.setAttribute('x1', sx(a)); line.setAttribute('y1', sy(a));
      line.setAttribute('x2', sx(b)); line.setAttribute('y2', sy(b));
    }
    for (const {n, c} of drawn.circles) {
      c.setAttribute('cx', sx(n)); c.setAttribute('cy', sy(n)); c.setAttribute('r', radius(n) * s);
    }
    const {width, height} = size();
    const fs = 10 * ls, cell = 80, taken = new Map();
    const free = (b) => {
      for (let gx = Math.floor(b.x0 / cell); gx <= Math.floor(b.x1 / cell); gx++) {
        for (let gy = Math.floor(b.y0 / cell); gy <= Math.floor(b.y1 / cell); gy++) {
          for (const o of taken.get(gx + ',' + gy) || []) {
            if (b.x0 < o.x1 && o.x0 < b.x1 && b.y0 < o.y1 && o.y0 < b.y1) return false;
          }
        }
      }
      return true;
    };
    const take = (b) => {
      for (let gx = Math.floor(b.x0 / cell); gx <= Math.floor(b.x1 / cell); gx++) {
        for (let gy = Math.floor(b.y0 / cell); gy <= Math.floor(b.y1 / cell); gy++) {
          const k = gx + ',' + gy;
          if (!taken.has(k)) taken.set(k, []);
          taken.get(k).push(b);
        }
      }
    };
    for (const {n, text, length} of drawn.labels) {
      const x = sx(n) + radius(n) * s + 3 * ls, y = sy(n) + 3.5 * ls;
      const b = {x0: x - 2, y0: y - fs * 0.9, x1: x + length * fs * 0.58 + 2, y1: y + fs * 0.3};
      const onScreen = b.x1 > 0 && b.x0 < width && b.y1 > 0 && b.y0 < height;
      const placed = onScreen && free(b);
      text.style.display = placed ? '' : 'none';
      if (placed) { take(b); text.setAttribute('x', x); text.setAttribute('y', y); }
    }
  }

  // The layout runs while it moves: every two nodes repel each other and never overlap,
  // relationships pull theirs together, and a light pull keeps the whole in the middle.  It
  // cools as it settles, and warms again when nodes are added or one is dragged.
  let alpha = 0, running = false, autoFit = false, root = null, dragged = null;
  function heat(a) {
    alpha = Math.max(alpha, a);
    if (!running) { running = true; requestAnimationFrame(step); }
  }
  function step() {
    if (dragged && dragged.moved) alpha = Math.max(alpha, 0.3);
    tick();
    if (autoFit) fit(true);
    render();
    alpha *= 0.977;
    if (alpha < 0.003) {
      if (autoFit) { fit(false); render(); }
      running = false; autoFit = false;
      return;
    }
    requestAnimationFrame(step);
  }
  function tick() {
    const list = [...nodes.values()].filter((n) => visible(n.node.id));
    const links = [...edges.values()].filter((e) => shown(e) && nodes.has(e.from) && nodes.has(e.to));
    const degree = new Map();
    for (const e of links) {
      degree.set(e.from, (degree.get(e.from) || 0) + 1);
      degree.set(e.to, (degree.get(e.to) || 0) + 1);
    }
    for (let i = 0; i < list.length; i++) {
      const a = list[i], ra = radius(a);
      for (let j = i + 1; j < list.length; j++) {
        const b = list[j];
        let dx = b.x - a.x, dy = b.y - a.y, d2 = dx * dx + dy * dy;
        if (d2 < 1e-6) { dx = Math.random() - 0.5; dy = Math.random() - 0.5; d2 = dx * dx + dy * dy; }
        if (d2 < 250000) {
          // Bounded up close, so that two nodes laid on each other part without flying off.
          const f = 100 * alpha / Math.max(d2, 400);
          a.vx -= dx * f; a.vy -= dy * f; b.vx += dx * f; b.vy += dy * f;
        }
        const d = Math.sqrt(d2), min = ra + radius(b) + 10;
        if (d < min) {
          const push = (min - d) / d * 0.35;
          a.vx -= dx * push; a.vy -= dy * push; b.vx += dx * push; b.vy += dy * push;
        }
      }
    }
    // A relationship pulls its ends to a length apart, the end with fewer relationships
    // moved the more: a threat goes to its package rather than the package to it.
    for (const e of links) {
      const a = nodes.get(e.from), b = nodes.get(e.to);
      const da = degree.get(e.from), db = degree.get(e.to);
      const dx = b.x - a.x, dy = b.y - a.y, d = Math.max(Math.hypot(dx, dy), 1e-3);
      // Longer from a node with many, so that those around it have room.
      const f = (d - 30 - 8 * Math.sqrt(Math.max(da, db))) / d * alpha / Math.min(da, db);
      const bias = da / (da + db);
      a.vx += dx * f * (1 - bias); a.vy += dy * f * (1 - bias); b.vx -= dx * f * bias; b.vy -= dy * f * bias;
    }
    for (const n of list) {
      n.vx -= n.x * 0.04 * alpha; n.vy -= n.y * 0.04 * alpha;
      if (n.fx !== undefined) { n.x = n.fx; n.y = n.fy; n.vx = n.vy = 0; continue; }
      n.vx *= 0.6; n.vy *= 0.6;
      const v = Math.hypot(n.vx, n.vy);
      if (v > 30) { n.vx *= 30 / v; n.vy *= 30 / v; }
      n.x += n.vx; n.y += n.vy;
    }
  }

  function size() {
    const box = svg.getBoundingClientRect();
    return {width: Math.max(box.width, 400), height: Math.max(box.height, 400)};
  }
  // fit frames the nodes, at once or easing towards it while the layout spreads.
  function fit(ease) {
    const list = [...nodes.values()].filter((n) => visible(n.node.id));
    if (!list.length) return;
    const {width, height} = size();
    const xs = list.map((n) => n.x), ys = list.map((n) => n.y);
    const x0 = Math.min(...xs), x1 = Math.max(...xs), y0 = Math.min(...ys), y1 = Math.max(...ys);
    const k = Math.min(1.5, (width - 160) / Math.max(x1 - x0, 1), (height - 60) / Math.max(y1 - y0, 1));
    const target = {k, x: width / 2 - k * (x0 + x1) / 2, y: height / 2 - k * (y0 + y1) / 2};
    const t = ease ? 0.15 : 1;
    for (const key of ['k', 'x', 'y']) view[key] += (target[key] - view[key]) * t;
  }
  const sx = (n) => n.x * view.k + view.x, sy = (n) => n.y * view.k + view.y;
  // scale is how much larger than at zoom 1 nodes and labels are drawn.
  const scale = () => Math.max(view.k, 0.45);
  const world = (ev) => {
    const box = svg.getBoundingClientRect();
    return {x: (ev.clientX - box.left - view.x) / view.k, y: (ev.clientY - box.top - view.y) / view.k};
  };

  // start lays out a graph just loaded, each node set beside the one it was reached from,
  // breadth first from the centre, those around the centre spread evenly about it; or the
  // nodes just added around the one expanded.
  function start(center, merge, fresh) {
    if (!merge) {
      root = center;
      const around = new Map();
      for (const e of edges.values()) {
        if (!around.has(e.from)) around.set(e.from, []);
        if (!around.has(e.to)) around.set(e.to, []);
        around.get(e.from).push(e.to);
        around.get(e.to).push(e.from);
      }
      const placed = new Set([center]);
      const c = nodes.get(center);
      if (c) { c.x = 0; c.y = 0; c.fx = 0; c.fy = 0; }
      let level = [center];
      while (level.length) {
        const next = [];
        for (const id of level) {
          const p = nodes.get(id);
          const children = (around.get(id) || []).filter((k) => nodes.has(k) && !placed.has(k));
          children.forEach((k, i) => {
            placed.add(k);
            const n = nodes.get(k);
            const angle = id === center ? 2 * Math.PI * i / children.length : Math.atan2(p.y, p.x) + (Math.random() - 0.5) * 2;
            const r = id === center ? 80 + 6 * Math.sqrt(children.length) * (i % 2) : 35;
            n.x = p.x + r * Math.cos(angle); n.y = p.y + r * Math.sin(angle);
            next.push(k);
          });
        }
        level = next;
      }
      [...nodes.values()].filter((n) => !placed.has(n.node.id)).forEach((n, i) => {
        const r = 12 * Math.sqrt(i + 0.5), angle = i * Math.PI * (3 - Math.sqrt(5));
        n.x = r * Math.cos(angle); n.y = r * Math.sin(angle);
      });
      autoFit = true;
      fit(false);
    } else {
      // The node expanded stays where it is while its new neighbours settle around it.
      const o = nodes.get(center) || {x: 0, y: 0};
      if (o.node && o.fx === undefined) { o.fx = o.x; o.fy = o.y; }
      for (const n of fresh) {
        const angle = Math.random() * 2 * Math.PI;
        n.x = o.x + 30 * Math.cos(angle); n.y = o.y + 30 * Math.sin(angle);
      }
    }
    build();
    heat(merge ? 0.5 : 1);
  }

  svg.addEventListener('wheel', (ev) => {
    ev.preventDefault();
    autoFit = false;
    const box = svg.getBoundingClientRect();
    const px = ev.clientX - box.left, py = ev.clientY - box.top;
    const f = Math.min(Math.max(Math.exp(-ev.deltaY * 0.002), 0.05 / view.k), 12 / view.k);
    view.x = px - (px - view.x) * f; view.y = py - (py - view.y) * f; view.k *= f;
    render();
  }, {passive: false});
  // Dragging a node moves it, the layout following; a click without moving selects and
  // expands it.  Dragging the background pans.
  let pan = null;
  svg.addEventListener('pointerdown', (ev) => {
    const id = ev.target.dataset && ev.target.dataset.id;
    if (id || ev.target === svg) ev.preventDefault(); // no text selected on the way
    if (id) {
      const n = nodes.get(id);
      dragged = {id, n, x: ev.clientX, y: ev.clientY, moved: false, pinned: n.fx !== undefined};
    } else if (ev.target === svg) {
      pan = {x: ev.clientX - view.x, y: ev.clientY - view.y, from: [ev.clientX, ev.clientY]};
    } else {
      return;
    }
    autoFit = false;
    svg.setPointerCapture(ev.pointerId);
  });
  svg.addEventListener('pointermove', (ev) => {
    if (dragged) {
      if (!dragged.moved && Math.hypot(ev.clientX - dragged.x, ev.clientY - dragged.y) < 4) return;
      dragged.moved = true;
      const w = world(ev);
      dragged.n.fx = w.x; dragged.n.fy = w.y;
      heat(0.3);
    } else if (pan) {
      view.x = ev.clientX - pan.x; view.y = ev.clientY - pan.y;
      render();
    }
  });
  svg.addEventListener('pointerup', (ev) => {
    // A click on the background lets the selection go.
    if (pan && Math.hypot(ev.clientX - pan.from[0], ev.clientY - pan.from[1]) < 4 && selected) {
      selected = null;
      highlight();
      if (branch) packages(); else detail.replaceChildren(html('p', 'Nothing selected.', 'muted'));
    }
    pan = null;
    if (!dragged) return;
    const {id, n, moved} = dragged;
    dragged = null;
    if (moved) {
      // The centre stays where it is put; the others are let go.
      if (id !== root) { delete n.fx; delete n.fy; }
      return;
    }
    select(id);
    // The branch's own node is the view's root: what it installs that matters is drawn.
    if (id !== 'asset:' + branch) load({node: id, depth: 1}, true);
  });
  window.addEventListener('resize', () => {
    const {width, height} = size();
    svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
    render();
  });

  function rows(pairs) {
    const dl = html('dl');
    for (const [k, v] of pairs) {
      if (v === undefined || v === '' || v === null) continue;
      dl.append(html('dt', k), html('dd', Array.isArray(v) ? v.join('; ') : String(v)));
    }
    return dl;
  }
  function showNode(n) {
    const parts = [html('h3', labelOf(n)), rows([['type', n.type], ['id', n.id], ['first seen', n.first_seen],
      ['last seen', n.last_seen], ...Object.entries(n.attrs || {})])];
    const url = n.attrs && n.attrs.url;
    if (url && /^https?:\/\//.test(url)) {
      const a = html('a', 'open'); a.href = url; a.target = '_blank'; a.rel = 'noreferrer noopener';
      parts.push(a);
    }
    if (n.type === 'Threat') {
      const a = html('a', "the threat's page"); a.href = '/threats/' + encodeURIComponent(n.id.replace(/^threat:/, ''));
      parts.push(html('p'), a);
    }
    // A package's threats, the worst first.
    const threats = [...edges.values()].filter((e) => e.type === 'AFFECTS_VERSION' && e.to === n.id && nodes.has(e.from))
      .map((e) => nodes.get(e.from).node)
      .sort((a, b) => (severities[(b.attrs || {}).severity] || 0) - (severities[(a.attrs || {}).severity] || 0) ||
        a.label.localeCompare(b.label));
    if (threats.length) {
      const list = html('ul', undefined, 'graph-threats');
      for (const t of threats) {
        const a = html('a', t.label); a.href = '#';
        a.addEventListener('click', (ev) => { ev.preventDefault(); select(t.id); });
        const li = html('li');
        li.append(a, ` ${(t.attrs || {}).severity || ''}`);
        if ((t.attrs || {}).kev) li.append(' ', term('kev', 'KEV', 'kev'));
        if ((t.attrs || {}).summary) li.append(html('div', t.attrs.summary, 'muted'));
        list.append(li);
      }
      parts.push(html('h3', `${threats.length} threat${threats.length > 1 ? 's' : ''}`), list);
    }
    if (branch) {
      const back = html('a', '← affected packages'); back.href = '#';
      back.addEventListener('click', (ev) => { ev.preventDefault(); selected = null; highlight(); packages(); });
      parts.push(html('p'), back);
    }
    detail.replaceChildren(...parts);
  }
  function showEdge(e) {
    detail.replaceChildren(html('h3', e.type), rows([['from', e.from], ['to', e.to], ['status', e.status],
      ['confidence', e.confidence], ['method', e.method], ['origin', e.origin], ['evidence', e.evidence],
      ['reason', e.reason], ['scope', e.scope], ['created', e.created_at], ['validated', e.validated_at],
      ['superseded', e.superseded_at]]));
  }

  document.getElementById('graph-form').addEventListener('submit', (ev) => {
    ev.preventDefault();
    const node = document.getElementById('graph-node').value.trim();
    if (!node) {
      if (assetBox.value) showBranch(assetBox.value);
      return;
    }
    branch = null;
    history.replaceState(null, '', '?node=' + encodeURIComponent(node));
    load({node, depth: document.getElementById('graph-depth').value}, false);
  });
  branches().then((asset) => {
    const start = document.getElementById('graph-node').value.trim();
    if (start) load({node: start, depth: 2}, false);
    else if (asset) showBranch(asset);
    else state.textContent = 'No branch in the graph yet.';
  });
})();
