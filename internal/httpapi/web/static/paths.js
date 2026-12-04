// The paths view of a branch: the branch, the packages it installs that threats affect,
// those threats, and the upgrades that fix them, in four columns read left to right.  A
// package stands level with its threats and an upgrade with those it fixes, so the lines
// barely cross.  Choosing a card lights its whole path through the branch and says what it
// is beside the drawing.  It draws what the network view loaded for the branch.  On a phone
// the branch's own column is left out, the bar above naming it, and the columns are narrower.
(() => {
  const box = document.getElementById('graph-paths');
  const wrap = box.closest('.graph-wrap');
  const detail = document.getElementById('graph-detail');
  const switcher = document.getElementById('graph-view');
  const flowView = document.getElementById('flow-view');
  const svgNS = 'http://www.w3.org/2000/svg';
  const severities = {critical: 4, high: 3, medium: 2, moderate: 2, low: 1};
  const levelName = {4: 'critical', 3: 'high', 2: 'medium', 1: 'low', 0: 'unknown'};

  const html = (tag, text, cls) => {
    const n = document.createElement(tag);
    if (text !== undefined) n.textContent = text;
    if (cls) n.className = cls;
    return n;
  };
  const svgEl = (tag, attrs = {}) => {
    const n = document.createElementNS(svgNS, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    return n;
  };
  // compare orders two versions by their dotted parts, as the network view does.
  function compare(a, b) {
    const pa = a.split(/[.\-+~:]/), pb = b.split(/[.\-+~:]/);
    for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
      const x = pa[i] ?? '', y = pb[i] ?? '';
      if (x === '' && /\D/.test(y)) return 1;
      if (y === '' && /\D/.test(x)) return -1;
      const d = /^\d+$/.test(x) && /^\d+$/.test(y) ? Number(x) - Number(y) : x.localeCompare(y);
      if (d) return d;
    }
    return 0;
  }
  // The package a version or an upgrade is of: what its id holds between the kind and the
  // version, the ecosystem with it.
  const pkg = (id) => id.slice(id.indexOf(':') + 1, id.lastIndexOf('@'));
  const nameOf = (label) => label.includes(' ') ? label.slice(0, label.lastIndexOf(' ')) : label;
  const levelOf = (t) => severities[(t.attrs || {}).severity] || 0;
  const percent = (s) => s ? `${(Number(s) * 100).toFixed(1)}%` : '';

  // The view chosen, kept in this browser; paths unless the reader chose another.
  let view = 'paths';
  try { view = localStorage.getItem('saarbar.graph.view') || 'paths'; } catch (e) { /* no storage */ }
  let model = null;
  let selected = null;

  function setView(v) {
    view = v;
    try { localStorage.setItem('saarbar.graph.view', v); } catch (e) { /* no storage */ }
    apply();
  }
  // The paths view needs a branch: centred on anything else, the network is drawn.  The
  // flow view, of every branch, takes the place of the graph and of the bar's fields.
  function apply() {
    const flow = view === 'flow';
    const paths = view === 'paths' && model !== null;
    const shown = flow ? 'flow' : paths ? 'paths' : 'network';
    wrap.classList.toggle('paths', paths);
    box.hidden = !paths;
    const left = !wrap.hidden && flow, back = wrap.hidden && !flow;
    wrap.hidden = flow;
    flowView.hidden = !flow;
    switcher.closest('.graph-bar').classList.toggle('flow', flow);
    for (const b of switcher.querySelectorAll('button')) {
      b.setAttribute('aria-pressed', String(b.dataset.view === shown));
      b.disabled = b.dataset.view === 'paths' && model === null;
    }
    if (paths) { draw(); describe(); }
    if (left) document.dispatchEvent(new Event('graph:flow'));
    // The network is sized from its box, which has none while hidden.
    if (back) window.dispatchEvent(new Event('resize'));
  }
  switcher.addEventListener('click', (ev) => {
    const b = ev.target.closest('button[data-view]');
    if (b && !b.disabled) setView(b.dataset.view);
  });

  // build reads the branch's answer into columns: the packages, worst first; the threats,
  // under the first package they affect, worst first; each threat's upgrade for each of
  // its packages, the least fixed version above the one installed.
  function build(answer, branch) {
    const nodes = new Map(answer.nodes.map((n) => [n.id, n]));
    const asset = nodes.get(answer.center);
    const affects = answer.edges.filter((e) => e.type === 'AFFECTS_VERSION' && nodes.has(e.from) && nodes.has(e.to));
    const mitigations = answer.edges.filter((e) => e.type === 'HAS_MITIGATION' && nodes.has(e.to));
    const threatsOf = new Map(), versionsOf = new Map();
    for (const e of affects) {
      if (!threatsOf.has(e.to)) threatsOf.set(e.to, []);
      threatsOf.get(e.to).push(e);
      if (!versionsOf.has(e.from)) versionsOf.set(e.from, []);
      versionsOf.get(e.from).push(e);
    }
    // A threat the evidence says does not affect the branch neither makes its package worse
    // nor marks it exploited.
    const affecting = (t) => (t.attrs || {}).impact !== 'NOT_AFFECTED';
    const packages = [...threatsOf.keys()].map((id) => {
      const ts = threatsOf.get(id).map((e) => nodes.get(e.from)).filter(affecting);
      return {id, node: nodes.get(id), worst: Math.max(0, ...ts.map(levelOf)),
        kev: ts.some((t) => (t.attrs || {}).kev), count: ts.length};
    }).sort((a, b) => (b.kev - a.kev) || (b.worst - a.worst) || (b.count - a.count) ||
      a.node.label.localeCompare(b.node.label));
    const threats = [], placed = new Set();
    for (const p of packages) {
      const ts = threatsOf.get(p.id).map((e) => nodes.get(e.from)).filter((t) => !placed.has(t.id))
        .sort((a, b) => levelOf(b) - levelOf(a) || a.label.localeCompare(b.label));
      for (const t of ts) { placed.add(t.id); threats.push(t); }
    }
    const fixes = new Map(), fixEdges = [];
    for (const t of threats) {
      for (const a of versionsOf.get(t.id) || []) {
        const version = nodes.get(a.to);
        const best = mitigations.filter((m) => m.from === t.id && pkg(m.to) === pkg(version.id))
          .map((m) => nodes.get(m.to)).filter((m) => compare(m.attrs.fixed, version.attrs.version) > 0)
          .sort((x, y) => compare(x.attrs.fixed, y.attrs.fixed))[0];
        if (!best) continue;
        if (!fixes.has(best.id)) fixes.set(best.id, {id: best.id, node: best, version, threats: new Set()});
        fixes.get(best.id).threats.add(t.id);
        fixEdges.push({from: t.id, to: best.id, status: 'verified'});
      }
    }
    return {branch, asset, nodes, packages, threats, fixes: [...fixes.values()], affects, fixEdges};
  }

  // The geometry of the columns: a card's left edge and width each, and the height of each
  // kind of card.  A threat is a little taller, for its summary.
  const WIDE = {asset: [0, 130], version: [180, 180], threat: [410, 230], fix: [690, 170]};
  const NARROW = {version: [0, 150], threat: [170, 210], fix: [400, 150]};
  const phone = matchMedia('(max-width: 700px)');
  let COLS = WIDE;
  const H = {asset: 92, version: 50, threat: 58, fix: 50};
  const GAP = 10;

  // spread moves the cards of a column down where they would overlap, each wanting its
  // own centre: those of the threats it touches.
  function spread(items, height) {
    items.sort((a, b) => a.want - b.want);
    let next = 0;
    for (const it of items) {
      it.y = Math.max(it.want - height / 2, next);
      next = it.y + height + GAP;
    }
    return next;
  }

  let at = new Map(); // id -> {x, y, w, h, kind}
  function layout() {
    at = new Map();
    const {packages, threats, fixes, affects} = model;
    threats.forEach((t, i) => at.set(t.id, {x: COLS.threat[0], w: COLS.threat[1], h: H.threat, y: i * (H.threat + GAP), kind: 'threat'}));
    const centre = (id) => { const p = at.get(id); return p.y + p.h / 2; };
    const mean = (ids) => ids.reduce((s, id) => s + centre(id), 0) / Math.max(ids.length, 1);
    const versions = packages.map((p) => ({id: p.id, want: mean(affects.filter((e) => e.to === p.id).map((e) => e.from))}));
    const bottom1 = spread(versions, H.version);
    for (const v of versions) at.set(v.id, {x: COLS.version[0], w: COLS.version[1], h: H.version, y: v.y, kind: 'version'});
    const ups = fixes.map((f) => ({id: f.id, want: mean([...f.threats])}));
    const bottom2 = spread(ups, H.fix);
    for (const u of ups) at.set(u.id, {x: COLS.fix[0], w: COLS.fix[1], h: H.fix, y: u.y, kind: 'fix'});
    const height = Math.max(threats.length * (H.threat + GAP) - GAP, bottom1 - GAP, bottom2 - GAP, COLS.asset ? H.asset : 0);
    if (COLS.asset) at.set(model.asset.id, {x: COLS.asset[0], w: COLS.asset[1], h: H.asset, y: height / 2 - H.asset / 2, kind: 'asset'});
    return height;
  }

  // lit is the path a selection lights: a threat's packages and upgrades; a package's
  // threats and their upgrades for it; an upgrade's threats and package; all of it for
  // the branch, which dims nothing.
  function lit() {
    if (!selected || selected === model.asset.id) return null;
    const ids = new Set([model.asset.id, selected]);
    const {affects, fixEdges, fixes} = model;
    const kind = at.get(selected)?.kind;
    if (kind === 'threat') {
      for (const e of affects) if (e.from === selected) ids.add(e.to);
      for (const e of fixEdges) if (e.from === selected) ids.add(e.to);
    } else if (kind === 'version') {
      for (const e of affects) if (e.to === selected) ids.add(e.from);
      for (const f of fixes) if (pkg(f.id) === pkg(selected) && [...f.threats].some((t) => ids.has(t))) ids.add(f.id);
    } else if (kind === 'fix') {
      const f = fixes.find((x) => x.id === selected);
      for (const t of f.threats) ids.add(t);
      for (const e of affects) if (f.threats.has(e.from) && pkg(e.to) === pkg(f.id)) ids.add(e.to);
    }
    return ids;
  }

  function card(id, kind, content, extra = '') {
    const p = at.get(id);
    const b = html('button', undefined, `path-node ${kind}${extra}`);
    b.type = 'button';
    b.dataset.id = id;
    b.style.cssText = `left:${p.x}px;top:${p.y}px;width:${p.w}px;height:${p.h}px`;
    b.append(...content);
    return b;
  }

  function draw() {
    if (!model) return;
    COLS = phone.matches ? NARROW : WIDE;
    const height = layout();
    const width = COLS.fix[0] + COLS.fix[1];
    const {asset, packages, threats, fixes, nodes, affects, fixEdges, branch} = model;
    box.replaceChildren();
    if (!threats.length) {
      box.append(html('p', 'No threat affects a package this branch installs.', 'muted empty'));
      return;
    }
    const best = fixes.map((f) => {
      const ts = [...f.threats].map((id) => nodes.get(id));
      return {f, n: ts.length, kev: ts.filter((t) => (t.attrs || {}).kev).length, critical: ts.filter((t) => levelOf(t) === 4).length};
    }).sort((a, b) => (b.kev - a.kev) || (b.critical - a.critical) || (b.n - a.n))[0];
    const head = html('div', undefined, 'paths-head');
    head.append(html('span', `${threats.length} threat${threats.length === 1 ? '' : 's'} through ${packages.length} package${packages.length === 1 ? '' : 's'}`));
    if (best) {
      const what = `${nameOf(best.f.version.label)} → ${best.f.node.attrs.fixed}`;
      const parts = [`${best.n} threat${best.n === 1 ? '' : 's'}`];
      if (best.kev) parts.push(`${best.kev} known exploited`);
      if (best.critical) parts.push(`${best.critical} critical`);
      head.append(html('span', `The upgrade that clears the most: ${what}, for ${parts.join(', ')}.`, 'muted'));
    }
    const cols = html('div', undefined, 'paths-cols');
    cols.style.width = `${width}px`;
    for (const [label, key, n] of [['branch', 'asset', ''], ['packages', 'version', packages.length], ['threats', 'threat', threats.length], ['upgrades', 'fix', fixes.length]]) {
      if (!COLS[key]) continue;
      const h = html('span', `${label}${n === '' ? '' : ' · ' + n}`);
      h.style.left = `${COLS[key][0]}px`;
      cols.append(h);
    }
    const area = html('div', undefined, 'paths-area');
    area.style.cssText = `width:${width}px;height:${height}px`;
    const svg = svgEl('svg', {width, height, 'aria-hidden': 'true'});
    const curve = (a, b) => {
      const pa = at.get(a), pb = at.get(b);
      const x1 = pa.x + pa.w, y1 = pa.y + pa.h / 2, x2 = pb.x, y2 = pb.y + pb.h / 2, m = (x1 + x2) / 2;
      return `M${x1} ${y1}C${m} ${y1} ${m} ${y2} ${x2} ${y2}`;
    };
    const links = [
      ...packages.map((p) => ({from: asset.id, to: p.id, status: 'verified'})),
      ...affects.map((e) => ({from: e.to, to: e.from, status: e.status})),
      ...fixEdges,
    ];
    // A threat whose installed version is not known is drawn from the branch.
    for (const t of threats) if (!affects.some((e) => e.from === t.id)) links.push({from: asset.id, to: t.id, status: 'proposed'});
    for (const l of links) {
      if (!at.has(l.from) || !at.has(l.to)) continue;
      const path = svgEl('path', {d: curve(l.from, l.to), class: `path-edge ${l.status}`});
      path.dataset.from = l.from;
      path.dataset.to = l.to;
      svg.append(path);
    }
    area.append(svg);
    const repo = (asset.attrs || {}).repository || branch;
    if (at.has(asset.id)) {
      area.append(card(asset.id, 'asset', [html('span', repo, 'name'), html('span', (asset.attrs || {}).branch || '', 'mono muted'),
        html('span', `${packages.length} affected`, 'muted')]));
    }
    for (const p of packages) {
      const v = p.node;
      area.append(card(p.id, 'version', [html('span', nameOf(v.label), 'name'),
        html('span', `${(v.attrs || {}).version || ''} · ${(v.attrs || {}).ecosystem || ''}`, 'mono muted'),
        html('span', String(p.count), `count sev-${levelName[p.worst]}`)], p.kev ? ' kev' : ''));
    }
    for (const t of threats) {
      const a = t.attrs || {};
      const top = html('span', undefined, 'line');
      top.append(html('span', '', `sevdot sev-${levelName[levelOf(t)]}`), html('span', t.label, 'name mono'));
      if (a.kev) top.append(html('span', 'KEV', 'kev'));
      if (a.epss) top.append(html('span', `EPSS ${percent(a.epss)}`, 'epss'));
      const notAffected = a.impact === 'NOT_AFFECTED';
      area.append(card(t.id, 'threat', [top, html('span', notAffected ? `not affected: ${a.rule || ''}` : a.summary || '', 'summary muted')],
        (a.kev && !notAffected ? ' exploited' : '') + (notAffected ? ' not-affected' : '')));
    }
    for (const f of fixes) {
      area.append(card(f.id, 'fix', [html('span', `${nameOf(f.version.label)} → ${f.node.attrs.fixed}`, 'name'),
        html('span', `fixes ${f.threats.size}`, 'muted')]));
    }
    const legend = html('div', undefined, 'paths-legend');
    for (const [cls, text] of [['verified', 'verified'], ['proposed', 'proposed'], ['disputed', 'disputed']]) {
      const s = html('span');
      const k = svgEl('svg', {width: 22, height: 6, 'aria-hidden': 'true'});
      k.append(svgEl('line', {x1: 1, y1: 3, x2: 21, y2: 3, class: `path-edge ${cls}`}));
      s.append(k, ` ${text}`);
      legend.append(s);
    }
    legend.append(html('span', 'red outline: known exploited', 'muted'));
    const scroller = html('div', undefined, 'paths-scroll');
    scroller.append(cols, area);
    box.append(head, scroller, legend);
    highlight();
  }

  function highlight() {
    const ids = lit();
    for (const n of box.querySelectorAll('.path-node')) {
      n.classList.toggle('selected', n.dataset.id === selected);
      n.classList.toggle('dimmed', !!ids && !ids.has(n.dataset.id));
      n.setAttribute('aria-pressed', String(n.dataset.id === selected));
    }
    for (const p of box.querySelectorAll('path.path-edge')) {
      const on = !!ids && ids.has(p.dataset.from) && ids.has(p.dataset.to);
      p.classList.toggle('lit', on);
      p.classList.toggle('dimmed', !!ids && !on);
    }
  }

  // describe says what is chosen beside the drawing: the branch at first.
  function describe() {
    const {nodes, packages, threats, fixes, affects, branch} = model;
    const parts = [];
    const pick = (id, text) => {
      const a = html('a', text); a.href = '#';
      a.addEventListener('click', (ev) => { ev.preventDefault(); choose(id); });
      return a;
    };
    const list = (ts) => {
      const ul = html('ul', undefined, 'graph-threats');
      for (const t of ts) {
        const li = html('li');
        li.append(pick(t.id, t.label), ` ${(t.attrs || {}).severity || ''}`);
        if ((t.attrs || {}).kev) li.append(' ', html('span', 'KEV', 'kev'));
        ul.append(li);
      }
      return ul;
    };
    const kind = selected ? at.get(selected)?.kind : 'asset';
    if (!selected || kind === 'asset') {
      parts.push(html('h3', branch), html('p', `${threats.length} threats through ${packages.length} affected packages; ${fixes.length} upgrades fix them.`, 'muted'),
        html('p', 'Choose a package, a threat or an upgrade to follow its path through the branch.', 'muted'));
    } else if (kind === 'threat') {
      const t = nodes.get(selected), a = t.attrs || {};
      parts.push(html('h3', t.label));
      if (a.summary) parts.push(html('p', a.summary));
      const facts = html('dl');
      for (const [k, v] of [['severity', a.severity], ['known exploited', a.kev ? `since ${a.kev}` : ''], ['EPSS', percent(a.epss)],
        ['impact', a.impact], ['maturity', a.maturity], ['quality', a.quality], ['why', a.rule]]) {
        if (v) facts.append(html('dt', k), html('dd', v));
      }
      parts.push(facts);
      const vs = affects.filter((e) => e.from === selected).map((e) => nodes.get(e.to));
      if (vs.length) { parts.push(html('h3', 'installed')); for (const v of vs) parts.push(html('p', v.label, 'mono')); }
      const fs = fixes.filter((f) => f.threats.has(selected));
      for (const f of fs) parts.push(html('p', `upgrade ${nameOf(f.version.label)} to ${f.node.attrs.fixed}`));
      const page = html('a', "the threat's page"); page.href = '/threats/' + encodeURIComponent(t.label);
      parts.push(page);
    } else if (kind === 'version') {
      const v = nodes.get(selected);
      parts.push(html('h3', v.label), html('p', `${(v.attrs || {}).ecosystem || ''}`, 'muted'));
      parts.push(list(affects.filter((e) => e.to === selected).map((e) => nodes.get(e.from))
        .sort((x, y) => levelOf(y) - levelOf(x))));
    } else if (kind === 'fix') {
      const f = fixes.find((x) => x.id === selected);
      parts.push(html('h3', `upgrade ${nameOf(f.version.label)}`), html('p', `${f.version.attrs.version} → ${f.node.attrs.fixed}`, 'mono'),
        html('p', `It fixes ${f.threats.size} threat${f.threats.size === 1 ? '' : 's'} of this branch:`, 'muted'),
        list([...f.threats].map((id) => nodes.get(id)).sort((x, y) => levelOf(y) - levelOf(x))));
    }
    detail.replaceChildren(...parts);
  }

  function choose(id) {
    selected = id === selected ? null : id;
    highlight();
    describe();
    // On a phone what is chosen is said under the drawing: bring it into sight.
    if (phone.matches && selected) detail.scrollIntoView({block: 'nearest'});
  }
  box.addEventListener('click', (ev) => {
    const b = ev.target.closest('.path-node');
    if (b) choose(b.dataset.id);
  });

  phone.addEventListener('change', apply);
  document.addEventListener('graph:shown', (ev) => {
    const {answer, branch} = ev.detail;
    selected = null;
    model = branch && answer.center.startsWith('asset:') ? build(answer, branch) : null;
    apply();
  });
  apply();
})();
