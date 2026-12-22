// Dashboard for one branch: a timeline of checks that pages backwards as it is scrolled,
// and the result of the selected check, its findings in a table to sort and filter.
const {repository, branch, commitBase, fixedVersion} = JSON.parse(document.getElementById('page-data').textContent);
const base = `/v1/vulns/${encodeURIComponent(repository)}/${encodeURIComponent(branch)}`;
const points = document.getElementById('points');
const older = document.getElementById('older');
const newer = document.getElementById('newer');
const result = document.getElementById('result');

// A link may name the check to show, as the global dashboard's rows do.
const wanted = Number(new URLSearchParams(location.hash.slice(1)).get('check'));

const PAGE = 25;
const POLL = 5000;      // how often a check in progress is asked about
let poll = null;        // the timer following it, null when nothing is in progress
let nextBefore = null;   // the queued_at the next page starts at, null once exhausted
let loading = false;
let selected = null;
// What the findings table is filtered and sorted by.  Both outlive the check, so that moving
// along the timeline reads the same findings through the branch's history; nothing is
// filtered when the page opens, so that no finding hides behind a choice not made.
const filters = {severity: '', package: '', ecosystem: '', version: '', fixed: '', advisory: '', source: '', summary: ''};
let sorting = {key: 'severity', down: false};
// Selecting twice in quick succession leaves two requests in flight; only the newest may
// render, whichever returns first.
let selection = 0;
// Suppressed findings are shown by default: hiding them by default would hide the fact
// that a branch carries any.
let showIgnored = true;

// Asking for a check reads the answer itself: 202 and 409 are both outcomes it acts on,
// where get treats anything but success as an error.
const post = async (url) => {
  const r = await fetch(url, {method: 'POST', credentials: 'same-origin'});
  return {status: r.status, body: await r.json()};
};

const get = (url) => apiCall('GET', url);

// The pages' one way of building an element, from ui.js.
const el = make;

// The date a point carries, in the zone chosen in the header rather than the UTC it is
// served in.  showDate comes with the page, before this runs.
const label = (iso) => showDate(iso, true);

const inProgress = (c) => c.status === 'queued' || c.status === 'running';

// pointFor builds the button for one check: the state it is in, the date it was queued,
// and the selection clicking it makes.
// worst is the level a succeeded check's dot takes: the highest one it is answerable for,
// a suppressed finding counting at none.  A check that found nothing is clean.  The counts
// come with the page, so a point costs no request of its own.
const LEVELS = ['critical', 'high', 'medium', 'low', 'unknown'];
function worst(c) {
  if (c.status !== 'succeeded') return '';
  return LEVELS.find((level) => (c.counts?.[level] ?? 0) > 0) ?? 'clean';
}

function pointFor(c) {
  checks.set(Number(c.id), c);
  const b = el('button', {
    class: [c.status === 'failed' ? 'failed' : '', inProgress(c) ? 'running' : '', worst(c)]
      .join(' ').trim(),
    'data-id': c.id,
    'aria-label': `${c.status}, ${label(c.queued_at)}`,
  }, label(c.queued_at));
  b.addEventListener('click', () => select(c.id));
  b.addEventListener('mouseenter', () => showTip(checks.get(Number(c.id)), b.getBoundingClientRect()));
  b.addEventListener('mouseleave', hideTip);
  return b;
}

// Each check on the timeline, by check id, as the history last reported it.
const checks = new Map();

// The graph under the points: one stepped line per level through the counts of the
// succeeded checks, each at the horizontal position of its point.  A count holds until
// the next succeeded check, where the line rises or falls to that check's count.  A
// failed check or one in progress has no counts and the lines pass it.  A level at none
// on two neighbouring checks has no segment between them, and a segment that rises from
// none starts at the check it rises at.  The vertical scale runs from none to two, three
// or four equal steps, each 1, 2 or 5 times a power of ten, which cover the largest count
// among the checks in view with the lowest top; on a tie, the fewer steps.  A scale
// either side of the timeline marks each step.
const SVG = 'http://www.w3.org/2000/svg';
const graph = document.createElementNS(SVG, 'svg');
graph.id = 'graph';
graph.setAttribute('aria-hidden', 'true');
points.append(graph);
const scales = document.querySelectorAll('#timeline .scale');
// The checks the graph draws, with their horizontal positions, for its tooltip.
let plotted = [];

// relabel writes a day under its last check alone, with how many checks it had, so that a
// day of several checks takes one label and the timeline holds more of them.  The last,
// because the timeline opens scrolled to its newest check.  Each point keeps its date and
// time in its label for a screen reader, and its tooltip.
function relabel() {
  const buttons = [...points.querySelectorAll('li > button')];
  const day = (b) => label(checks.get(Number(b.dataset.id)).queued_at).split(' ')[0];
  for (let i = 0; i < buttons.length;) {
    let j = i;
    while (j < buttons.length && day(buttons[j]) === day(buttons[i])) j++;
    for (let k = i; k < j - 1; k++) buttons[k].textContent = '';
    buttons[j - 1].textContent = j - i > 1 ? `${day(buttons[i])} · ${j - i}` : day(buttons[i]);
    i = j;
  }
}

// LABEL_ROOM is the room after the last check for the count each line ends on.
const LABEL_ROOM = 96;

function drawGraph() {
  relabel();
  const items = [...points.querySelectorAll('li')];
  const last = items.at(-1);
  // At least as wide as the timeline, so that the rules across it reach its far edge when
  // its checks do not.
  graph.setAttribute('width', last
    ? Math.max(points.clientWidth, last.offsetLeft + last.offsetWidth + LABEL_ROOM) : 0);
  const at = plotted = items
    .map((li) => ({x: li.offsetLeft + li.offsetWidth / 2,
      check: checks.get(Number(li.firstChild.dataset.id))}))
    .filter((p) => p.check.status === 'succeeded');
  const view = at.filter((p) =>
    p.x >= points.scrollLeft && p.x <= points.scrollLeft + points.clientWidth);
  const most = Math.max(1, ...view.flatMap((p) => LEVELS.map((l) => p.check.counts[l] ?? 0)));
  // The smallest step of 1, 2 or 5 times a power of ten, at least one, not under min.
  const round = (min) => {
    const power = 10 ** Math.max(0, Math.floor(Math.log10(min)));
    return [1, 2, 5, 10].map((m) => m * power).find((s) => s >= min);
  };
  const [steps, step] = [2, 3, 4].map((k) => [k, round(most / k)])
    .reduce((a, b) => b[0] * b[1] < a[0] * a[1] ? b : a);
  const top = steps * step;
  const height = graph.getBoundingClientRect().height;
  // Half a label's height above the top and below none, so that a line at either, and the
  // count it ends on, are not clipped.
  const pad = 7;
  const y = (n) => pad + (height - 2 * pad) * (1 - n / top);
  // Two levels on the same count would draw one line over the other: each is moved a little
  // off the count, the worst highest, so both show.
  const apart = (l) => (LEVELS.indexOf(l) - 2) * 1.5;
  // The worst level is drawn last, over the others where they coincide.
  const lines = [...LEVELS].reverse().map((l) => {
    const n = (p) => p.check.counts[l] ?? 0;
    let d = '';
    let open = false; // whether the previous segment was drawn, so this one continues it
    for (let i = 1; i < at.length; i++) {
      const [a, b] = [at[i - 1], at[i]];
      if (n(a) === 0 && n(b) === 0) { open = false; continue; }
      if (!open) d += `M${n(a) === 0 ? b.x : a.x},${y(n(a)) + apart(l)}`;
      d += `H${b.x}V${y(n(b)) + apart(l)}`;
      open = true;
    }
    const line = document.createElementNS(SVG, 'path');
    line.setAttribute('class', l);
    line.setAttribute('d', d);
    return line;
  });
  // A dot marks each line at every succeeded check, so that a count reads where the check
  // is: alone, a check has no segment to draw, and without the dots the graph would show
  // only the labels its lines end on.
  const dots = [...LEVELS].reverse().flatMap((l) => at
    .filter((p) => (p.check.counts[l] ?? 0) > 0)
    .map((p) => {
      const dot = document.createElementNS(SVG, 'circle');
      dot.setAttribute('class', l);
      dot.setAttribute('cx', p.x);
      dot.setAttribute('cy', y(p.check.counts[l]) + apart(l));
      dot.setAttribute('r', 3.5);
      return dot;
    }));
  // Each line ends on its count and its level, after the last check, the labels kept a line
  // apart where their counts are close.
  const end = at.at(-1);
  const labels = [];
  if (end) {
    const ends = LEVELS.filter((l) => (end.check.counts[l] ?? 0) > 0)
      .map((l) => ({l, n: end.check.counts[l], at: y(end.check.counts[l]) + apart(l)}))
      .sort((a, b) => a.at - b.at);
    const gap = 11;
    for (let i = 1; i < ends.length; i++) ends[i].at = Math.max(ends[i].at, ends[i - 1].at + gap);
    // Kept within the graph: pushed down off its top, then up off its bottom.
    const under = ends.length ? Math.max(0, 7 - ends[0].at) : 0;
    const over = ends.length ? Math.max(0, ends.at(-1).at + under - (height - 7)) : 0;
    for (const e of ends) {
      const text = document.createElementNS(SVG, 'text');
      text.setAttribute('class', `end ${e.l}`);
      text.setAttribute('x', end.x + 8);
      text.setAttribute('y', e.at + under - over);
      text.textContent = `${e.n} ${e.l}`;
      labels.push(text);
    }
  }
  const ticks = Array.from({length: steps + 1}, (_, i) => i * step);
  // A faint rule across the graph at each step of the scale, behind the lines, carries the
  // scale's numbers to the checks far from either edge.
  const rules = ticks.map((n) => {
    const rule = document.createElementNS(SVG, 'line');
    rule.setAttribute('class', 'rule');
    rule.setAttribute('x1', 0); rule.setAttribute('x2', graph.getAttribute('width'));
    rule.setAttribute('y1', y(n)); rule.setAttribute('y2', y(n));
    return rule;
  });
  graph.replaceChildren(...rules, ...lines, ...dots, ...labels);
  // The scales stay at the edges of the timeline while the graph scrolls.  Each is lifted
  // by the height of the scrollbar under the points, where one takes room, so its marks
  // stay level with the graph.
  for (const scale of scales) {
    scale.style.marginBottom = `${points.offsetHeight - points.clientHeight}px`;
    const left = scale.classList.contains('left');
    drawScale(scale, left, ticks, y, top);
    // The left scale's caption takes a column of its own beyond its widest number, so that
    // the two never meet: the scale widens by what the caption lacks, and keeps that width
    // as the graph scrolls, so that the timeline does not shift under the pointer.
    const caption = scale.querySelector('text.caption');
    const room = caption?.getBBox().height;
    if (room) {
      const numbers = [...scale.querySelectorAll('text:not(.caption)')];
      const outer = Math.min(...numbers.map((t) => t.getBBox().x));
      // The caption, turned upright, is as wide as its line is high, centred 5 from the edge.
      const lacks = Math.ceil(5 + room / 2 + 4 - outer);
      if (lacks > 0) {
        scale.style.width = `${scale.getBoundingClientRect().width + lacks}px`;
        drawScale(scale, left, ticks, y, top);
      }
    }
  }
}

// drawScale draws a scale at an edge of the timeline: its axis, a mark and a number at each
// step, and on the left what it counts, along its outer edge.
function drawScale(scale, left, ticks, y, top) {
  const width = scale.getBoundingClientRect().width;
  // The mark is at the side facing the graph, the number beside it.
  const x = left ? width : 0;
  const dx = left ? -4 : 4;
  const axis = document.createElementNS(SVG, 'line');
  axis.setAttribute('x1', x); axis.setAttribute('x2', x);
  axis.setAttribute('y1', y(top)); axis.setAttribute('y2', y(0));
  const marks = ticks.flatMap((n) => {
    const mark = document.createElementNS(SVG, 'line');
    mark.setAttribute('x1', x); mark.setAttribute('x2', x + dx);
    mark.setAttribute('y1', y(n)); mark.setAttribute('y2', y(n));
    const text = document.createElementNS(SVG, 'text');
    text.setAttribute('x', x + 1.5 * dx);
    text.setAttribute('y', y(n));
    text.setAttribute('text-anchor', left ? 'end' : 'start');
    text.textContent = n;
    return [mark, text];
  });
  const caption = [];
  if (left) {
    const text = document.createElementNS(SVG, 'text');
    const [cx, cy] = [5, (y(top) + y(0)) / 2];
    text.setAttribute('class', 'caption');
    text.setAttribute('x', cx);
    text.setAttribute('y', cy);
    text.setAttribute('text-anchor', 'middle');
    text.setAttribute('transform', `rotate(-90 ${cx} ${cy})`);
    text.textContent = 'findings';
    caption.push(text);
  }
  scale.replaceChildren(axis, ...marks, ...caption);
}

// Hovering a check's point shows its state and date.  For a succeeded check that found
// nothing, it adds "no vulnerabilities" and a check mark.  For one that found some, it adds
// their total in bold, then the count at every level, each beside a dot in the colour of
// its line.  Hovering the graph within a
// few pixels of a succeeded check shows the same.  The tooltip hangs under the graph,
// centred on the check.
const LEEWAY = 12;
const tip = el('div', {id: 'graph-tip', role: 'tooltip', hidden: ''});
document.body.append(tip);
const CHECK_ICON = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>';

// box is the rectangle the check's point takes on screen.
function showTip(c, box) {
  const found = [];
  if (worst(c) === 'clean') {
    const none = el('div', {class: 'none', text: 'no vulnerabilities'});
    none.insertAdjacentHTML('beforeend', CHECK_ICON);
    found.push(none);
  } else if (c.status === 'succeeded') {
    const total = LEVELS.reduce((sum, l) => sum + (c.counts[l] ?? 0), 0);
    found.push(el('div', {class: 'total',
      text: `${total} ${total === 1 ? 'vulnerability' : 'vulnerabilities'}`}),
    ...LEVELS.map((l) => el('div', {},
      el('span', {class: `swatch ${l}`}), `${c.counts[l] ?? 0} ${l}`)));
  }
  tip.replaceChildren(el('div', {class: 'state', text: `${c.status} — ${showDate(c.queued_at)}`}),
    ...found);
  tip.hidden = false;
  tip.style.left = `${box.left + box.width / 2 - tip.offsetWidth / 2}px`;
  tip.style.top = `${graph.getBoundingClientRect().bottom + 6}px`;
}

function hideTip() { tip.hidden = true; }

graph.addEventListener('mousemove', (e) => {
  const box = graph.getBoundingClientRect();
  const x = e.clientX - box.left;
  const near = plotted.reduce((best, p) =>
    !best || Math.abs(p.x - x) < Math.abs(best.x - x) ? p : best, null);
  if (!near || Math.abs(near.x - x) > LEEWAY) { hideTip(); return; }
  showTip(near.check, {left: box.left + near.x, width: 0});
});
graph.addEventListener('mouseleave', hideTip);

// addPoints puts a page of checks on the timeline.  A page runs newest first and every
// page after the first is older than what is shown, so the points go in before the rest,
// in time order.  It returns the width added, which the caller subtracts from the scroll
// position to leave the view where the reader had it.
function addPoints(checks) {
  const batch = document.createDocumentFragment();
  for (const c of [...checks].reverse()) {
    batch.append(el('li', {}, pointFor(c)));
  }
  const before = points.scrollWidth;
  points.prepend(batch);
  return points.scrollWidth - before;
}

async function loadPage() {
  if (loading || (nextBefore === null && points.querySelector('li'))) return;
  loading = true;
  older.disabled = true;
  try {
    const q = new URLSearchParams({limit: PAGE});
    if (nextBefore) q.set('before', nextBefore);
    const page = await get(`${base}/checks?${q}`);
    const first = !points.querySelector('li');
    const added = addPoints(page.checks);
    drawGraph();
    if (first) {
      points.scrollLeft = points.scrollWidth; // the newest check is at the right end
    } else {
      points.scrollLeft += added;
    }
    nextBefore = page.next_before ?? null;
    // A link naming a check wins over the newest one, so the two do not race.
    if (selected === null && page.checks.length > 0) select(wanted || page.checks[0].id);
    if (page.checks.length === 0 && !points.querySelector('li')) {
      result.replaceChildren(
        el('p', {class: 'muted', text: 'This branch has never been checked.'}),
        el('p', {class: 'meta'}, trigger));
    }
  } catch (e) {
    result.replaceChildren(el('p', {class: 'failed', text: `Cannot load the history: ${e.message}`}));
  } finally {
    loading = false;
    updateArrows();
    follow();
  }
}

// One button for the branch, moved into whichever panel is drawn rather than built with
// it: the suppressed-findings box redraws the panel too, and a button
// built afresh would come back enabled under a check that is still running.
const trigger = el('button', {class: 'btn trigger', type: 'button', text: 'check now'});
trigger.addEventListener('click', async () => {
  if (trigger.disabled) return;
  trigger.disabled = true;
  let answer;
  try {
    answer = await post(`${base}/check`);
  } catch {
    trigger.disabled = false;
    notice('Cannot reach the server.');
    return;
  }
  // Whether this asked for the check or found one already running, the timeline gains its
  // point, which is what starts the poll and holds the button grey.
  if (answer.status === 202 || (answer.status === 409 && answer.body.check_id)) {
    await tick();
    if (answer.status === 409) notice('A check is already in progress.');
    else select(answer.body.check_id);
    return;
  }
  trigger.disabled = false;
  if (answer.status === 401) {
    notice('The dashboard session has expired.  Open your dashboard link again.');
  } else {
    notice(answer.body.error ?? `The server answered ${answer.status}.`);
  }
});

// A check in progress is followed by asking for the newest one; with none in progress
// there is no timer and no requests.
function follow() {
  const running = points.querySelector('button.running') !== null;
  // The button asks for a check of the branch, so what greys it is the branch having one
  // running, not the check the panel shows.  This stands before the timer is settled: a
  // check that starts and ends between two polls leaves the timer as it was, and the
  // button would keep the state it was given.
  trigger.disabled = running;
  if (running === (poll !== null)) return;
  if (running) poll = setInterval(tick, POLL);
  else { clearInterval(poll); poll = null; }
}

// One poll: the newest check, a check in progress always being the newest of its branch.
// Its point takes the state it reports, and the panel is redrawn only when the check it
// shows is the one that ended.  Nothing else on the page is touched.
async function tick() {
  if (document.hidden) return;
  let page;
  try {
    page = await get(`${base}/checks?limit=1`);
  } catch {
    return; // the next poll tries again
  }
  const c = page.checks[0];
  if (!c) return;
  let b = points.querySelector(`button[data-id="${c.id}"]`);
  if (!b) {
    // A check queued since the page opened is newer than everything shown, so its point
    // goes at the right end, where appending shifts nothing already on screen.
    const atNewest = points.scrollLeft + points.clientWidth >= points.scrollWidth - 1;
    b = pointFor(c);
    points.append(el('li', {}, b));
    if (atNewest) points.scrollLeft = points.scrollWidth;
    updateArrows();
  }
  const was = b.classList.contains('running');
  b.classList.toggle('running', inProgress(c));
  b.classList.toggle('failed', c.status === 'failed');
  b.classList.remove(...LEVELS, 'clean');
  if (worst(c)) b.classList.add(worst(c));
  checks.set(Number(c.id), c);
  drawGraph();
  // The one moment a check stops being in progress redraws the panel, and only when it is
  // the check the panel shows: what it replaces is the line saying the check is running.
  if (was && !inProgress(c) && Number(selected) === Number(c.id)) select(c.id, false);
  follow();
}

// A refresh selects the check it already shows, so it passes scroll false: the timeline
// stays where the reader left it.
async function select(id, scroll = true) {
  const token = ++selection;
  selected = id;
  for (const b of points.querySelectorAll('button')) {
    const on = Number(b.dataset.id) === Number(id);
    b.classList.toggle('on', on);
    // The selected point may sit outside the window, at the end the timeline opens on
    // or beyond a page the reader has scrolled away from.
    if (on && scroll) b.scrollIntoView({block: 'nearest', inline: 'nearest'});
  }
  // The address names the check, beside whatever else it names, such as the tab shown.
  const hash = new URLSearchParams(location.hash.slice(1));
  hash.set('check', id);
  history.replaceState(null, '', `#${hash}`);
  try {
    const data = await get(`${base}/checks/${id}`);
    if (token !== selection) return;
    render(data);
  } catch (e) {
    if (token !== selection) return;
    result.replaceChildren(el('p', {class: 'failed', text: `Cannot load this check: ${e.message}`}));
  }
}

// A suppression the configuration dates has lapsed once that day arrives; the finding is
// active again and keeps the reason, so the panel can say what lapsed.
const lapsed = (f) => !f.ignored && (f.ignore_reason || f.ignore_until);

function countsRow(counts) {
  const row = el('span', {class: 'counts'});
  let any = false;
  for (const l of LEVELS) {
    if (counts[l] > 0) { row.append(el('span', {class: `sev ${l}`, title: l, text: String(counts[l])})); any = true; }
  }
  if (!any) row.append(el('span', {class: 'sev none', text: 'No vulnerability'}));
  return row;
}

function render(data) {
  const c = data.check;
  const parts = [el('h2', {}, showDate(c.queued_at))];

  // A check that ran says so with its counts; one that did not carries its own line
  // below, so naming the state here would only repeat it.
  if (inProgress(c)) {
    parts.push(el('p', {class: 'meta'},
      el('span', {class: 'progress', text: 'Check in progress.'}), trigger));
    result.replaceChildren(...parts);
    return;
  }
  if (c.status === 'failed') {
    // The failure keeps a block of its own: it is monospace and holds the line breaks it
    // carries, which the button sits badly in.
    parts.push(el('p', {class: 'meta'}, trigger),
      el('p', {class: 'failed', text: c.error ?? 'failed'}));
    result.replaceChildren(...parts);
    return;
  }

  const meta = el('p', {class: 'meta'});
  const sep = () => el('span', {class: 'sep', text: '·'});
  const counts = countsRow(c.counts);
  if ((c.counts.ignored ?? 0) > 0) {
    // The tally of what the configuration suppresses is also what shows or hides it:
    // ticked, they are listed; cleared, they are not.
    const box = el('input', {type: 'checkbox'});
    box.checked = showIgnored;
    box.addEventListener('change', () => { showIgnored = box.checked; render(data); });
    const shown = el('label', {class: 'sev ignored shows-ignored',
      title: "suppressed by the checkout's scanner configuration; clear this to hide them"});
    shown.append(box, document.createTextNode(`${c.counts.ignored} ignored`));
    counts.append(shown);
  }
  // The revision and its tags come first, then the counts, then what scanned it.
  if (c.revision) {
    // The number links to the commit on the repository's host, where the host and the
    // address give a page to link to.
    // The revision is shown by its first 7 characters; the link and the copy take it whole.
    const short = c.revision.slice(0, 7);
    const num = commitBase
      ? el('a', {class: 'num', href: commitBase + c.revision, target: '_blank',
          rel: 'noreferrer noopener', title: 'this commit on its host'}, short)
      : el('span', {class: 'num', text: short});
    const copy = el('button', {type: 'button', class: 'icon-btn small copy', title: 'copy the revision',
      'aria-label': 'copy the revision'});
    copy.innerHTML = COPY_ICON;
    copy.addEventListener('click', () => navigator.clipboard?.writeText(c.revision));
    const revision = el('span', {class: 'revision', title: `revision ${c.revision}`});
    revision.append(num, copy);
    meta.append(revision);
    for (const tag of c.commit_tags ?? []) {
      const box = el('span', {class: 'tag', title: 'tag on this commit'});
      box.innerHTML = TAG_ICON;
      box.append(tag);
      meta.append(box);
    }
    meta.append(sep());
  }
  meta.append(counts);
  if (c.scanner_version) {
    meta.append(sep(), el('span', {text: `osv-scanner ${c.scanner_version}`}));
  }
  // What the check found as a software bill of materials, for another tool to read.
  if (c.status === 'succeeded') {
    meta.append(sep(), el('a', {href: `${base}/checks/${c.id}/sbom`,
      download: `${repository}-${branch.replaceAll('/', '-')}-${c.id}.cdx.json`,
      title: 'the packages and vulnerabilities of this check, as a CycloneDX SBOM'}, 'SBOM'));
    meta.append(sep(), el('a', {href: `${base}/checks/${c.id}/sbom?format=spdx`,
      download: `${repository}-${branch.replaceAll('/', '-')}-${c.id}.spdx.json`,
      title: 'the packages of this check, as an SPDX 2.3 document'}, 'SPDX'));
    meta.append(sep(), el('a', {href: `/dashboard/${encodeURIComponent(repository)}/${encodeURIComponent(branch)}/sbom?check=${c.id}`,
      title: "what this check's SBOM holds: its components, their dependencies, licences and vulnerabilities"}, 'view'));
  }
  // What asked for the check, when a request named it.  The server accepts only an http
  // address; this refuses to make a link of anything else that reaches it.
  if (c.pull_request_url && /^https?:\/\//i.test(c.pull_request_url)) {
    meta.append(sep(), el('a', {class: 'asked-by', href: c.pull_request_url,
      target: '_blank', rel: 'noreferrer noopener',
      title: 'the pull request this check was asked for'}, c.pull_request_url));
  }
  meta.append(sep(), trigger);
  parts.push(meta);
  // No finding on the kernel is not a kernel with none: the check says it was left out.
  const kernels = data.kernels_not_scanned ?? [];
  if (kernels.length) {
    const looked = data.exploited_kernel_flaws_checked ?? 0;
    const readings = data.kernel_flaws ?? [];
    const names = kernels.map((k) => `${k.package} ${k.version}`).join(', ');
    parts.push(readings.length
      ? el('div', {class: 'note', role: 'note'},
        el('p', {}, el('b', {text: 'The kernel is scanned apart: '}), 'its flaws are counted here, and are not among the findings'
          + (looked ? `, but for the ${looked} known to be exploited that are looked up.` : '.')), ...kernelFlaws(readings))
      : el('p', {class: 'note', role: 'note'},
        el('b', {text: 'The kernel is not scanned: '}), `${names}.  Its advisories run to thousands, too many to read at once.  `
        + 'The last kernel, once the machine is rebooted, has the fixes released so far; many flaws have none yet.'
        + (looked ? `  Only its ${looked} flaws known to be exploited are looked up.` : '')));
  }
  // Which module a flaw of the kernel is in, and how it stands on the machine.
  const modules = new Map((data.kernel_modules ?? []).map((m) => [m.advisory, m]));
  for (const f of data.findings ?? []) f.module = modules.get(f.osv_id);
  const loadable = [...new Set((data.findings ?? []).filter((f) => !f.ignored && f.module?.status === 'loadable')
    .map((f) => f.module.module))];
  if (loadable.length) parts.push(blockingNote(loadable));
  if (c.status === 'succeeded') parts.push(changesOf(c));

  // Every finding the check reported, whatever its ecosystem, in one table to sort and filter.
  if ((data.findings ?? []).length > 0) parts.push(findingsTable(data.findings));
  result.replaceChildren(...parts);
}

// How a module of the kernel stood when the machine last reported: in a few words, and why.
const MODULE_STATUS = {
  loaded: ['loaded', 'It is in the kernel that runs, and the flaw with it.'],
  builtin: ['part of the kernel', 'It is built in the kernel that runs, and can be neither unloaded nor blocked.'],
  loadable: ['not loaded, but can be', 'The kernel loads many modules by itself, as a program asks for what they do.  '
    + "A blacklist line does not stop it all: an install line running /bin/false does."],
  blocked: ['blocked', "It was not loaded, and modprobe's configuration keeps it from being.  Root can still load it, and the flaw stays until a fixed kernel runs."],
  not_installed: ['not installed', 'The kernel that runs has no such module to load.'],
};

// The modules with a flaw known to be exploited that are not loaded and can be, and the lines
// that keep them from it until a fixed kernel runs.
function blockingNote(names) {
  return el('div', {class: 'note module-blocking', role: 'note'},
    el('p', {}, el('b', {text: 'Not loaded, but can be: '}), `${names.join(', ')}.  Where nothing on the machine needs `
      + `${names.length > 1 ? 'them' : 'it'}, these lines in a file of /etc/modprobe.d, blocked.conf for one, keep `
      + `${names.length > 1 ? 'them' : 'it'}, and every module that depends on ${names.length > 1 ? 'one of them' : 'it'}, `
      + 'from being loaded until a fixed kernel runs:'),
    el('pre', {}, el('code', {text: names.map((n) => `install ${n} /bin/false`).join('\n')})));
}

// Every flaw of the kernels, read apart from the checks: a line for each
// kernel, how many a later version fixes and how many nothing fixes yet, by severity.
function kernelFlaws(readings) {
  const said = (counts) => {
    const levels = ['critical', 'high', 'medium', 'low', 'unknown'].filter((l) => counts[l] > 0);
    const total = levels.reduce((sum, l) => sum + counts[l], 0);
    const each = levels.map((l) => `${counts[l].toLocaleString('en')} ${l === 'unknown' ? 'unrated' : l}`).join(', ');
    return total.toLocaleString('en') + (each ? ` (${each})` : '');
  };
  const lines = readings.map((k) => {
    let text;
    if (k.read_at) {
      text = `${said(k.fixable)} of its flaws are fixed in a later version, and ${said(k.unfixed)} have no fix yet, as of `;
    } else if (k.error) {
      text = 'its flaws could not be read, and will be tried again.';
    } else if (!k.flaws) {
      text = 'its flaws are about to be read.';
    } else {
      text = `reading its flaws, ${k.read.toLocaleString('en')} of ${k.flaws.toLocaleString('en')}.`;
    }
    const line = el('p', {class: 'kernel-flaws'}, el('b', {text: `${k.package} ${k.version}: `}), text);
    if (k.read_at) line.append(el('time', {datetime: k.read_at, text: showDate(k.read_at)}), '.');
    if (k.read_at && k.error) line.append('  The last reading failed, and will be tried again.');
    return line;
  });
  // Debian's advisories are small: only Ubuntu's are worth a warning.
  if (readings.some((k) => !k.read_at && !k.error && k.ecosystem.startsWith('Ubuntu'))) {
    lines.push(el('p', {class: 'kernel-flaws first-load'}, el('b', {text: 'First scan: '}),
      'the server is downloading the advisories of this Ubuntu release\'s kernel, several gigabytes, which takes a quarter of an hour or more.  '
      + 'The findings below do not wait for it.'));
  }
  return lines;
}

// What changed since the revision before: the packages, and the vulnerabilities that came
// and went.  It is read once per check, after the check itself, and filled in when it
// arrives; the first revision of a branch has nothing to compare with, and shows nothing.
const changes = new Map();
// hasEarlier reports whether the branch may have an earlier check to compare one with: one of
// another revision that succeeded, or an older page of the history not read yet.  Asking
// when it has none would only be answered 404, which the console reports.
function hasEarlier(c) {
  if (nextBefore !== null) return true;
  for (const o of checks.values()) {
    if (o.id < c.id && o.status === 'succeeded' && o.revision !== c.revision) return true;
  }
  return false;
}

function changesOf(c) {
  // Hidden until it has a summary: without one the browser labels it "Details" in its own
  // language, and a check with nothing to compare would keep that empty box, since its
  // removal comes before the caller puts it on the page.
  const box = el('details', {class: 'changes', hidden: ''});
  const fill = (ch) => {
    if (!ch) { box.remove(); return; }
    box.hidden = false;
    const short = (rev) => (rev ?? '').slice(0, 12);
    const n = (list, one, many) => `${list.length} ${list.length === 1 ? one : many}`;
    const counts = [];
    if (ch.added.length) counts.push(n(ch.added, 'package added', 'packages added'));
    if (ch.removed.length) counts.push(n(ch.removed, 'removed', 'removed'));
    if (ch.changed.length) counts.push(n(ch.changed, 'changed version', 'changed version'));
    if (ch.appeared.length) counts.push(n(ch.appeared, 'vulnerability appeared', 'vulnerabilities appeared'));
    if (ch.gone.length) counts.push(n(ch.gone, 'gone', 'gone'));
    const since = el('span', {}, 'Since revision ',
      el('span', {class: 'num', text: short(ch.from.revision)}), ` (${showDate(ch.from.queued_at)}): `);
    box.append(el('summary', {}, since, counts.length ? counts.join(' · ') : 'no package or vulnerability changed'));
    const versions = (v) => (v ?? []).join(', ');
    const section = (title, items, line) => {
      if (!items.length) return;
      box.append(el('h3', {text: title}),
        el('ul', {}, ...items.map((i) => el('li', {}, ...line(i)))));
    };
    const pkg = (p) => [el('strong', {class: 'mono', text: p.package}), ` ${p.ecosystem}`];
    section('Added', ch.added, (p) => [...pkg(p), ` ${versions(p.to)}`]);
    section('Changed version', ch.changed, (p) => [...pkg(p), ` ${versions(p.from)} → ${versions(p.to)}`]);
    section('Removed', ch.removed, (p) => [...pkg(p), ` ${versions(p.from)}`]);
    const vuln = (f) => [el('span', {class: `sev ${f.severity}`, text: f.severity}), ' ',
      el('a', {href: `/threats/${encodeURIComponent(f.osv_id)}`, text: f.osv_id}), ' in ', el('span', {class: 'mono', text: f.package}), ` ${f.version}`];
    section('Vulnerabilities appeared', ch.appeared, vuln);
    section('Vulnerabilities gone', ch.gone, vuln);
  };
  if (!changes.has(c.id) && !hasEarlier(c)) changes.set(c.id, null);
  if (changes.has(c.id)) {
    fill(changes.get(c.id));
    return box;
  }
  fetch(`${base}/checks/${c.id}/changes`, {credentials: 'same-origin'})
    .then(async (r) => {
      const ch = r.status === 404 ? null : r.ok ? await r.json() : undefined;
      if (ch === undefined) throw new Error(`${r.status}`);
      changes.set(c.id, ch);
      fill(ch);
    })
    .catch(() => box.remove());
  return box;
}

// mark is what the first column says about a finding: that the previous check did not
// report it, or that the configuration suppresses it, and that CISA lists it as exploited.
function mark(f) {
  const cell = el('span', {class: 'mark'});
  if (f.ignored) {
    cell.append(el('span', {class: 'sev ignored', title: reasonOf(f), text: 'IGN'}));
  } else if (f.lapsed) {
    cell.append(el('span', {class: 'new', title: reasonOf(f), text: 'LAPSED'}));
  } else if (f.new) {
    cell.append(el('span', {class: 'new', title: 'not reported by the previous check', text: 'NEW'}));
  }
  if (f.exploitation?.kev) {
    cell.append(el('span', {class: 'kev', title: describeExploitation(f.exploitation), text: 'EXPL'}));
  }
  if (f.vex_status) {
    const disputed = vexConflict(f) || f.vex_contradiction;
    cell.append(el('span', {class: `vex${disputed ? ' conflict' : ''}${f.vex_unauthoritative ? ' unauthoritative' : ''}`,
      title: describeVEX(f), text: 'VEX'}));
  }
  return cell;
}

// The repository's VEX disagrees with its scanner configuration: it says the package is
// affected, or under investigation, while the configuration suppresses the finding.
const vexConflict = (f) => f.ignored && ['affected', 'under_investigation'].includes(f.vex_status);

function describeVEX(f) {
  const by = f.vex_issuer ? ` by ${f.vex_issuer}` : '';
  let said = `${f.vex_file}${by}: ${f.vex_status.replaceAll('_', ' ')}${f.vex_note ? ` (${f.vex_note})` : ''}`;
  if (f.vex_unauthoritative) said += '. Not an issuer this server takes the word of: it suppresses nothing';
  if (f.vex_contradiction) said += `. Contradicted: ${f.vex_contradiction}; the finding stays active`;
  return vexConflict(f) ? `Conflict: osv-scanner.toml suppresses it, while ${said}` : said;
}

// describeExploitation says what is known of a vulnerability being exploited, as the
// server's messages say it.
function describeExploitation(e) {
  const parts = [];
  if (e.kev) {
    parts.push(`CISA lists ${e.cve} as exploited since ${e.kev.date_added}` +
      (e.kev.ransomware ? ', in ransomware too' : ''));
  }
  if (e.epss) {
    parts.push(`EPSS ${percent(e.epss.score)}${e.kev ? '' : ` for ${e.cve}`}, ` +
      `${ordinal(Math.floor(e.epss.percentile * 100))} percentile`);
  }
  return parts.join('; ');
}

const percent = (p) => (p * 100 < 0.1 ? '<0.1'
  : p * 100 >= 99 ? (Math.floor(p * 1000) / 10).toFixed(1)
  : p * 100 < 10 ? (p * 100).toFixed(1) : (p * 100).toFixed(0)) + '%';

function ordinal(n) {
  const teen = n % 100 >= 11 && n % 100 <= 13;
  return n + (teen ? 'th' : ({1: 'st', 2: 'nd', 3: 'rd'}[n % 10] ?? 'th'));
}

function reasonOf(f) {
  const until = f.ignore_until ? (f.ignored ? `until ${f.ignore_until}` : `lapsed on ${f.ignore_until}`)
                               : 'with no end date';
  return `${until}: ${f.ignore_reason || 'no reason given'}`;
}

// A suppressed finding keeps its level, shown muted: it is not counted at that level.
// The level sits in a cell of its own width, since the levels are not all as long as each
// other and an ecosystem reporting only some of them would otherwise size the column.
function severityCell(f) {
  const badge = el('span', {class: `sev ${f.severity}${f.ignored ? ' muted' : ''}`, text: f.severity});
  if (!f.ignored && lapsed(f)) badge.title = reasonOf(f);
  return el('span', {class: 'severity'}, badge);
}

// Lucide's copy, drawn in the button that copies the revision.
const COPY_ICON = '<svg viewBox="0 0 24 24" aria-hidden="true"><rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>';

// Lucide's tag, drawn before the name of a git tag.
const TAG_ICON = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12.586 2.586A2 2 0 0 0 11.172 2H4a2 2 0 0 0-2 2v7.172a2 2 0 0 0 .586 1.414l8.704 8.704a2.426 2.426 0 0 0 3.42 0l6.58-6.58a2.426 2.426 0 0 0 0-3.42z"/><circle cx="7.5" cy="7.5" r=".5" fill="currentColor"/></svg>';

// The Lucide icons drawn before a column heading, by heading.
const HEADING_ICONS = {
  Package: '<path d="M11 21.73a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73z"/><path d="M12 22V12"/><polyline points="3.29 7 12 12 20.71 7"/><path d="m7.5 4.27 9 5.15"/>',
  Advisory: '<path d="M22 17a2 2 0 0 1-2 2H6.828a2 2 0 0 0-1.414.586l-2.202 2.202A.71.71 0 0 1 2 21.286V5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2z"/><path d="M12 15h.01"/><path d="M12 7v4"/>',
  Source: '<rect width="18" height="18" x="3" y="3" rx="2"/><path d="M7 8h8"/><path d="M7 12h10"/><path d="M7 16h6"/>',
};

function heading(h, i) {
  // The versions, installed and fixed, stand against the right edge of their column, the
  // headings with them.
  const th = el('th', {class: ['mark', 'severity'][i] ?? (h === 'Installed' || h === 'Fixed in' ? 'version' : undefined)});
  if (HEADING_ICONS[h]) {
    th.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true">${HEADING_ICONS[h]}</svg>`;
  }
  // The Fixed in heading links to the glossary's entry, its short meaning shown on hover, as the
  // pages' own term links do.
  if (h === 'Fixed in') {
    th.append(el('a', {class: 'term', href: '/glossary#fixed-version', title: fixedVersion}, h));
  } else {
    th.append(h);
  }
  return th;
}

// compareVersions orders two versions by their numbers, then their text.
function compareVersions(a, b) {
  const pa = a.split(/[^0-9]+/).filter(Boolean).map(Number), pb = b.split(/[^0-9]+/).filter(Boolean).map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d) return d;
  }
  return a.localeCompare(b);
}

// The columns of the findings table: what each shows, what its filter matches, and how it
// sorts.  A filter is a menu where the values are few, a field where they are not.
const COLUMNS = [
  {key: 'mark', title: ''},
  {key: 'severity', title: 'Severity', menu: true, text: (f) => f.severity,
    order: (a, b) => (a.ignored - b.ignored) || LEVELS.indexOf(a.severity) - LEVELS.indexOf(b.severity)},
  {key: 'package', title: 'Package', text: (f) => f.package},
  {key: 'ecosystem', title: 'Ecosystem', menu: true, text: (f) => f.ecosystem},
  {key: 'version', title: 'Installed', text: (f) => f.version, order: (a, b) => compareVersions(a.version, b.version)},
  {key: 'fixed', title: 'Fixed in', text: (f) => f.fixed_version ?? '',
    order: (a, b) => compareVersions(a.fixed_version ?? '', b.fixed_version ?? '')},
  {key: 'advisory', title: 'Advisory', text: (f) => [f.osv_id, ...(f.aliases ?? [])].join(' '),
    order: (a, b) => a.osv_id.localeCompare(b.osv_id)},
  {key: 'source', title: 'Source', text: (f) => f.source_path ?? ''},
  {key: 'summary', title: 'Summary', text: (f) => f.summary ?? ''},
];

// askAbout is the lens beside a finding's advisory: it opens the Ask page on the advisory,
// with a question about this finding on this branch written for the reader to change or send.
function askAbout(f) {
  const fix = f.fixed_version ? `, fixed in ${f.fixed_version}` : '';
  const q = `What does ${f.osv_id} mean for ${f.package} ${f.version} (${f.ecosystem}${fix}) ` +
    `on ${repository}/${branch}, and what should we do about it?`;
  const label = `ask the model about ${f.osv_id} in ${f.package}`;
  return el('a', {class: 'icon-btn small ask-about', 'aria-label': label, title: label,
    href: `/ask?${new URLSearchParams({threat: f.osv_id, q})}`}, el('span', {class: 'glyph lens', 'aria-hidden': 'true'}));
}

function findingRow(f) {
  return el('tr', {class: f.ignored ? 'suppressed' : ''},
    el('td', {}, mark(f)),
    el('td', {}, severityCell(f)),
    el('td', {class: 'mono', text: f.package}),
    el('td', {class: 'ecosystem', text: f.ecosystem}),
    el('td', {class: 'version', text: f.version}),
    el('td', {class: 'version', text: f.fixed_version ?? '—'}),
    el('td', {}, el('a', {href: `/threats/${encodeURIComponent(f.osv_id)}`}, f.osv_id), ' ', askAbout(f),
      ...(f.exploitation?.epss ? [el('div', {class: 'epss', title: describeExploitation(f.exploitation),
        text: `EPSS ${percent(f.exploitation.epss.score)}`})] : []),
      ...(f.module && MODULE_STATUS[f.module.status] ? [el('div', {class: 'flaw-module', title: MODULE_STATUS[f.module.status][1],
        text: `module ${f.module.module}: ${MODULE_STATUS[f.module.status][0]}`})] : [])),
    el('td', {class: 'num', text: f.source_path ?? ''}),
    el('td', {text: f.summary ?? ''}));
}

// findingsTable lists every finding of the check.  Its headings sort it, and the row under
// them filters it, column by column; neither draws the rows again, so a field keeps its
// focus as it is typed in.  It looks as every other table does, with the same sort buttons,
// count and clear button, from ui.js.
function findingsTable(findings) {
  const rows = findings.map((f) => ({f, tr: findingRow(f)}));
  // Its sorting and filtering are its own, so the tools every other table takes leave it
  // alone: the severity sorts by level, the advisory matches its aliases, and the filters
  // outlive the check, so that moving along the timeline keeps them.
  const t = el('table', {class: 'grid findings-table', 'data-plain': ''});
  const titles = el('tr');
  const fields = el('tr', {class: 'column-filters'});
  const sorters = [];
  for (const [i, col] of COLUMNS.entries()) {
    const th = heading(col.title, i);
    fields.append(el('td', {}, ...(col.key === 'mark' ? [] : [filterOf(col)])));
    if (col.key !== 'mark') {
      sortBeside(th, sortButton(col.title, () => {
        sorting = {key: col.key, down: sorting.key === col.key ? !sorting.down : false};
        apply();
      }));
      sorters.push([th, col.key]);
    }
    titles.append(th);
  }
  t.append(el('thead', {}, titles, fields));
  const body = el('tbody');
  const none = el('tr', {class: 'none'}, el('td', {colspan: String(COLUMNS.length), class: 'muted'}));
  t.append(body);
  const {line: count, shown, clear} = tableCount(() => {
    for (const k of Object.keys(filters)) filters[k] = '';
    for (const input of fields.querySelectorAll('input, select')) input.value = '';
    apply();
  });

  function filterOf(col) {
    const label = `filter by ${col.title.toLowerCase()}`;
    if (col.menu) {
      const values = [...new Set(findings.map(col.text))].sort((a, b) =>
        col.key === 'severity' ? LEVELS.indexOf(a) - LEVELS.indexOf(b) : a.localeCompare(b));
      const select = el('select', {'aria-label': label}, el('option', {value: ''}, 'any'),
        ...values.map((v) => el('option', {value: v}, v)));
      // A value the check does not report stays chosen, matching nothing, rather than be
      // dropped behind the reader's back.
      if (filters[col.key] && !values.includes(filters[col.key])) {
        select.append(el('option', {value: filters[col.key]}, filters[col.key]));
      }
      select.value = filters[col.key];
      select.addEventListener('change', () => { filters[col.key] = select.value; apply(); });
      return select;
    }
    const input = el('input', {type: 'search', 'aria-label': label, placeholder: 'any', autocomplete: 'off', spellcheck: 'false'});
    input.value = filters[col.key];
    input.addEventListener('input', () => { filters[col.key] = input.value; apply(); });
    return input;
  }

  function apply() {
    const col = COLUMNS.find((c) => c.key === sorting.key) ?? COLUMNS[1];
    const order = col.order ?? ((a, b) => col.text(a).localeCompare(col.text(b)));
    // A tie keeps the gravest first, then the package's name, whatever the column sorted.
    const then = (a, b) => COLUMNS[1].order(a, b) || a.package.localeCompare(b.package);
    const sorted = [...rows].sort((x, y) => (sorting.down ? -1 : 1) * order(x.f, y.f) || then(x.f, y.f));
    let count = 0;
    for (const {f, tr} of sorted) {
      const match = (showIgnored || !f.ignored) && COLUMNS.every((c) => {
        const want = filters[c.key];
        if (!want || !c.text) return true;
        return c.menu ? c.text(f) === want : c.text(f).toLowerCase().includes(want.trim().toLowerCase());
      });
      tr.hidden = !match;
      if (match) count++;
      body.append(tr);
    }
    const filtered = Object.values(filters).some(Boolean);
    none.firstChild.textContent = filtered ? 'No finding matches these filters.'
      : 'Every vulnerability of this check is suppressed by the configuration.';
    if (count) none.remove(); else body.append(none);
    shown.textContent = filtered ? `${count} of ${rows.length} findings` : `${count} finding${count === 1 ? '' : 's'}`;
    clear.hidden = !filtered;
    for (const [th, key] of sorters) {
      sortShown(th, key === sorting.key ? (sorting.down ? 'descending' : 'ascending') : null);
    }
  }
  apply();
  return el('div', {class: 'findings-block'}, count, el('div', {class: 'wrap findings'}, t));
}

// Older checks lie to the left, so reaching that edge asks for the next page.
// The scale follows the checks in view, so a scroll redraws the graph, once per frame.
let redraw = 0;
points.addEventListener('scroll', () => {
  updateArrows();
  if (!redraw) redraw = requestAnimationFrame(() => { redraw = 0; drawGraph(); });
  if (points.scrollLeft <= 24) loadPage();
});

const step = () => Math.max(points.clientWidth - 80, 120);
older.addEventListener('click', () => {
  if (points.scrollLeft <= 24) loadPage();
  points.scrollBy({left: -step(), behavior: 'smooth'});
});
newer.addEventListener('click', () => {
  points.scrollBy({left: step(), behavior: 'smooth'});
});

// The toggle shows or hides the timeline and its graph.  Shown again, the timeline brings
// the selected point into view and redraws the graph, whose sizes are none while hidden.
const timeline = document.getElementById('timeline');
const toggle = document.getElementById('timeline-toggle');
function hideTimeline(hidden) {
  timeline.hidden = hidden;
  toggle.setAttribute('aria-expanded', String(!hidden));
}
// The browser keeps the hidden state across reloads, for every branch.
try { hideTimeline(localStorage.getItem('timeline-hidden') !== null); } catch {}
toggle.addEventListener('click', () => {
  hideTimeline(!timeline.hidden);
  try {
    if (timeline.hidden) localStorage.setItem('timeline-hidden', '');
    else localStorage.removeItem('timeline-hidden');
  } catch {}
  hideTip();
  if (timeline.hidden) return;
  points.querySelector('button.on')?.scrollIntoView({block: 'nearest', inline: 'nearest'});
  updateArrows();
  drawGraph();
});

// n selects the next check, the newer one to the right; p the previous, older one, which
// at the left end of what is loaded asks for the next page first.
document.addEventListener('keydown', async (e) => {
  if (e.key !== 'n' && e.key !== 'p') return;
  if (e.ctrlKey || e.metaKey || e.altKey || e.target.closest('input, select, textarea')) return;
  const index = () => [...points.querySelectorAll('button')]
    .findIndex((b) => Number(b.dataset.id) === Number(selected));
  if (e.key === 'p' && index() === 0 && nextBefore !== null) await loadPage();
  const buttons = points.querySelectorAll('button');
  const i = index();
  if (i < 0) return;
  const target = buttons[e.key === 'n' ? i + 1 : i - 1];
  if (target) select(target.dataset.id);
});

// An arrow is spent when that end of the history is on screen.
function updateArrows() {
  const atOldest = points.scrollLeft <= 1 && nextBefore === null;
  const atNewest = points.scrollLeft + points.clientWidth >= points.scrollWidth - 1;
  older.disabled = atOldest;
  newer.disabled = atNewest;
}

loadPage();
