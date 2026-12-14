// What every page's script does alike, defined once: build an element, ask the API, show that
// a button is at work, ask before an action that cannot be taken back, copy a block of code,
// and switch tabs.  It is
// loaded before layout.js and the page's own script, so each of them may use it.

// make builds an element: its attributes, "class" and "text" among them, then its children,
// strings becoming text.  Text is set as text, never as markup, since much of what a page
// shows is a name somebody else chose.
function make(tag, attrs = {}, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "text") n.textContent = v;
    else if (k === "class") n.className = v;
    else n.setAttribute(k, v === true ? "" : v);
  }
  n.append(...children.filter((c) => c !== undefined && c !== null && c !== false));
  return n;
}

// textEl builds an element holding a text, in a class: the shape most rows of the pages take.
function textEl(tag, text, cls) {
  const n = document.createElement(tag);
  if (text !== undefined && text !== null) n.textContent = text;
  if (cls) n.className = cls;
  return n;
}

// makeSvg builds an element of a drawing, its attributes set as given, and its text.
function makeSvg(tag, attrs = {}, text) {
  const n = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  if (text !== undefined) n.textContent = text;
  return n;
}

// copyable gives a block of code, a .code holding its pre, the button over its corner that
// copies what the pre holds when pressed, whatever it holds by then.
function copyable(block) {
  const button = make("button", {type: "button", class: "btn copy", text: "copy"});
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(block.querySelector("pre").textContent);
      button.textContent = "copied";
    } catch {
      button.textContent = "not copied";
    }
    setTimeout(() => { button.textContent = "copy"; }, 1500);
  });
  block.append(button);
}

// notice says what went wrong, or what the reader should know, in the page's own dialog,
// which every page holds.  OK and Escape close it.
function notice(text) {
  const box = document.getElementById("notice");
  box.querySelector("p").textContent = text;
  box.showModal();
}

// The bars the server sized carry their size as data, a percentage in data-width and a
// segment's share in data-grow, so that a page holds no style attribute for the
// Content-Security-Policy to refuse.  Setting a style property is what the policy allows,
// and like the dates they are painted again whenever the rows are replaced.
function paintBars(root) {
  for (const bar of (root ?? document).querySelectorAll("[data-width]")) {
    bar.style.width = `${bar.dataset.width}%`;
  }
  for (const segment of (root ?? document).querySelectorAll("[data-grow]")) {
    segment.style.flexGrow = segment.dataset.grow;
  }
}

// apiCall asks the API and answers what it said, or throws an Error carrying the reason it
// gave.  Every page words a failure the same way: the API's own words, else the status.
async function apiCall(method, path, body) {
  const options = {method, credentials: "same-origin"};
  if (body !== undefined) {
    options.headers = {"Content-Type": "application/json"};
    options.body = JSON.stringify(body);
  }
  let answer;
  try {
    answer = await fetch(path, options);
  } catch {
    throw new Error("Cannot reach the server.");
  }
  const said = answer.status === 204 ? {} : await answer.json().catch(() => ({}));
  if (!answer.ok) {
    const err = new Error(said.error ?? `The server answered ${answer.status}.`);
    err.status = answer.status;
    err.said = said;
    throw err;
  }
  return said;
}

// changeThenReload sends a change and loads the page again, so that what it shows is what the
// server holds; a refusal is said in the notice, and the page stays as it was.
async function changeThenReload(method, path, body, button) {
  const done = button ? busy(button) : () => {};
  try {
    await apiCall(method, path, body);
  } catch (err) {
    done();
    notice(err.message);
    return false;
  }
  location.reload();
  return true;
}

// busy greys a button while its work runs, and says what it is doing where a label is given.
// It answers the function that gives the button back as it was.  A form's submit button is
// the one meant when a form is given.
function busy(target, label) {
  const button = target instanceof HTMLFormElement
    ? target.querySelector('button[type="submit"], button:not([type])') : target;
  if (!button) return () => {};
  const text = button.textContent;
  button.disabled = true;
  if (label) button.textContent = label;
  return () => {
    button.disabled = false;
    if (label) button.textContent = text;
  };
}

// sortButton is the button beside a table's heading that sorts by its column, the same on
// every table; sortShown marks a heading with the order its column sorts in, or none.
function sortButton(title, onClick) {
  const b = make("button", {type: "button", class: "column-sort", "aria-label": `sort by ${title.toLowerCase()}`},
    make("span", {class: "glyph sort", "aria-hidden": "true"}));
  b.addEventListener("click", onClick);
  return b;
}
// sortBeside puts a sort button after its heading's last word, the two in a span that never
// breaks: a narrow column wraps its heading between words, and never leaves the button alone
// on a line under it.  A heading that ends in a link keeps the whole link beside its button.
function sortBeside(th, button) {
  const last = [...th.childNodes].reverse()
    .find((n) => n.nodeType !== Node.TEXT_NODE || n.textContent.trim());
  const keep = make("span", {class: "sort-keep"});
  if (last?.nodeType === Node.TEXT_NODE) {
    const text = last.textContent.trimEnd();
    const cut = text.lastIndexOf(" ") + 1;
    keep.append(text.slice(cut));
    if (cut) {
      last.textContent = text.slice(0, cut);
    } else {
      // A heading of one word keeps the icon drawn before it on its line as well.
      for (let icon = last.previousSibling; icon && icon.nodeType === Node.ELEMENT_NODE; icon = last.previousSibling) {
        keep.prepend(icon);
      }
      last.remove();
    }
  } else if (last && last.namespaceURI === "http://www.w3.org/1999/xhtml") {
    keep.append(last);
  }
  keep.append(button);
  th.append(keep);
}
function sortShown(th, order) {
  th.setAttribute("aria-sort", order ?? "none");
  const glyph = th.querySelector(".column-sort .glyph");
  if (glyph) glyph.className = `glyph ${order === "ascending" ? "up" : order === "descending" ? "down" : "sort"}`;
}

// tableCount is the line above a table saying how many rows its filters show, with the
// button that clears them.
function tableCount(onClear) {
  const shown = make("span", {class: "muted"});
  const clear = make("button", {type: "button", class: "btn table-clear"}, "clear the filters");
  clear.addEventListener("click", onClear);
  return {line: make("div", {class: "table-count"}, shown, clear), shown, clear};
}

// confirmAction asks before something that cannot be taken back, in the page's own dialog,
// and answers whether the reader went ahead.  The question names what it acts on in bold:
// each {name} in title becomes the name, set as text.  danger colours the button that acts.
function confirmAction({title, detail = "", action = "Delete", danger = true}) {
  const dialog = document.getElementById("confirm");
  const what = document.getElementById("confirm-what");
  const more = document.getElementById("confirm-detail");
  const go = document.getElementById("confirm-go");
  const cancel = document.getElementById("confirm-cancel");
  const parts = Array.isArray(title) ? title : [title];
  what.replaceChildren(...parts.map((p) => (typeof p === "string" ? p : make("strong", {text: p.name}))));
  more.textContent = detail;
  more.hidden = detail === "";
  go.textContent = action;
  go.classList.toggle("danger", danger);
  return new Promise((resolve) => {
    let answer = false;
    const finish = (yes) => { answer = yes; dialog.close(); };
    const onGo = () => finish(true);
    const onCancel = () => finish(false);
    go.addEventListener("click", onGo);
    cancel.addEventListener("click", onCancel);
    dialog.addEventListener("close", () => {
      go.removeEventListener("click", onGo);
      cancel.removeEventListener("click", onCancel);
      resolve(answer);
    }, {once: true});
    dialog.showModal();
    // The safe answer has the focus, so that Enter pressed by habit takes nothing away.
    cancel.focus();
  });
}

// tabs runs a row of tabs that show one panel of the page at a time, as the WAI-ARIA tabs
// pattern has them: a click or Enter chooses a tab, the arrow keys, Home and End move between
// them, and only the chosen tab is in the order Tab follows.  The tab shown is kept in the
// address as #tab=name, beside whatever else the address holds; fallback is shown without
// one.  onShow is told each tab the first time it is shown, onChange every time.
function tabs(list, {fallback, onShow = () => {}, onChange = () => {}}) {
  const all = [...list.querySelectorAll('[role="tab"]')];
  const panels = new Map([...document.querySelectorAll("[data-panel]")].map((p) => [p.dataset.panel, p]));
  const seen = new Set();
  for (const t of all) {
    const panel = panels.get(t.dataset.tab);
    if (!t.id) t.id = `tab-${t.dataset.tab}`;
    if (panel) {
      t.setAttribute("aria-controls", panel.id || (panel.id = `panel-${t.dataset.tab}`));
      panel.setAttribute("aria-labelledby", t.id);
    }
  }
  function show(name, {keep = true, focus = false} = {}) {
    if (!panels.has(name) || !all.some((t) => t.dataset.tab === name)) name = fallback;
    for (const t of all) {
      const on = t.dataset.tab === name;
      t.setAttribute("aria-selected", String(on));
      t.tabIndex = on ? 0 : -1;
      if (on && focus) t.focus();
    }
    for (const [key, panel] of panels) panel.hidden = key !== name;
    onChange(name);
    if (keep) {
      const hash = new URLSearchParams(location.hash.slice(1));
      if (name === fallback) hash.delete("tab"); else hash.set("tab", name);
      history.replaceState(null, "", location.pathname + location.search + (hash.size ? `#${hash}` : ""));
    }
    if (!seen.has(name)) {
      seen.add(name);
      onShow(name);
    }
    return name;
  }
  for (const t of all) t.addEventListener("click", () => show(t.dataset.tab));
  list.addEventListener("keydown", (e) => {
    const at = all.indexOf(document.activeElement);
    if (at < 0) return;
    const to = {ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: all.length - 1}[e.key];
    if (to === undefined) return;
    e.preventDefault();
    show(all[(to + all.length) % all.length].dataset.tab, {focus: true});
  });
  // An address written before the tab was kept as #tab=name named the tab alone.
  const hash = new URLSearchParams(location.hash.slice(1));
  const asked = hash.get("tab") ?? (location.hash.length > 1 && !location.hash.includes("=") ? location.hash.slice(1) : "");
  show(asked || fallback, {keep: asked !== "" && !hash.has("tab")});
  return show;
}

// A region the page fills once its data arrives says it is busy, with aria-busy, until its
// script first fills it, so that a screen reader waits rather than reading "Loading…".
for (const region of document.querySelectorAll('[aria-busy="true"]')) {
  new MutationObserver((_, watch) => {
    region.setAttribute("aria-busy", "false");
    watch.disconnect();
  }).observe(region, {childList: true, subtree: true, characterData: true});
}
