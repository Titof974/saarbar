// What every page shares.  It is deferred from the head, so it runs first of the deferred
// scripts: the names below are there for each page's own file, and the page is parsed by then.

// The zone dates are shown in: the reader's choice, else the configured one.  The choice
// is the browser's alone, kept where the theme is kept and never sent to the server.
const CONFIGURED_ZONE = document.getElementById("timezone").dataset.configuredZone;
let zone = CONFIGURED_ZONE;
try { zone = localStorage.getItem("timezone") || CONFIGURED_ZONE; } catch {}

// A date is stored and served in UTC and shown in the chosen zone.  The parts are
// assembled rather than left to a locale, so the shape does not depend on the browser's
// own: the year first, and the hours counted to twenty-three.
function showDate(iso, short) {
  const at = new Date(iso);
  if (isNaN(at)) return iso;
  let parts;
  try {
    parts = new Intl.DateTimeFormat("en-GB", {timeZone: zone, hourCycle: "h23",
      year: "numeric", month: "2-digit", day: "2-digit",
      hour: "2-digit", minute: "2-digit", second: "2-digit"}).formatToParts(at);
  } catch {
    return iso; // a zone this browser does not know leaves the date as it was served
  }
  const p = Object.fromEntries(parts.map((x) => [x.type, x.value]));
  return short ? `${p.month}-${p.day} ${p.hour}:${p.minute}`
    : `${p.year}-${p.month}-${p.day} ${p.hour}:${p.minute}:${p.second}`;
}

// Every date the server rendered carries the value it was served, so it is shown again
// whenever the rows are replaced.
function paintDates(root) {
  for (const t of (root ?? document).querySelectorAll("time[datetime]")) {
    t.textContent = showDate(t.getAttribute("datetime"));
  }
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
paintBars();

// A project's picture lies over its letter, so one that fails to load only has to go.  An
// attribute could not say so, the policy refusing it, and an error event does not bubble, so one
// listener catches them on the way down, for the pictures a redraw brings too.  This script runs
// after the page is parsed, and the sweep is for those that had failed by then.
document.addEventListener("error", (e) => {
  if (e.target.matches?.(".swatch img")) e.target.remove();
}, true);
for (const img of document.querySelectorAll(".swatch img")) {
  if (img.complete && !img.naturalWidth) img.remove();
}

// Who is reading, and the projects they see with their role in each, which the pages read
// to offer only what the reader may do.  Null when the server cannot say.
const whoami = (async () => {
  try {
    const r = await fetch("/v1/me", {credentials: "same-origin"});
    return r.ok ? await r.json() : null;
  } catch { return null; }
})();
// The projects where the reader holds a permission, every one for an admin.
async function projectsWith(permission) {
  const me = await whoami;
  if (!me) return [];
  return me.projects.filter((p) => me.admin || p.permissions.includes(permission));
}

// The theme is the reader's choice, stored in the browser.  "system" removes the choice,
// and the browser's preference then selects light or dark, also when it changes while the
// page is open.
(() => {
  const select = document.getElementById("theme");
  const root = document.documentElement;
  const preferred = matchMedia("(prefers-color-scheme: dark)");
  select.value = storedTheme || "";
  select.addEventListener("change", () => {
    storedTheme = select.value;
    try {
      if (storedTheme) localStorage.setItem("theme", storedTheme);
      else localStorage.removeItem("theme");
    } catch {}
    root.dataset.theme = storedTheme || (preferred.matches ? "dark" : "light");
  });
  preferred.addEventListener("change", (e) => {
    if (!storedTheme) root.dataset.theme = e.matches ? "dark" : "light";
  });
})();

// Under 900px the sidebar is a bar at the top, and its button opens and closes the menu.
(() => {
  const toggle = document.getElementById("sidebar-toggle");
  toggle.addEventListener("click", () => {
    const open = toggle.closest(".sidebar").classList.toggle("open");
    toggle.setAttribute("aria-expanded", open);
  });
})();

// wideSidebar is the width from which the sidebar stands beside the page, and can be
// narrowed; under it, it is a menu that shows its words.
const wideSidebar = matchMedia("(min-width: 901px)");

// nameIcons gives the sidebar's icons the words they stand for, in a tooltip, while the
// sidebar is narrowed to them, and takes the tooltips away when it is widened, where the
// words are beside them.  The finder calls it again once it names its keys, and the projects
// once they are listed.
function nameIcons() {
  const collapsed = document.documentElement.dataset.sidebar === "collapsed" && wideSidebar.matches;
  for (const a of document.querySelectorAll("nav.site a")) {
    const words = a.querySelector("span:last-child")?.textContent || "";
    a.title = collapsed ? words.charAt(0).toUpperCase() + words.slice(1) : "";
  }
  const finder = document.getElementById("finder-open");
  finder.title = collapsed ? "Search, " + document.getElementById("finder-key").textContent : "";
  const projects = document.getElementById("projects-toggle");
  if (projects) projects.title = collapsed ? "Projects" : "";
  const account = document.getElementById("account-open");
  account.title = collapsed ? (account.dataset.who || "Preferences") : (account.dataset.who || "");
}

// Above 900px the sidebar narrows to its icons, for a reader who knows them by sight, and
// widens again, the browser remembering which; theme-init.js narrows it before the page
// paints.
(() => {
  const button = document.getElementById("sidebar-collapse");
  const root = document.documentElement;
  const apply = () => {
    const collapsed = root.dataset.sidebar === "collapsed";
    const words = collapsed ? "Expand the sidebar" : "Collapse the sidebar";
    button.setAttribute("aria-label", words);
    button.setAttribute("aria-expanded", String(!collapsed));
    button.title = collapsed ? words : "";
    nameIcons();
  };
  wideSidebar.addEventListener("change", nameIcons);
  button.addEventListener("click", () => {
    if (root.dataset.sidebar === "collapsed") delete root.dataset.sidebar;
    else root.dataset.sidebar = "collapsed";
    try {
      if (root.dataset.sidebar) localStorage.setItem("sidebar", "collapsed");
      else localStorage.removeItem("sidebar");
    } catch {}
    apply();
  });
  apply();
})();

// The projects the reader sees open from one control below the pages, so that the sidebar
// keeps the same lines however many there are.  Above 900px they lie in a panel beside the
// sidebar, which scrolls on its own; on a phone, where the sidebar is a menu, they unfold in
// it under their heading.  Each opens the repositories of that project alone, as does
// Unassigned for an admin, and is marked while it is the one shown; the list closes with the
// page that manages them, for those who may change something there: an admin, or whoever
// grants roles on a project.  It is open or closed as the reader left it, which the browser
// keeps.  A project's colour is one of the theme's eight, picked by its slug, and its picture,
// when it has one, lies over its letter as on the pages the server draws.
(async () => {
  const me = await whoami;
  if (!me) return;
  const box = document.getElementById("nav-projects");
  const items = document.getElementById("projects-items");
  const scroll = document.getElementById("projects-scroll");
  const panel = document.getElementById("projects-panel");
  const inMenu = document.getElementById("projects-list");
  const toggle = document.getElementById("projects-toggle");
  const manage = document.getElementById("projects-manage");
  const shown = location.pathname === "/dashboard" && new URLSearchParams(location.search).get("project");
  const colour = (slug) => {
    let h = 0x811c9dc5;
    for (const byte of new TextEncoder().encode(slug)) h = Math.imul(h ^ byte, 0x01000193) >>> 0;
    return h % 8;
  };
  const link = (slug, name, swatch, icon) => {
    const a = document.createElement("a");
    a.href = "/dashboard?project=" + encodeURIComponent(slug);
    const mark = document.createElement("span");
    mark.className = "swatch";
    mark.setAttribute("aria-hidden", "true");
    if (swatch === null) mark.classList.add("none");
    else mark.style.setProperty("--swatch", `var(--project-${swatch})`);
    mark.textContent = swatch === null ? "?" : name.slice(0, 1).toUpperCase();
    if (icon) {
      const picture = document.createElement("img");
      picture.alt = "";
      picture.loading = "lazy";
      picture.src = `/v1/projects/${encodeURIComponent(slug)}/icon?v=${encodeURIComponent(icon)}`;
      mark.append(picture);
    }
    const label = document.createElement("span");
    label.textContent = name;
    a.append(mark, label);
    if (slug === shown) {
      a.setAttribute("aria-current", "page");
      document.querySelector('nav.site a[href="/dashboard"]')?.removeAttribute("aria-current");
    }
    scroll.append(a);
  };
  for (const p of me.projects) link(p.slug, p.name, colour(p.slug), p.icon);
  if (me.admin) link("unassigned", "Unassigned", null);
  for (const count of document.querySelectorAll(".projects-count")) count.textContent = me.projects.length || "";
  manage.hidden = !(me.admin || me.projects.some((p) => p.permissions.includes("access")));
  box.hidden = !scroll.querySelector("a") && manage.hidden;
  const holdsCurrent = !!items.querySelector('[aria-current="page"]:not([hidden])');

  // The list goes where the width puts it: the panel, or the menu.
  let open = false;
  try { open = localStorage.getItem("projects") === "open"; } catch {}
  const place = () => {
    const where = wideSidebar.matches ? panel : inMenu;
    if (items.parentElement !== where) where.append(items);
    toggle.setAttribute("aria-controls", where.id);
    panel.hidden = !(open && where === panel);
    inMenu.hidden = !(open && where === inMenu);
    toggle.setAttribute("aria-expanded", String(open));
    // Closed, the control says it holds the page shown.
    toggle.classList.toggle("holds-current", !open && holdsCurrent);
  };
  const set = (on) => {
    open = on;
    try {
      if (open) localStorage.setItem("projects", "open");
      else localStorage.removeItem("projects");
    } catch {}
    place();
  };
  toggle.addEventListener("click", () => set(!open));
  document.getElementById("projects-close").addEventListener("click", () => { set(false); toggle.focus(); });
  wideSidebar.addEventListener("change", place);
  place();
  nameIcons();
})();

// The header's height, for what sticks below it.
(() => {
  const header = document.querySelector("header");
  new ResizeObserver(() => {
    document.documentElement.style.setProperty("--header-height", `${header.offsetHeight}px`);
  }).observe(header);
})();

// A glossary term's meaning shows in a tooltip the page draws, in the theme's colours,
// rather than in the browser's.  The meaning moves from the title, which the browser would
// show, to the accessible description, as the pointer or the focus reaches the term.
(() => {
  const tip = document.createElement("div");
  tip.id = "term-tip";
  tip.hidden = true;
  document.body.append(tip);
  const show = (e) => {
    const a = e.target.closest && e.target.closest("a.term");
    if (!a) return;
    if (a.title) {
      a.dataset.tip = a.title;
      a.setAttribute("aria-description", a.title);
      a.removeAttribute("title");
    }
    if (!a.dataset.tip) return;
    tip.textContent = a.dataset.tip;
    tip.hidden = false;
    const box = a.getBoundingClientRect();
    const left = Math.min(box.left, innerWidth - tip.offsetWidth - 8);
    tip.style.left = `${Math.max(8, left)}px`;
    tip.style.top = `${box.bottom + 6}px`;
  };
  const hide = (e) => {
    if (e.target.closest && e.target.closest("a.term")) tip.hidden = true;
  };
  document.addEventListener("mouseover", show);
  document.addEventListener("focusin", show);
  document.addEventListener("mouseout", hide);
  document.addEventListener("focusout", hide);
  addEventListener("scroll", () => { tip.hidden = true; }, true);
})();

// The choice of which branches are listed navigates as soon as it is made, so the form
// needs no button of its own.
for (const s of document.querySelectorAll(".branch-filter select")) {
  s.addEventListener("change", () => s.form.submit());
}

// The zone stands where the theme does, in the browser and nowhere else.  Choosing one
// loads the page again: every date on it was written in the zone that was chosen before,
// and the check being read is named in the address.
(() => {
  const select = document.getElementById("timezone");
  select.value = zone;
  select.addEventListener("change", () => {
    try { localStorage.setItem("timezone", select.value); } catch {}
    location.reload();
  });
  paintDates();
})();

// At the foot: the login of a signed-in person, who also gets a way out.
// A token holder is nobody in particular, and the button is then the reader's preferences.  Who may use
// the server, the roles and the groups are the admins' page alone.
(async () => {
  const me = await whoami;
  if (!me) return;
  if (!me.admin) {
    for (const href of ["/access", "/settings"]) document.querySelector(`nav.site a[href="${href}"]`)?.remove();
    // A heading left with no page under it goes too.
    for (const h of document.querySelectorAll("nav.site > .nav-heading")) {
      if (h.nextElementSibling?.tagName !== "A") h.remove();
    }
  }
  if (!me.login) return;
  // The button names the reader, by their initial and their login, which the line may cut
  // short, so its tooltip holds it whole, after the name; the menu says it again in full.
  const opener = document.getElementById("account-open");
  const mark = opener.querySelector(".account-mark");
  mark.textContent = (me.name || me.login).charAt(0).toUpperCase();
  mark.classList.add("initial");
  opener.querySelector(".account-name").textContent = me.login;
  opener.dataset.who = me.name ? `${me.name}, ${me.login}` : me.login;
  const box = document.getElementById("account");
  if (me.name) {
    const name = document.createElement("strong");
    name.textContent = me.name;
    box.append(name);
  }
  const login = document.createElement("span");
  login.textContent = me.login;
  box.append(login);
  box.hidden = false;
  if (me.via === "session") {
    const form = document.createElement("form");
    form.method = "post";
    form.action = "/logout";
    form.className = "account-out";
    const out = document.createElement("button");
    out.type = "submit";
    out.textContent = "sign out";
    form.append(out);
    document.getElementById("account-menu").append(form);
  }
  nameIcons();
})();

// The reader's menu, at the foot of the sidebar: who they are, the zone and the theme, and a
// way out.  It opens over the page, just above its button and no narrower than the wide
// sidebar, kept inside the window, and closes on a click elsewhere, on Escape, or when the
// window changes size.
(() => {
  const opener = document.getElementById("account-open");
  const menu = document.getElementById("account-menu");
  menu.addEventListener("beforetoggle", (e) => {
    if (e.newState !== "open") return;
    const r = opener.getBoundingClientRect();
    const width = Math.max(r.width, 240);
    menu.style.setProperty("--menu-width", `${width}px`);
    menu.style.setProperty("--menu-left", `${Math.max(8, Math.min(r.left, innerWidth - width - 8))}px`);
    menu.style.setProperty("--menu-bottom", `${innerHeight - r.top + 6}px`);
  });
  menu.addEventListener("toggle", (e) => opener.setAttribute("aria-expanded", String(e.newState === "open")));
  addEventListener("resize", () => { if (menu.matches(":popover-open")) menu.hidePopover(); });
})();

// The reload notice shows when the server serves another build than the one that served
// the page.  The page asks when it loads, when its tab comes back to the front, and every
// few seconds while the tab is visible.
(() => {
  const button = document.getElementById("reload-notice");
  let build = null;
  async function checkBuild() {
    if (document.hidden && build !== null) return;
    let b;
    try {
      const r = await fetch("/v1/build", {credentials: "same-origin"});
      if (!r.ok) return;
      ({build: b} = await r.json());
    } catch {
      return; // the server is down: the next request reports it
    }
    if (build === null) build = b;
    button.hidden = b === build;
  }
  window.addEventListener("focus", checkBuild);
  document.addEventListener("visibilitychange", checkBuild);
  button.addEventListener("click", () => location.reload());
  checkBuild();
  setInterval(checkBuild, 5000);
})();

// The finder: ⌘K or Ctrl K, or the button in the sidebar, opens a box that lists, as one
// types, the pages, projects, branches, threats and packages whose names hold what is typed.
// The arrows choose among them and Enter opens the one chosen.
(() => {
  const dialog = document.getElementById("finder");
  const input = document.getElementById("finder-q");
  const list = document.getElementById("finder-results");
  const hint = document.getElementById("finder-hint");
  const mac = /Mac|iPhone|iPad/.test(navigator.platform);
  document.getElementById("finder-key").textContent = mac ? "⌘K" : "Ctrl K";
  nameIcons();
  const kinds = {page: "Pages", project: "Projects", branch: "Branches", threat: "Threats", package: "Packages"};
  let timer = null, asked = 0, active = -1;

  const open = () => {
    if (dialog.open) return;
    dialog.showModal();
    input.select();
  };
  document.getElementById("finder-open").addEventListener("click", open);
  document.addEventListener("keydown", (e) => {
    if ((mac ? e.metaKey : e.ctrlKey) && !e.altKey && e.key.toLowerCase() === "k") {
      e.preventDefault();
      open();
    }
  });
  // A click on the backdrop closes it.
  dialog.addEventListener("click", (e) => { if (e.target === dialog) dialog.close(); });

  const links = () => [...list.querySelectorAll("a")];
  const choose = (i) => {
    const all = links();
    if (!all.length) { active = -1; return; }
    active = (i + all.length) % all.length;
    all.forEach((a, j) => a.setAttribute("aria-selected", String(j === active)));
    all[active].scrollIntoView({block: "nearest"});
  };

  async function find(q) {
    const mine = ++asked;
    let answer;
    try {
      const r = await fetch(`/v1/find?q=${encodeURIComponent(q)}`, {credentials: "same-origin"});
      answer = await r.json();
      if (!r.ok) throw new Error(answer.error || r.status);
    } catch (e) {
      if (mine === asked) { list.replaceChildren(); hint.textContent = `Cannot find: ${e.message}`; }
      return;
    }
    if (mine !== asked) return; // a newer question is on its way
    list.replaceChildren();
    let kind = "";
    for (const f of answer.results) {
      if (f.kind !== kind) {
        kind = f.kind;
        const head = document.createElement("li");
        head.className = "finder-kind";
        head.setAttribute("role", "presentation");
        head.textContent = kinds[kind] || kind;
        list.append(head);
      }
      const li = document.createElement("li");
      li.setAttribute("role", "presentation");
      const a = document.createElement("a");
      a.href = f.href;
      a.setAttribute("role", "option");
      const label = document.createElement("span");
      label.className = "finder-label";
      label.textContent = f.label;
      a.append(label);
      if (f.detail) {
        const detail = document.createElement("span");
        detail.className = "finder-detail";
        detail.textContent = f.detail;
        a.append(detail);
      }
      li.append(a);
      list.append(li);
    }
    hint.textContent = answer.results.length ? "↑ ↓ to choose, Enter to open, Esc to close." : `Nothing is named with “${q}”.`;
    choose(0);
  }

  input.addEventListener("input", () => {
    clearTimeout(timer);
    const q = input.value.trim();
    if (q.length < 2) {
      asked++;
      list.replaceChildren();
      hint.textContent = "Two letters or more: a CVE, a repository, a package.  ↑ ↓ to choose, Enter to open, Esc to close.";
      return;
    }
    timer = setTimeout(() => find(q), 180);
  });
  input.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown") { e.preventDefault(); choose(active + 1); }
    else if (e.key === "ArrowUp") { e.preventDefault(); choose(active - 1); }
    else if (e.key === "Enter") {
      const a = links()[active];
      if (a) { e.preventDefault(); location.href = a.href; }
    }
  });
})();

// Both dashboards say the same things here, so the dialog is defined once, beside the
// other controls the two pages share.  The form closes it; so does Escape.
function notice(text) {
  const box = document.getElementById("notice");
  box.querySelector("p").textContent = text;
  box.showModal();
}
