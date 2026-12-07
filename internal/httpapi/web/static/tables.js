// Every data table of every page sorts by its columns and filters by them, the same way: a
// button beside each heading sorts, and a row under the headings filters, a menu for a
// column of a few values and a field for the others.  A table a script fills, or fills
// again, is followed: its menus take the values it holds and the filters apply to the rows
// that come.  A row hidden by the page's own controls stays its page's: these hide with a
// class of their own, so that a row shows when neither hides it, and they sort only when
// asked, leaving the order a page gives its rows on its own.
//
// A table is left as it is when it has no heading row, holds controls rather than data
// (data-plain), or lies within another table.  A row with a cell spanning columns follows
// the row above it, as a detail unfolded under it does; alone, it is a message, no row.
(() => {
  const LEVELS = ["critical", "high", "medium", "low", "unknown"];
  // The fewest rows a table filters from: one is no choice.
  const FEW = 2;
  // A column of at most this many values, each short, filters from a menu.
  const MENU = 8;
  const collator = new Intl.Collator(undefined, {numeric: true, sensitivity: "base"});

  const make = (tag, attrs = {}, text) => {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    if (text !== undefined) n.textContent = text;
    return n;
  };
  const textOf = (cell) => (cell ? cell.textContent.replace(/\s+/g, " ").trim() : "");

  // keyOf is what a cell sorts by: the time it names, a value its page gave it, a number, a
  // severity, or its text.
  function keyOf(cell) {
    if (!cell) return "";
    if (cell.dataset.sort !== undefined) return cell.dataset.sort;
    const time = cell.querySelector("time[datetime]");
    if (time) return time.getAttribute("datetime");
    return textOf(cell);
  }
  function compare(a, b) {
    const level = (s) => LEVELS.findIndex((l) => s.toLowerCase().startsWith(l));
    const la = level(a), lb = level(b);
    if (la >= 0 && lb >= 0) return la - lb;
    const na = Number(a.replace(/[%,\s]/g, "")), nb = Number(b.replace(/[%,\s]/g, ""));
    if (a !== "" && b !== "" && !Number.isNaN(na) && !Number.isNaN(nb)) return na - nb;
    // An empty cell, or a dash standing for one, sorts last whichever way.
    const blank = (s) => s === "" || s === "—";
    if (blank(a) !== blank(b)) return blank(a) ? 1 : -1;
    return collator.compare(a, b);
  }

  function tools(table) {
    if (table.dataset.tools || table.hasAttribute("data-plain") || table.parentElement.closest("table")) return;
    const head = table.tHead, body = table.tBodies[0];
    if (!head || !body || head.rows.length !== 1) return;
    table.dataset.tools = "on";
    const headings = [...head.rows[0].cells];
    const columns = headings.map((th, i) => ({i, th, title: textOf(th),
      usable: textOf(th) !== "" && !th.classList.contains("action") && !th.classList.contains("fold-cell")}));
    const filters = new Map();
    let sorting = null;

    // A sort button beside each heading, its order said by aria-sort.
    for (const col of columns.filter((c) => c.usable)) {
      const b = make("button", {type: "button", class: "column-sort", "aria-label": `sort by ${col.title.toLowerCase()}`});
      b.addEventListener("click", () => {
        sorting = {i: col.i, down: sorting && sorting.i === col.i ? !sorting.down : false};
        sort();
      });
      col.th.append(b);
    }
    const row = make("tr", {class: "column-filters"});
    for (const col of columns) {
      const td = make("td");
      if (col.th.colSpan > 1) td.colSpan = col.th.colSpan;
      col.cell = td;
      row.append(td);
    }
    head.append(row);
    // How many rows the filters show, and the way back to all of them.
    const count = make("div", {class: "table-count", hidden: ""});
    const shown = make("span", {class: "muted"});
    // Not a .trigger, though it looks one: the dashboard asks for a check of any it holds.
    const clear = make("button", {type: "button", class: "table-clear"}, "clear the filters");
    clear.addEventListener("click", () => {
      filters.clear();
      for (const control of row.querySelectorAll("input, select")) control.value = "";
      filter();
    });
    count.append(shown, clear);
    (table.closest(".wrap") ?? table).before(count);

    // The rows, each with the rows that follow it; a message spanning the table is none.
    function groups() {
      const out = [];
      for (const tr of body.rows) {
        const spans = [...tr.cells].some((c) => (c.colSpan || 1) > 1);
        if (spans && out.length) out.at(-1).push(tr);
        else if (!spans) out.push([tr]);
      }
      return out;
    }

    // The controls follow what the table holds: a menu for a column of few short values, a
    // field otherwise, and none while it has too few rows to filter.
    function controls(rows) {
      row.hidden = rows.length < FEW && filters.size === 0;
      for (const col of columns.filter((c) => c.usable)) {
        const values = [...new Set(rows.map((g) => textOf(g[0].cells[col.i])).filter(Boolean))];
        const menu = values.length > 1 && values.length <= MENU && values.every((v) => v.length <= 32);
        const want = filters.get(col.i) ?? "";
        const label = `filter by ${col.title.toLowerCase()}`;
        let control = col.cell.firstElementChild;
        if (menu) {
          values.sort(compare);
          if (want && !values.includes(want)) values.push(want);
          const same = control?.tagName === "SELECT" &&
            [...control.options].slice(1).map((o) => o.value).join("\n") === values.join("\n");
          if (!same) {
            control = make("select", {"aria-label": label});
            control.append(make("option", {value: ""}, "any"), ...values.map((v) => make("option", {value: v}, v)));
            control.addEventListener("change", () => set(col.i, control.value));
            col.cell.replaceChildren(control);
          }
        } else if (control?.tagName !== "INPUT") {
          control = make("input", {type: "search", "aria-label": label, placeholder: "any", autocomplete: "off", spellcheck: "false"});
          control.addEventListener("input", () => set(col.i, control.value));
          col.cell.replaceChildren(control);
        }
        control.value = want;
      }
    }
    function set(i, value) {
      if (value.trim()) filters.set(i, value); else filters.delete(i);
      filter();
    }

    let quiet = false;
    function filter() {
      const rows = groups();
      let n = 0;
      for (const g of rows) {
        const match = [...filters].every(([i, want]) => {
          const cell = textOf(g[0].cells[i]);
          const control = columns[i].cell.firstElementChild;
          return control?.tagName === "SELECT" ? cell === want : cell.toLowerCase().includes(want.trim().toLowerCase());
        });
        for (const tr of g) tr.classList.toggle("filtered-out", !match);
        if (match) n++;
      }
      count.hidden = filters.size === 0;
      shown.textContent = `${n} of ${rows.length} rows`;
    }
    function sort() {
      const rows = groups();
      const key = (g) => keyOf(g[0].cells[sorting.i]);
      rows.sort((a, b) => (sorting.down ? -1 : 1) * compare(key(a), key(b)));
      quiet = true;
      for (const g of rows) body.append(...g);
      quiet = false;
      for (const col of columns) {
        if (col.usable) col.th.setAttribute("aria-sort", sorting.i === col.i ? (sorting.down ? "descending" : "ascending") : "none");
      }
    }
    function refresh() {
      controls(groups());
      filter();
    }
    // A page that fills its table again brings rows the filters have not seen.
    let pending = 0;
    new MutationObserver(() => {
      if (quiet || pending) return;
      pending = requestAnimationFrame(() => { pending = 0; refresh(); });
    }).observe(body, {childList: true, subtree: true, characterData: true});
    refresh();
  }

  for (const table of document.querySelectorAll("table.grid")) tools(table);
  // A table a script builds after the page has loaded takes the same tools.
  new MutationObserver((changes) => {
    for (const change of changes) {
      for (const node of change.addedNodes) {
        if (node.nodeType !== Node.ELEMENT_NODE) continue;
        if (node.matches("table.grid")) tools(node);
        for (const table of node.querySelectorAll("table.grid")) tools(table);
      }
    }
  }).observe(document.body, {childList: true, subtree: true});
})();
