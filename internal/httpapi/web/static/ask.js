// Ask as a conversation: the history of the reader's conversations, the questions and the
// answers of the one open, and the evidence a citation chooses beside its answer.  What the
// model wrote is read as plain text with a little Markdown, built into the page node by
// node: nothing of it is read as HTML.
(() => {
  const $ = (id) => document.getElementById(id);
  const form = $("ask-form"), question = $("ask-question"), threat = $("ask-threat");
  const thread = $("ask-thread"), state = $("ask-state"), list = $("ask-list");
  const card = $("ask-card");
  const add = (parent, tag, content, cls) => {
    const n = document.createElement(tag);
    if (content !== undefined) n.textContent = content;
    if (cls) n.className = cls;
    parent.append(n);
    return n;
  };
  let conversation = Number(new URLSearchParams(location.search).get("c")) || 0;
  let kept = true;

  async function call(method, path, body) {
    const r = await fetch(path, {method, credentials: "same-origin",
      headers: body ? {"Content-Type": "application/json"} : {}, body: body ? JSON.stringify(body) : undefined});
    const answer = r.status === 204 ? {} : await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(answer.error || `${method} failed: ${r.status}`);
    return answer;
  }

  // The answer's text, a line at a time: a list item, a table row, a heading or a paragraph.
  // Inline, a citation is a chip, **bold** strong and `code` code.
  function inline(parent, text, cited) {
    for (const part of text.split(/(\[E\d+\]|\*\*[^*\n]+\*\*|`[^`\n]+`)/)) {
      if (!part) continue;
      const c = part.match(/^\[(E\d+)\]$/);
      if (c) {
        const b = add(parent, "button", c[1], "cite");
        b.type = "button";
        b.dataset.ref = c[1];
        b.setAttribute("aria-label", `show evidence ${c[1]}`);
        cited.add(c[1]);
      } else if (/^\*\*.+\*\*$/.test(part)) add(parent, "strong", part.slice(2, -2));
      else if (/^`.+`$/.test(part)) add(parent, "code", part.slice(1, -1));
      else parent.append(part);
    }
  }
  function markdown(parent, text) {
    const cited = new Set();
    let listEl = null, table = null;
    for (const raw of text.split("\n")) {
      const line = raw.trim();
      const item = line.match(/^(?:[-*•]|\d+[.)])\s+(.*)$/);
      const row = /^\|.*\|$/.test(line) ? line.slice(1, -1).split("|").map((s) => s.trim()) : null;
      if (!item) listEl = null;
      if (!row) table = null;
      if (!line) continue;
      if (item) {
        listEl = listEl || add(parent, /^\d/.test(line) ? "ol" : "ul");
        inline(add(listEl, "li"), item[1], cited);
      } else if (row) {
        if (row.every((cell) => /^:?-{2,}:?$/.test(cell))) continue;
        const head = !table;
        table = table || add(add(parent, "div", undefined, "ask-table"), "table");
        const tr = add(table, "tr");
        for (const cell of row) inline(add(tr, head ? "th" : "td"), cell, cited);
      } else {
        const heading = line.match(/^#{1,4}\s+(.*)$/);
        inline(add(parent, "p", undefined, heading ? "ask-heading" : undefined), heading ? heading[1] : line, cited);
      }
    }
    return cited;
  }

  // An answer: its text, what it leaves open and cites nothing for, its evidence folded by
  // kind, and how it was found.
  function answer(turn, a) {
    const box = add(turn, "article", undefined, "ask-answer");
    const items = a.context?.items || [];
    box.evidence = new Map(items.map((it) => [it.ref, it]));
    const text = a.answer || (items.length ? "No model answered: the evidence found is under this line."
      : "No model was asked: nothing the server holds bears on the question.");
    const body = add(box, "div", undefined, "ask-text");
    markdown(body, text);
    if (a.answer && !(a.citations || []).length) add(box, "p", "cites no evidence", "ungrounded");
    else for (const s of a.ungrounded || []) add(box, "p", `cites no evidence: ${s.length > 160 ? s.slice(0, 157) + "…" : s}`, "ungrounded");
    if ((a.rejected_citations || []).length) add(box, "p", "cites what is no evidence: " + a.rejected_citations.join(", "), "ungrounded");
    if (a.missing) {
      const open = add(box, "details", undefined, "ask-open");
      add(open, "summary", "What the evidence leaves open");
      add(open, "p", a.missing);
    }
    const meta = add(box, "div", undefined, "ask-meta");
    if (items.length) {
      const fold = add(meta, "details", undefined, "ask-evidence");
      add(fold, "summary", `evidence · ${items.length}`);
      const kinds = new Map();
      for (const it of items) kinds.set(it.kind, [...(kinds.get(it.kind) || []), it]);
      for (const [kind, its] of kinds) {
        const group = add(fold, "div", undefined, "ask-evidence-group");
        add(group, "h4", `${its.length} ${kind}${its.length > 1 ? "s" : ""}`);
        for (const it of its) {
          const row = add(group, "button", undefined, "ask-evidence-item");
          row.type = "button";
          row.dataset.ref = it.ref;
          add(row, "span", it.ref, (a.citations || []).includes(it.ref) ? "cite cited" : "cite");
          add(row, "span", it.text, "evidence-text");
        }
      }
    }
    add(meta, "span", [`cites ${(a.citations || []).length} of ${items.length}`,
      a.usage?.input_tokens ? `${a.usage.input_tokens} tokens read` : ""].filter(Boolean).join(" · "), "muted");
    const how = add(meta, "details", undefined, "ask-how");
    add(how, "summary", "how it was found");
    const ex = a.explanation || {};
    add(how, "pre", [`query ${a.query_id}, policy ${a.context?.policy}, prompt ${a.prompt || "—"}`,
      "methods: " + (ex.methods || []).join(", "), ...(ex.queries || []), ...(ex.graph || []),
      "selected:", ...(ex.selected || []).map((s) => "  " + s), "excluded:", ...(ex.excluded || []).map((s) => "  " + s),
      "missing:", ...(ex.missing || []).map((s) => "  " + s),
      "uncertainties:", ...(a.context?.uncertainties || []).map((s) => "  " + s)].join("\n"));
    if (a.model) $("ask-model").textContent = `answered by ${a.model}`;
    return box;
  }

  function turn(t) {
    const box = add(thread, "div", undefined, "ask-turn");
    add(box, "p", t.question, "ask-q");
    if (t.hidden) add(box, "p", `This answer is hidden: ${t.hidden}.`, "muted ask-hidden");
    else if (t.answer) answer(box, t.answer);
    return box;
  }

  // Choosing a citation shows its evidence beside the answer, and lights every citation of
  // it there; on a phone the evidence rises as a sheet.
  function show(box, ref, from) {
    const it = box.evidence?.get(ref);
    if (!it) return;
    for (const c of thread.querySelectorAll(".cite.lit")) c.classList.remove("lit");
    for (const c of box.querySelectorAll(`.cite[data-ref="${ref}"]`)) c.classList.add("lit");
    $("ask-card-ref").textContent = it.ref;
    $("ask-card-kind").textContent = [it.kind, it.authority, it.quality].filter(Boolean).join(", ");
    const link = $("ask-card-source"), name = $("ask-card-name");
    const linked = it.url && /^https?:\/\//.test(it.url);
    link.hidden = !linked;
    name.hidden = Boolean(linked);
    if (linked) { link.href = it.url; link.textContent = it.source; } else name.textContent = it.source;
    $("ask-card-text").textContent = it.text;
    card.hidden = false;
    const top = from.getBoundingClientRect().top - thread.getBoundingClientRect().top;
    card.style.setProperty("--card-top", `${Math.max(0, Math.round(top))}px`);
  }
  thread.addEventListener("click", (e) => {
    const chosen = e.target.closest(".cite[data-ref], .ask-evidence-item");
    if (chosen) show(chosen.closest(".ask-answer"), chosen.dataset.ref, chosen);
  });
  $("ask-card-close").addEventListener("click", () => {
    card.hidden = true;
    for (const c of thread.querySelectorAll(".cite.lit")) c.classList.remove("lit");
  });

  async function history() {
    try {
      const h = await call("GET", "/v1/conversations");
      kept = h.kept;
      $("ask-history").hidden = !kept;
      $("ask-history-open").hidden = !kept;
      list.replaceChildren();
      for (const c of h.conversations) {
        const li = add(list, "li", undefined, c.id === conversation ? "on" : undefined);
        const open = add(li, "a", undefined, "ask-list-open");
        open.href = `/ask?c=${c.id}`;
        add(open, "span", c.title);
        add(open, "span", `${c.turns} question${c.turns === 1 ? "" : "s"}`, "muted");
        const del = add(li, "button", "✕", "ask-list-delete");
        del.type = "button";
        del.setAttribute("aria-label", `delete ${c.title}`);
        del.addEventListener("click", async () => {
          if (!confirm(`Delete the conversation "${c.title}"?`)) return;
          try {
            await call("DELETE", `/v1/conversations/${c.id}`);
            if (c.id === conversation) location.assign("/ask");
            else history();
          } catch (err) { notice(err.message); }
        });
      }
    } catch (err) { notice(err.message); }
  }

  async function open(id) {
    try {
      const c = await call("GET", `/v1/conversations/${id}`);
      $("ask-intro").hidden = true;
      $("ask-title").textContent = c.conversation.title;
      for (const t of c.turns) turn(t);
    } catch (err) {
      conversation = 0;
      remember(null);
      notice(err.message);
    }
  }
  const remember = (id) => window.history.replaceState(null, "", id ? `/ask?c=${id}` : "/ask");

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const q = question.value.trim();
    if (!q) return;
    $("ask-send").disabled = true;
    $("ask-intro").hidden = true;
    const box = add(thread, "div", undefined, "ask-turn");
    add(box, "p", q, "ask-q");
    const waiting = add(box, "p", "finding the evidence and asking the model…", "muted ask-waiting");
    box.scrollIntoView({block: "end", behavior: "smooth"});
    state.textContent = "";
    try {
      const a = await call("POST", "/v1/ask", {question: q, threat: threat.value.trim(), conversation});
      waiting.remove();
      answer(box, a);
      question.value = "";
      if (a.conversation && a.conversation !== conversation) {
        if (!conversation) $("ask-title").textContent = q;
        conversation = a.conversation;
        remember(conversation);
      }
      if (kept) history();
    } catch (err) {
      waiting.textContent = err.message;
      waiting.className = "failed";
    } finally {
      $("ask-send").disabled = false;
    }
  });
  question.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
      e.preventDefault();
      form.requestSubmit();
    }
  });
  $("ask-new").addEventListener("click", () => location.assign("/ask" + (threat.value.trim() ? "?threat=" + encodeURIComponent(threat.value.trim()) : "")));
  const fold = (shown) => {
    document.querySelector(".ask-page").classList.toggle("history-open", shown);
    $("ask-history-open").setAttribute("aria-expanded", String(shown));
  };
  $("ask-history-open").addEventListener("click", () => fold(true));
  $("ask-history-close").addEventListener("click", () => fold(false));

  history();
  if (conversation) open(conversation);
})();
