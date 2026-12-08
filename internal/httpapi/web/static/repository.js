// Choosing a branch loads its dashboard.
document.getElementById("branch").addEventListener("change", (e) => {
  location.href = e.target.value;
});

// The branch's tabs: its findings, which the timeline chooses the check of; its checks,
// one per row, each a way to its findings; its SBOM and VEX, for an SBOM subject; who it
// notifies, each target with a test.  The tab is kept in the address beside the check, and
// the checks and the targets are asked for when their tab is first shown.
(() => {
  const put = textEl;

  // A check's row: when it was asked for and by what, what it found or why it found nothing,
  // the revision and how long it took.  Its number shows its findings.
  async function loadChecks() {
    const rows = document.getElementById("checks-rows");
    let page;
    try {
      page = await get(`${base}/checks?limit=50`);
    } catch (e) {
      rows.replaceChildren(make("tr", {}, make("td", {colspan: 6, class: "failed", text: `Cannot load the checks: ${e.message}`})));
      return;
    }
    if (!page.checks.length) {
      rows.replaceChildren(make("tr", {}, make("td", {colspan: 6, class: "muted", text: "This branch has never been checked."})));
      return;
    }
    rows.replaceChildren(...page.checks.map((c) => {
      const tr = make("tr");
      const id = make("td");
      const open = make("button", {type: "button", class: "link mono", title: "show what it found", text: `#${c.id}`});
      open.addEventListener("click", () => { show("findings"); select(c.id); });
      id.append(open);
      const asked = make("td");
      asked.append(make("time", {datetime: c.queued_at, text: c.queued_at}));
      const found = make("td");
      if (c.status === "failed") found.append(put("span", "failed", "failed"));
      else if (c.status !== "succeeded") found.append(put("span", c.status, "progress"));
      else {
        const n = c.counts || {};
        const levels = ["critical", "high", "medium", "low", "unknown"].filter((l) => n[l]);
        if (!levels.length) found.append(put("span", "nothing found", "muted"));
        for (const l of levels) found.append(put("span", String(n[l]), `sev ${l}`), " ");
      }
      if (c.error) found.title = c.error;
      const took = c.started_at && c.finished_at
        ? `${Math.max(0, Math.round((Date.parse(c.finished_at) - Date.parse(c.started_at)) / 1000))} s` : "—";
      tr.append(id, asked, put("td", c.trigger || "", "muted"), found,
        put("td", c.revision ? c.revision.slice(0, 8) : "—", "mono"), put("td", took, "muted"));
      return tr;
    }));
    paintDates(rows);
  }

  // Who the branch notifies: each target by its medium, with a button that sends it a test.
  async function loadTargets() {
    const state = document.getElementById("targets-state");
    const list = document.getElementById("targets-list");
    let t;
    try {
      t = await apiCall("GET", `${base}/notify`);
    } catch (e) {
      state.className = "failed";
      state.textContent = e.status === 403 || e.status === 404 ? "Your roles do not let you see who this branch notifies." : e.message;
      return;
    }
    const targets = [
      ...(t.notify || []).map((a) => ({medium: "email", name: "E-mail", label: a, test: {medium: "email", address: a}})),
      ...(t.google_chat || []).map((w) => ({medium: "google_chat", name: "Google Chat", label: w.label, test: {medium: "google_chat", id: w.id}})),
      ...(t.webhooks || []).map((w) => ({medium: "webhook", name: "Webhook", label: w.label, test: {medium: "webhook", id: w.id}})),
      ...(t.channels || []).flatMap((c) => c.targets.map((w) => ({medium: c.medium, name: c.name, label: w.label, test: {medium: c.medium, id: w.id}}))),
    ];
    state.textContent = targets.length ? "" : "No one is told of what this branch's checks find.";
    state.hidden = targets.length > 0;
    list.replaceChildren(...targets.map((x) => {
      const li = make("li");
      const button = make("button", {type: "button", class: "btn", text: "send a test"});
      const said = put("span", "", "muted");
      button.addEventListener("click", async () => {
        button.disabled = true;
        said.className = "progress";
        said.textContent = "sending…";
        try {
          await apiCall("POST", `${base}/notify/test`, x.test);
          said.className = "clean-note";
          said.textContent = "sent";
        } catch (e) {
          said.className = "failed";
          said.textContent = String(e.message);
          button.disabled = false;
        }
      });
      li.append(put("span", x.name, "tag-soft"), put("span", x.label, "target-label"), said, button);
      return li;
    }));
  }

  // The tab is kept in the address beside the check, and the checks and the targets are asked
  // for when their tab is first shown.  The timeline's toggle belongs to the findings alone.
  const show = tabs(document.querySelector(".branch-tabs"), {
    fallback: "findings",
    onShow: (name) => {
      if (name === "checks") loadChecks();
      if (name === "notify") loadTargets();
    },
    onChange: (name) => { document.getElementById("timeline-toggle").hidden = name !== "findings"; },
  });
})();

// Replacing the SBOM, or the VEX beside it, checks the subject anew; so does removing the
// VEX.  The page is read again once the answer is in, which is when the check is.  Only an
// SBOM subject has these controls.
(() => {
  const state = document.getElementById("sbom-replace-state");
  if (!state) return;
  const send = async (method, what, body) => {
    state.className = "progress";
    state.textContent = body ? "uploading and checking…" : "removing and checking…";
    try {
      const answer = await fetch(`${base}/${what}`, {method, credentials: "same-origin",
        headers: body ? {"Content-Type": "application/json"} : {}, body});
      const said = await answer.json().catch(() => ({}));
      if (!answer.ok) throw new Error(said.error ?? `The server answered ${answer.status}.`);
      // Without the check the address names, so the page opens on the one just made.
      location.assign(location.pathname + location.search);
    } catch (err) {
      state.className = "failed";
      state.textContent = err.message === "Failed to fetch" ? "Cannot reach the server." : err.message;
    }
  };
  for (const input of document.querySelectorAll("input.upload")) {
    input.addEventListener("change", async () => {
      if (!input.files.length) return;
      await send("PUT", input.dataset.what, input.files[0]);
      input.value = "";
    });
  }
  document.getElementById("vex-remove")?.addEventListener("click", async () => {
    if (await confirmAction({title: "Remove the VEX?", detail: "Its statements stop applying from the check this starts.",
      action: "Remove"})) {
      send("DELETE", "vex");
    }
  });
})();
