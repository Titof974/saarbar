// Each change is made through the API and the page loaded again, so what it shows is what
// the server holds.
(() => {
  async function call(method, path, body) {
    const r = await fetch(path, {method, credentials: 'same-origin',
      headers: body ? {'Content-Type': 'application/json'} : {}, body: body ? JSON.stringify(body) : undefined});
    if (!r.ok) {
      const answer = await r.json().catch(() => ({}));
      notice(answer.error || `${method} failed: ${r.status}`);
      return false;
    }
    location.reload();
    return true;
  }
  const project = (slug) => `/v1/projects/${encodeURIComponent(slug)}`;
  for (const section of document.querySelectorAll("section.project")) {
    const slug = section.dataset.slug;
    section.querySelector(".add-grant")?.addEventListener("submit", (e) => {
      e.preventDefault();
      const f = e.target, login = f.login.value.trim(), group = f.group ? f.group.value : "";
      if (!login === !group) { notice("Give the role to a login or to a group."); return; }
      call("POST", "/v1/grants", {role: f.role.value, login, group, project: slug});
    });
    for (const b of section.querySelectorAll(".revoke")) {
      b.addEventListener("click", () => {
        if (confirm("Take this role back?")) call("DELETE", `/v1/grants/${b.dataset.grant}`);
      });
    }
    const describe = section.querySelector(".describe-form");
    section.querySelector(".describe")?.addEventListener("click", (e) => {
      e.target.closest("p").hidden = true;
      describe.hidden = false;
      describe.description.focus();
    });
    describe?.querySelector(".cancel").addEventListener("click", () => {
      describe.hidden = true;
      describe.previousElementSibling.hidden = false;
    });
    describe?.addEventListener("submit", (e) => {
      e.preventDefault();
      call("PATCH", project(slug), {description: describe.description.value.trim()});
    });
    section.querySelector(".delete-project")?.addEventListener("click", () => {
      if (confirm(`Delete the project ${slug}, with the roles given on it, its notes and its research?`)) {
        call("DELETE", project(slug));
      }
    });
  }
  for (const s of document.querySelectorAll(".move-repository")) {
    s.addEventListener("change", () => {
      const from = s.dataset.from, to = s.value, repo = encodeURIComponent(s.dataset.repository);
      const where = to || "unassigned";
      if (!confirm(`Put ${s.dataset.repository} and everything found of it in ${where}? Only who sees ${where} will see it.`)) {
        s.value = from;
        return;
      }
      if (to) call("PUT", `${project(to)}/repositories/${repo}`);
      else call("DELETE", `${project(from)}/repositories/${repo}`);
    });
  }
  document.getElementById("add-project")?.addEventListener("submit", (e) => {
    e.preventDefault();
    call("POST", "/v1/projects", {slug: e.target.slug.value.trim(), name: e.target.name.value.trim()});
  });

  // A project's icon, set from one dialog for the page, which is there for those who may.  It
  // stays open on a refusal, with what was entered, since a Gravatar typed by hand is not
  // something to lose to a mistyped letter.
  const dialog = document.getElementById("icon-setter");
  if (!dialog) return;
  const part = (id) => document.getElementById(`icon-${id}`);
  const file = part("file"), address = part("address"), save = part("save"), cancel = part("cancel"),
    remove = part("remove"), failure = part("error");
  const holds = {upload: "A picture you uploaded", gravatar: "A copy from Gravatar"};
  let slug = "", name = "", busy = false;

  const refresh = () => {
    const chosen = file.files.length > 0, typed = address.value.trim() !== "";
    save.disabled = busy || !(chosen || typed);
    part("both").hidden = !(chosen && typed);
  };
  const settle = (reason) => {
    busy = false;
    cancel.disabled = remove.disabled = false;
    save.textContent = "Save";
    failure.textContent = reason;
    failure.hidden = false;
    refresh();
  };
  // A fetch from Gravatar can take the server 10 seconds, which this waits out with time for the
  // answer to come back, so that the dialog cannot stay shut for good.
  async function send(options) {
    busy = true;
    save.disabled = cancel.disabled = remove.disabled = true;
    failure.hidden = true;
    try {
      const r = await fetch(`${project(slug)}/icon`, {credentials: "same-origin", signal: AbortSignal.timeout(15000), ...options});
      if (r.ok) { location.reload(); return; }
      const answer = await r.json().catch(() => ({}));
      settle(answer.error || `The server answered ${r.status}.`);
    } catch {
      settle("The server did not answer: try again.");
    }
  }

  for (const link of document.querySelectorAll(".set-icon")) {
    link.addEventListener("click", () => {
      const section = link.closest("section.project");
      slug = section.dataset.slug;
      name = link.dataset.name;
      part("title").textContent = `The icon of ${name}`;
      // The tile as the card shows it, whose colour the card gives it.
      const mark = section.querySelector(".project-head .swatch").cloneNode(true);
      mark.classList.add([...section.classList].find((c) => /^p\d$/.test(c)));
      part("tile").replaceChildren(mark);
      part("what").textContent = holds[link.dataset.source] ?? "No icon: the letter shows";
      file.value = "";
      address.value = link.dataset.address;
      failure.hidden = true;
      remove.hidden = !link.dataset.icon;
      refresh();
      dialog.showModal();
    });
  }
  file.addEventListener("change", refresh);
  address.addEventListener("input", refresh);
  cancel.addEventListener("click", () => dialog.close());
  // A save under way has no one to report to once the dialog is shut.  Escape reaches the dialog
  // as a key and then as a cancel, and a browser may force the second, so both are held back.
  dialog.addEventListener("keydown", (e) => { if (busy && e.key === "Escape") e.preventDefault(); });
  dialog.addEventListener("cancel", (e) => { if (busy) e.preventDefault(); });
  save.addEventListener("click", () => {
    save.textContent = "saving…";
    // Given as bytes, whatever the file is called: a Content-Type of its own could read as the
    // JSON that names an address.
    if (file.files.length > 0) send({method: "PUT", headers: {"Content-Type": "application/octet-stream"}, body: file.files[0]});
    else send({method: "PUT", headers: {"Content-Type": "application/json"}, body: JSON.stringify({gravatar: address.value.trim()})});
  });
  remove.addEventListener("click", () => {
    if (confirm(`Remove the icon of ${name}?`)) send({method: "DELETE"});
  });
})();
