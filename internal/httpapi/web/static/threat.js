// Notes and following go through the API, and the page is loaded again.
(() => {
  const send = async (url, method, body) => {
    const r = await fetch(url, {method, credentials: "same-origin",
      headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
    if (!r.ok) {
      const answer = await r.json().catch(() => ({}));
      notice(answer.error || `failed: ${r.status}`);
      return false;
    }
    return true;
  };
  const form = document.getElementById("note-form");
  // A note goes in a project the threat concerns where the reader may write notes, chosen
  // only when there is a choice.
  (async () => {
    const concerned = new Set(form.dataset.projects.split(" ").filter(Boolean));
    const projects = (await projectsWith("notes")).filter((p) => concerned.has(p.slug));
    const select = form.querySelector("select[name=project]");
    select.replaceChildren(...projects.map((p) => Object.assign(document.createElement("option"), {value: p.slug, textContent: p.slug})));
    form.querySelector(".project-field").hidden = projects.length < 2;
  })();
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const data = new FormData(form);
    const body = data.get("body").trim(), project = data.get("project") || "";
    if (body && await send(`/v1/threats/${encodeURIComponent(form.dataset.threat)}/notes`, "POST", {body, project})) location.reload();
  });
  for (const form of document.querySelectorAll(".alert-form")) {
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const note = new FormData(form).get("note").trim();
      if (await send(`/v1/alerts/${form.dataset.alert}/${e.submitter.value}`, "POST", {note})) location.reload();
    });
  }
  const follow = document.getElementById("follow");
  follow.addEventListener("click", async () => {
    const followed = follow.dataset.followed !== "true";
    if (await send(`/v1/threats/${encodeURIComponent(follow.dataset.threat)}/follow`, "PUT", {followed})) location.reload();
  });
})();
