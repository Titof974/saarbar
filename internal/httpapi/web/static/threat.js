// Notes, alerts and following go through the API, and the page is loaded again; the button
// that sent a change is grey until then, so that it is not sent twice.
(() => {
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
    if (body) changeThenReload("POST", `/v1/threats/${encodeURIComponent(form.dataset.threat)}/notes`, {body, project}, form);
  });
  for (const form of document.querySelectorAll(".alert-form")) {
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const note = new FormData(form).get("note").trim();
      changeThenReload("POST", `/v1/alerts/${form.dataset.alert}/${e.submitter.value}`, {note}, e.submitter);
    });
  }
  const follow = document.getElementById("follow");
  follow.addEventListener("click", async () => {
    const followed = follow.dataset.followed !== "true";
    changeThenReload("PUT", `/v1/threats/${encodeURIComponent(follow.dataset.threat)}/follow`, {followed}, follow);
  });
})();
