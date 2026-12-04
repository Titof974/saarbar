// The settings page: each change goes through the API, and the page is then loaded again, so
// what it shows is what the server holds.  A key typed here is sent once, over the page's
// own origin, and never comes back.
(() => {
  async function call(method, path, body) {
    const r = await fetch(path, {method, credentials: "same-origin",
      headers: body ? {"Content-Type": "application/json"} : {}, body: body ? JSON.stringify(body) : undefined});
    const answer = r.status === 204 ? {} : await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(answer.error || `${method} failed: ${r.status}`);
    return answer;
  }
  const done = () => location.reload();
  const fail = (err) => notice(err.message);

  // What a provider serves, read once per page: it fills the model menus and answers Test.
  const served = new Map();
  function catalog(id) {
    if (!served.has(id)) served.set(id, call("GET", `/v1/settings/providers/${id}/models`).then((a) => a.models));
    return served.get(id);
  }

  for (const row of document.querySelectorAll("tr.model-task")) {
    const task = row.dataset.task;
    const provider = row.querySelector("select[name=provider]");
    const model = row.querySelector("input[name=model]");
    const list = row.querySelector("datalist");
    const fill = () => {
      list.replaceChildren();
      if (!provider.value) return;
      catalog(provider.value).then((names) => {
        list.replaceChildren(...names.map((n) => Object.assign(document.createElement("option"), {value: n})));
      }).catch(() => {});
    };
    provider.addEventListener("change", () => { model.value = ""; fill(); });
    model.addEventListener("focus", fill, {once: true});
    row.querySelector(".save-task").addEventListener("click", () => {
      if (!provider.value) {
        call("DELETE", `/v1/settings/tasks/${task}`).then(done, fail);
        return;
      }
      const options = {};
      const effort = row.querySelector("select[name=effort]")?.value;
      if (effort) options.effort = effort;
      const context = Number(row.querySelector("input[name=context]")?.value || 0);
      if (context) options.context = context;
      const revision = row.querySelector("input[name=revision]")?.value.trim();
      if (revision) options.revision = revision;
      call("PUT", `/v1/settings/tasks/${task}`, {provider: Number(provider.value), model: model.value.trim(), options})
        .then(done, fail);
    });
  }

  for (const card of document.querySelectorAll("article.provider")) {
    const id = card.dataset.id;
    const said = card.querySelector(".provider-models");
    card.querySelector(".test-provider").addEventListener("click", () => {
      said.classList.remove("failed");
      said.textContent = "asking…";
      served.delete(id);
      catalog(id).then((names) => {
        said.textContent = names.length ? `answered with ${names.length} models: ${names.join(" · ")}`
          : "answered, and serves no model";
      }, (err) => {
        said.classList.add("failed");
        said.textContent = err.message;
      });
    });
    card.querySelector(".edit-provider").addEventListener("click", () => open(card));
    card.querySelector(".remove-provider").addEventListener("click", () => {
      if (confirm(`Remove the provider ${card.dataset.name}?`)) call("DELETE", `/v1/settings/providers/${id}`).then(done, fail);
    });
  }

  // One dialog adds a provider and changes one.  A provider's kind stays what it was made.
  const dialog = document.getElementById("provider-setter");
  const field = (id) => document.getElementById(id);
  const [name, kind, address, key, keyNote, error] =
    ["provider-name", "provider-kind", "provider-url", "provider-key", "provider-key-note", "provider-error"].map(field);
  const keyed = dialog.dataset.encryption === "true";
  let editing = null;
  const note = () => {
    keyNote.textContent = !keyed ? "Without a secret key, only a provider that needs none can be kept."
      : editing ? "Left empty, the key kept stays.  To remove it, type a single space."
        : kind.value === "ollama" ? "Ollama asks for no key."
          : kind.value === "anthropic" ? "Left empty, the server reads ANTHROPIC_API_KEY."
            : "Encrypted on saving, never shown again; most local servers need none.";
  };
  function open(card) {
    editing = card ? card.dataset.id : null;
    field("provider-title").textContent = card ? `Change ${card.dataset.name}` : "Add a provider";
    name.value = card ? card.dataset.name : "";
    kind.value = card ? card.dataset.kind : "ollama";
    kind.disabled = Boolean(card);
    address.value = card ? card.dataset.url : "http://localhost:11434";
    key.value = "";
    error.hidden = true;
    for (const b of dialog.querySelectorAll(".provider-presets button")) b.hidden = Boolean(card);
    note();
    dialog.showModal();
    name.focus();
  }
  for (const preset of dialog.querySelectorAll(".provider-presets button")) {
    preset.addEventListener("click", () => {
      kind.value = preset.dataset.kind;
      address.value = preset.dataset.url;
      name.value = preset.dataset.name;
      for (const b of dialog.querySelectorAll(".provider-presets button")) b.classList.toggle("on", b === preset);
      note();
    });
  }
  kind.addEventListener("change", note);
  field("add-provider").addEventListener("click", () => open(null));
  field("provider-cancel").addEventListener("click", () => dialog.close());
  field("provider-save").addEventListener("click", () => {
    const body = {name: name.value.trim(), kind: kind.value, url: address.value.trim()};
    // A key is sent only when one was typed; a single space asks for the kept one to go.
    if (key.value !== "") body.api_key = key.value.trim();
    const request = editing ? call("PATCH", `/v1/settings/providers/${editing}`, body)
      : call("POST", "/v1/settings/providers", body);
    request.then(done, (err) => {
      error.textContent = err.message;
      error.hidden = false;
    });
  });

  // The article watch: how it reads, and its sources.  A source's name keys its record, so
  // only its address changes.
  const watch = field("article-watch");
  watch?.addEventListener("submit", (e) => {
    e.preventDefault();
    const n = (input) => Number(watch.elements[input].value || 0);
    call("PUT", "/v1/settings/articles", {period: watch.elements.period.value, prefilter: watch.elements.prefilter.checked,
      budget_articles: n("budget_articles"), budget_tokens: n("budget_tokens")}).then(done, fail);
  });
  const adding = field("add-source");
  adding?.addEventListener("submit", (e) => {
    e.preventDefault();
    const button = adding.querySelector("button");
    button.disabled = true;
    button.textContent = "reading the feed…";
    call("POST", "/v1/settings/articles/sources", {name: adding.elements.name.value.trim(), url: adding.elements.url.value.trim()})
      .then(done, (err) => {
        button.disabled = false;
        button.textContent = "add a source";
        fail(err);
      });
  });
  for (const row of document.querySelectorAll("tr.article-source")) {
    const path = `/v1/settings/articles/sources/${encodeURIComponent(row.dataset.name)}`;
    row.querySelector(".pause-source").addEventListener("click", () => {
      call("PATCH", path, {paused: row.dataset.paused !== "true"}).then(done, fail);
    });
    row.querySelector(".remove-source").addEventListener("click", () => {
      if (confirm(`Remove the source ${row.dataset.name}?  The articles read from it, and its record, stay.`)) {
        call("DELETE", path).then(done, fail);
      }
    });
    // Editing puts the address in a field, and save and cancel in place of the buttons.
    const edit = row.querySelector(".edit-source");
    edit.addEventListener("click", () => {
      const cell = row.querySelector(".source-url");
      const actions = row.querySelector("td.action");
      const kept = [...actions.childNodes];
      const input = Object.assign(document.createElement("input"), {type: "url", className: "mono", value: row.dataset.url,
        spellcheck: false, autocomplete: "off"});
      input.setAttribute("aria-label", `the address of ${row.dataset.name}`);
      cell.replaceChildren(input);
      const cancel = Object.assign(document.createElement("button"), {type: "button", className: "trigger", textContent: "cancel"});
      const save = Object.assign(document.createElement("button"), {type: "button", className: "trigger", textContent: "save"});
      actions.replaceChildren(cancel, " ", save);
      input.focus();
      cancel.addEventListener("click", () => {
        cell.replaceChildren(row.dataset.url);
        actions.replaceChildren(...kept);
      });
      const send = () => {
        save.disabled = true;
        save.textContent = "reading the feed…";
        call("PATCH", path, {url: input.value.trim()}).then(done, (err) => {
          save.disabled = false;
          save.textContent = "save";
          fail(err);
        });
      };
      save.addEventListener("click", send);
      input.addEventListener("keydown", (e) => {
        if (e.key === "Enter") send();
        if (e.key === "Escape") cancel.click();
      });
    });
  }
})();
