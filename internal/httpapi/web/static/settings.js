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

  repositories();
  // The repositories added by hand.  One dialog walks through adding one: how it is reached,
  // then, over SSH, the public key to give the host, then the branches to watch, read from the
  // host, which is also what checks that the server reaches it.  The same dialog changes a
  // repository's key or credentials.  A token or a password typed here is sent once and never
  // comes back.
  function repositories() {
    const setter = field("repository-setter");
    if (!setter) return;
    const [title, accessStep, keyStep, branchStep, address, host, otherHost, usernameField, username, secretField,
      secretLabel, secret, nameField, repoName, projectField, project, accessNote, keyWhere, publicKey, fingerprint,
      copy, newKey, forget, hostKeys, branchList, notify, error, cancel, next] = [
      "repository-title", "repository-access", "repository-key", "repository-branches", "repository-address",
      "repository-host", "repository-host-other", "repository-username-field", "repository-username",
      "repository-secret-field", "repository-secret-label", "repository-secret", "repository-name-field",
      "repository-name", "repository-project-field", "repository-project", "repository-access-note",
      "repository-key-where", "repository-public-key", "repository-key-fingerprint", "repository-copy",
      "repository-new-key", "repository-forget", "repository-host-keys", "repository-branch-list",
      "repository-notify", "repository-error", "repository-cancel", "repository-next"].map(field);
    const methods = [...setter.querySelectorAll(".repository-methods button")];
    const where = {
      github: "On GitHub: the repository's Settings, Deploy keys, Add deploy key.  Leave write access off.",
      gitlab: "On GitLab: the project's Settings, Repository, Deploy keys.  Leave write access off.",
      gitea: "On Gitea: the repository's Settings, Deploy keys, Add deploy key.  Leave it read-only.",
      forgejo: "On Forgejo: the repository's Settings, Deploy keys, Add deploy key.  Leave it read-only.",
      "": "On the host: add it to the keys of the account the address names, read-only where the host allows it.",
    };
    // What the dialog is doing: the step shown, and the repository it is about once kept.
    let state = {mode: "add", step: "access", method: "ssh", name: "", watched: [], kept: false};
    let nameTyped = false;

    const say = (err) => { error.textContent = err.message; error.hidden = false; };
    const busy = (text) => { next.disabled = true; next.textContent = text; };
    function show(step) {
      state.step = step;
      accessStep.hidden = step !== "access";
      keyStep.hidden = step !== "key";
      branchStep.hidden = step !== "branches";
      error.hidden = true;
      next.disabled = false;
      next.hidden = false;
      const changing = state.mode === "change";
      next.textContent = step === "access" ? (changing ? "Save" : state.method === "ssh" ? "Make a key" : "Check and add")
        : step === "key" ? (changing ? "Check access" : "The host has it: check access") : "Watch";
      newKey.hidden = forget.hidden = !(changing && step === "key");
    }
    // The fields follow the method: an SSH address and no secret for a key, an HTTPS address
    // and a token or a password otherwise, with the account where the host needs it.
    function follow() {
      const ssh = state.method === "ssh";
      for (const b of methods) b.classList.toggle("on", b.dataset.method === state.method);
      otherHost.disabled = !ssh;
      if (!ssh && host.value === "") host.value = "gitlab";
      address.placeholder = ssh ? "git@git.example.org:group/repository.git" : "https://git.example.org/group/repository.git";
      secretField.hidden = ssh;
      secretLabel.textContent = state.method === "password" ? "Password" : "Token";
      usernameField.hidden = ssh || (state.method === "token" && (host.value === "github" || host.value === "gitlab"));
      accessNote.textContent = ssh ? "The server makes a key pair; the next step shows the public key to give the host."
        : state.method === "token" ? "A token that reads the repository is enough: read_repository on GitLab, Contents read " +
          "on GitHub, read repository on Gitea and Forgejo.  It is checked against the host, then kept encrypted."
          : "Checked against the host, then kept encrypted.  A token is better, where the host gives one.";
      if (state.mode === "add") show("access");
    }
    function open(mode, row) {
      state = {mode, step: "access", method: row ? row.dataset.method : "ssh", name: row ? row.dataset.name : "",
        host: row ? row.dataset.host : "", watched: row && row.dataset.watched ? row.dataset.watched.split("\n") : [],
        kept: Boolean(row)};
      nameTyped = false;
      title.textContent = mode === "add" ? "Add a repository" : mode === "change" ? `Change how ${state.name} is reached`
        : `Branches of ${state.name}`;
      for (const b of methods) b.hidden = mode !== "add";
      address.disabled = repoName.disabled = project.disabled = mode !== "add";
      nameField.hidden = projectField.hidden = mode !== "add";
      address.value = row ? row.closest("tr").querySelector("td.mono").textContent : "";
      host.value = row ? row.dataset.host : "github";
      username.value = row ? row.dataset.username : "";
      secret.value = repoName.value = notify.value = "";
      secret.placeholder = mode === "change" ? "left empty, the one kept stays" : "";
      follow();
      setter.showModal();
      if (mode === "add") {
        show("access");
        address.focus();
      } else if (state.method === "ssh" && (mode === "change" || row.dataset.known !== "true")) {
        key(row.dataset.publicKey, row.dataset.fingerprint);
      } else if (mode === "change") {
        show("access");
      } else {
        connect();
      }
    }
    function key(line, print) {
      keyWhere.textContent = where[host.value] ?? where[""];
      publicKey.value = line;
      fingerprint.textContent = print;
      show("key");
    }
    function branches(answer) {
      hostKeys.textContent = answer.host_keys?.length ? `The host answered with ${answer.host_keys.join(", ")}.` : "";
      const available = answer.available || [];
      branchList.replaceChildren(...available.map((b) => {
        const box = Object.assign(document.createElement("input"), {type: "checkbox", value: b,
          checked: state.watched.includes(b) || (!state.watched.length && b === answer.head),
          disabled: state.watched.includes(b)});
        const label = document.createElement("label");
        label.append(box, b + (state.watched.includes(b) ? " (watched)" : ""));
        const item = document.createElement("li");
        item.append(label);
        return item;
      }));
      if (!available.length) branchList.replaceChildren(Object.assign(document.createElement("li"),
        {className: "muted", textContent: "The repository holds no branch yet."}));
      show("branches");
    }
    function connect() {
      busy("checking access…");
      call("POST", `/v1/settings/repositories/${encodeURIComponent(state.name)}/connect`).then(branches, (err) => {
        show(state.method === "ssh" ? "key" : "access");
        say(err);
      });
    }

    for (const b of methods) {
      b.addEventListener("click", () => { state.method = b.dataset.method; follow(); });
    }
    host.addEventListener("change", () => { if (state.step === "access") follow(); else keyWhere.textContent = where[host.value] ?? where[""]; });
    repoName.addEventListener("input", () => { nameTyped = repoName.value !== ""; });
    // The name follows the address's last part, until one is typed.
    address.addEventListener("input", () => {
      if (nameTyped) return;
      const last = address.value.trim().replace(/\/+$/, "").split(/[/:]/).pop() || "";
      repoName.value = last.replace(/\.git$/, "");
    });
    copy.addEventListener("click", () => {
      navigator.clipboard?.writeText(publicKey.value).then(() => { copy.textContent = "copied"; }, () => publicKey.select());
    });
    newKey.addEventListener("click", () => {
      if (!confirm(`Make a new key for ${state.name}?  The host has to be given the new one, and the old one taken away.`)) return;
      call("PATCH", `/v1/settings/repositories/${encodeURIComponent(state.name)}`, {new_key: true})
        .then((a) => key(a.public_key, a.key_fingerprint), say);
    });
    forget.addEventListener("click", () => {
      if (!confirm(`Forget the keys of ${state.name}'s host?  Whatever key it answers with next is trusted.`)) return;
      call("PATCH", `/v1/settings/repositories/${encodeURIComponent(state.name)}`, {forget_host_keys: true}).then(done, say);
    });
    cancel.addEventListener("click", () => {
      setter.close();
      // A repository kept on the way shows in the list, branches or not.
      if (state.kept && state.mode === "add") done();
    });
    next.addEventListener("click", () => {
      if (state.step === "access" && state.mode === "add") {
        busy(state.method === "ssh" ? "making a key…" : "checking access…");
        call("POST", "/v1/settings/repositories", {address: address.value.trim(), method: state.method, host: host.value,
          username: username.value.trim(), secret: secret.value, name: repoName.value.trim(), project: project.value})
          .then((a) => {
            state.name = a.repository;
            state.kept = true;
            if (state.method === "ssh") key(a.public_key, a.key_fingerprint);
            else branches(a);
          }, (err) => { show("access"); say(err); });
      } else if (state.step === "access") {
        const body = {host: host.value};
        if (!usernameField.hidden) body.username = username.value.trim();
        if (secret.value !== "") body.secret = secret.value;
        busy("checking access…");
        call("PATCH", `/v1/settings/repositories/${encodeURIComponent(state.name)}`, body)
          .then(done, (err) => { show("access"); say(err); });
      } else if (state.step === "key") {
        // A host changed on the way is kept first: it decides the links, not the access.
        if (state.mode === "change" && host.value !== state.host) {
          call("PATCH", `/v1/settings/repositories/${encodeURIComponent(state.name)}`, {host: host.value})
            .then(() => { state.host = host.value; connect(); }, say);
        } else {
          connect();
        }
      } else {
        const chosen = [...branchList.querySelectorAll("input:checked:not(:disabled)")].map((b) => b.value);
        if (!chosen.length) {
          if (state.mode === "add") done(); else setter.close();
          return;
        }
        busy("adding…");
        call("POST", "/v1/branches", {repository: state.name, branches: chosen,
          notify: notify.value.split(",").map((a) => a.trim()).filter(Boolean)}).then(done, (err) => { show("branches"); say(err); });
      }
    });
    field("add-repository")?.addEventListener("click", () => open("add", null));
    for (const row of document.querySelectorAll("tr.manual-repository")) {
      row.querySelector(".watch-repository").addEventListener("click", () => open("watch", row));
      row.querySelector(".change-repository").addEventListener("click", () => open("change", row));
      row.querySelector(".remove-repository").addEventListener("click", () => {
        if (confirm(`Remove ${row.dataset.name}?  Its branches go with their history, and the server forgets its key or credentials.`)) {
          call("DELETE", `/v1/settings/repositories/${encodeURIComponent(row.dataset.name)}`).then(done, fail);
        }
      });
    }
  }
})();
