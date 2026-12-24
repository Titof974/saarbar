// The settings page: each change goes through the API, and the page is then loaded again, so
// what it shows is what the server holds.  A key typed here is sent once, over the page's
// own origin, and never comes back.
(() => {
  const call = apiCall;
  const done = () => location.reload();
  const fail = (err) => notice(err.message);
  // A change made from a button greys it while it is under way, and gives it back on a refusal.
  const send = (button, method, path, body) => {
    const back = busy(button);
    return call(method, path, body).then(done, (err) => { back(); fail(err); });
  };

  // The page's parts are tabs, the one shown kept in the address, so that a change, which
  // loads the page again, comes back to it.
  const tabList = document.querySelector(".settings-tabs");
  if (tabList) tabs(tabList, {fallback: tabList.querySelector('[role="tab"]').dataset.tab});

  // What a provider serves, read once per page: it fills the model menus and answers Test.
  const served = new Map();
  function catalog(id) {
    if (!served.has(id)) served.set(id, call("GET", `/v1/settings/providers/${id}/models`).then((a) => a.models));
    return served.get(id);
  }

  // A model's menu fills from what its provider serves.
  const filler = (provider, list) => () => {
    list.replaceChildren();
    if (!provider.value) return;
    catalog(provider.value).then((names) => {
      list.replaceChildren(...names.map((n) => Object.assign(document.createElement("option"), {value: n})));
    }).catch(() => {});
  };
  let lists = 0;

  // A fallback's own options; one left empty is the task's, and is left unsaid.
  const fallbackOptions = (tr) => {
    const options = {};
    const effort = tr.querySelector("select[name=effort]")?.value;
    if (effort) options.effort = effort;
    const context = Number(tr.querySelector("input[name=context]").value || 0);
    if (context) options.context = context;
    const parallel = Number(tr.querySelector("input[name=parallel]").value || 0);
    if (parallel) options.parallel = parallel;
    const keep = tr.querySelector("input[name=keep_alive]");
    if (!keep.closest("label").hidden && keep.value.trim()) options.keep_alive = keep.value.trim();
    return options;
  };

  for (const row of document.querySelectorAll("tr.model-task")) {
    const task = row.dataset.task;
    const provider = row.querySelector("select[name=provider]");
    const model = row.querySelector("input[name=model]");
    const fill = filler(provider, row.querySelector("datalist"));
    // An Ollama is told how long to keep the model loaded once unused.
    const keepAlive = row.querySelector("input[name=keep_alive]");
    const unloads = () => {
      if (keepAlive) keepAlive.closest("label").hidden = !provider.selectedOptions[0]?.hasAttribute("data-unloads");
    };
    unloads();
    provider.addEventListener("change", () => { model.value = ""; fill(); upstreams(true); unloads(); });
    model.addEventListener("focus", fill, {once: true});

    // OpenRouter's upstream providers for the model: those chosen first, in their order,
    // then the others it lists, each to tick.  A server that lists none hides the choice,
    // unless some are chosen, which stay to be unticked.
    const route = row.querySelector("fieldset.upstreams");
    const upstreams = (reset) => {
      if (!route) return;
      const holder = route.querySelector(".upstream-list");
      const chosen = reset ? [] : route.dataset.chosen.split(",").filter(Boolean);
      if (reset) route.dataset.chosen = "";
      const routes = provider.selectedOptions[0]?.hasAttribute("data-routes");
      const name = model.value.trim();
      const show = (listed) => {
        const tags = [...chosen, ...listed.map((u) => u.tag).filter((t) => !chosen.includes(t))];
        const by = new Map(listed.map((u) => [u.tag, u]));
        holder.replaceChildren(...tags.map((tag) => {
          const u = by.get(tag);
          const label = u ? `${u.name}${u.uptime != null ? ` · ${Math.round(u.uptime)}% up` : ""}` : tag;
          return make("label", {class: "check"}, make("input", {type: "checkbox", value: tag, checked: chosen.includes(tag)}), ` ${label}`);
        }));
        route.hidden = tags.length === 0;
      };
      if (!routes || !name) { show([]); return; }
      call("GET", `/v1/settings/providers/${provider.value}/upstreams?model=${encodeURIComponent(name)}`)
        .then((a) => show(a.upstreams), () => show([]));
    };
    model.addEventListener("change", () => { route && (route.dataset.chosen = ""); upstreams(false); });
    upstreams(false);
    // The models the task falls back on, in order, a row each under it.  A row added or
    // removed here is kept only on saving.
    const fallbacks = () => [...document.querySelectorAll(`tr.model-fallback[data-task="${task}"]`)];
    const add = row.querySelector(".add-fallback");
    const limit = () => { if (add) add.disabled = fallbacks().length >= Number(add.dataset.max); };
    const fallback = (tr) => {
      const from = tr.querySelector("select[name=provider]");
      const named = tr.querySelector("input[name=model]");
      const menu = tr.querySelector("datalist");
      menu.id = `models-${task}-fallback-${++lists}`;
      named.setAttribute("list", menu.id);
      const refill = filler(from, menu);
      // A fallback on an Ollama is told how long to keep its model loaded.
      const keep = tr.querySelector("input[name=keep_alive]");
      const unloads = () => { keep.closest("label").hidden = !from.selectedOptions[0]?.hasAttribute("data-unloads"); };
      unloads();
      from.addEventListener("change", () => { named.value = ""; refill(); unloads(); });
      named.addEventListener("focus", refill, {once: true});
      tr.querySelector(".remove-fallback").addEventListener("click", () => { tr.remove(); limit(); add?.focus(); });
    };
    fallbacks().forEach(fallback);
    add?.addEventListener("click", () => {
      const blank = document.querySelector(`template.fallback-row[data-task="${task}"]`).content.firstElementChild.cloneNode(true);
      (fallbacks().at(-1) || row).after(blank);
      fallback(blank);
      limit();
      blank.querySelector("select").focus();
    });
    limit();

    const save = row.querySelector(".save-task");
    save.addEventListener("click", () => {
      if (!provider.value) {
        send(save, "DELETE", `/v1/settings/tasks/${task}`);
        return;
      }
      const options = {};
      const effort = row.querySelector("select[name=effort]")?.value;
      if (effort) options.effort = effort;
      const context = Number(row.querySelector("input[name=context]")?.value || 0);
      if (context) options.context = context;
      const revision = row.querySelector("input[name=revision]")?.value.trim();
      if (revision) options.revision = revision;
      // One call at once is the default, which the options leave unsaid.
      const parallel = Number(row.querySelector("input[name=parallel]")?.value || 0);
      if (parallel > 1) options.parallel = parallel;
      const keep = keepAlive && !keepAlive.closest("label").hidden ? keepAlive.value.trim() : "";
      if (keep) options.keep_alive = keep;
      if (route && !route.hidden) {
        const upstream = [...route.querySelectorAll(".upstream-list input:checked")].map((i) => i.value);
        if (upstream.length) {
          options.upstream = upstream;
          options.upstream_only = route.querySelector("input[name=upstream_only]").checked;
        }
      }
      // A row left without a provider falls back on nothing.
      const chain = fallbacks().map((tr) => ({provider: Number(tr.querySelector("select[name=provider]").value),
        model: tr.querySelector("input[name=model]").value.trim(), options: fallbackOptions(tr)})).filter((f) => f.provider);
      send(save, "PUT", `/v1/settings/tasks/${task}`, {provider: Number(provider.value), model: model.value.trim(), options, fallbacks: chain});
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
    const remove = card.querySelector(".remove-provider");
    remove.addEventListener("click", async () => {
      if (await confirmAction({title: ["Remove the provider ", {name: card.dataset.name}, "?"], action: "Remove"})) {
        send(remove, "DELETE", `/v1/settings/providers/${id}`);
      }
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
  const saveProvider = field("provider-save");
  saveProvider.addEventListener("click", () => {
    const body = {name: name.value.trim(), kind: kind.value, url: address.value.trim()};
    // A key is sent only when one was typed; a single space asks for the kept one to go.
    if (key.value !== "") body.api_key = key.value.trim();
    const request = editing ? call("PATCH", `/v1/settings/providers/${editing}`, body)
      : call("POST", "/v1/settings/providers", body);
    const back = busy(saveProvider, "saving…");
    request.then(done, (err) => {
      back();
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
    send(watch.querySelector("button[type=submit]"), "PUT", "/v1/settings/articles", {period: watch.elements.period.value,
      prefilter: watch.elements.prefilter.checked, budget_articles: n("budget_articles"), budget_tokens: n("budget_tokens"),
      rate_per_minute: n("rate_per_minute")});
  });
  // How the articles are cleaned up, and cleaning them up now, which takes articles away.
  const cleanup = field("article-cleanup");
  cleanup?.addEventListener("submit", (e) => {
    e.preventDefault();
    const n = (input) => Number(cleanup.elements[input].value || 0);
    send(cleanup.querySelector("button[type=submit]"), "PUT", "/v1/settings/articles/cleanup",
      {keep_days: n("keep_days"), keep_articles: n("keep_articles"), keep_mb: n("keep_mb")});
  });
  const cleanNow = field("clean-up-now");
  cleanNow?.addEventListener("click", async () => {
    if (await confirmAction({title: "Clean the articles up now?", action: "Clean up",
      detail: "The articles past the saved bounds are taken away for good."})) {
      send(cleanNow, "POST", "/v1/articles/cleanup");
    }
  });
  // Matching new inventories against the articles already read, and reconciling them now.
  const retrospective = field("retrospective");
  retrospective?.addEventListener("submit", (e) => {
    e.preventDefault();
    const f = retrospective.elements;
    send(retrospective.querySelector("button[type=submit]"), "PUT", "/v1/settings/articles/retrospective",
      {enabled: f.enabled.checked, notify: f.notify.checked, period: f.period.value});
  });
  const reconcile = field("reconcile-now");
  reconcile?.addEventListener("click", () => send(reconcile, "POST", "/v1/articles/reconcile"));
  const adding = field("add-source");
  adding?.addEventListener("submit", (e) => {
    e.preventDefault();
    const button = adding.querySelector("button");
    button.disabled = true;
    button.textContent = "reading the feed…";
    call("POST", "/v1/settings/articles/sources", {name: adding.elements.name.value.trim(), url: adding.elements.url.value.trim(),
      template: adding.elements.template.value})
      .then(done, (err) => {
        button.disabled = false;
        button.textContent = "add a source";
        fail(err);
      });
  });
  // What reads a source changes as soon as it is chosen; the page then moves the source to
  // its group.
  for (const menu of document.querySelectorAll("select.source-template")) {
    const row = menu.closest("tr");
    const kept = menu.value;
    menu.addEventListener("change", () => {
      menu.disabled = true;
      call("PATCH", `/v1/settings/articles/sources/${encodeURIComponent(row.dataset.name)}`, {template: menu.value})
        .then(done, (err) => {
          menu.value = kept;
          menu.disabled = false;
          fail(err);
        });
    });
  }
  sourceImports();
  for (const row of document.querySelectorAll("tr.article-source")) {
    const path = `/v1/settings/articles/sources/${encodeURIComponent(row.dataset.name)}`;
    const pause = row.querySelector(".pause-source");
    pause.addEventListener("click", () => send(pause, "PATCH", path, {paused: row.dataset.paused !== "true"}));
    const remove = row.querySelector(".remove-source");
    remove.addEventListener("click", async () => {
      if (await confirmAction({title: ["Remove the source ", {name: row.dataset.name}, "?"],
        detail: "The articles read from it, and its record, stay.", action: "Remove"})) {
        send(remove, "DELETE", path);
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
      const cancel = make("button", {type: "button", class: "btn", text: "cancel"});
      const save = make("button", {type: "button", class: "btn", text: "save"});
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

  // The engines: other servers whose article feed is taken.  A token typed is sent once and
  // never shown again; editing one leaves the token kept unless another is typed.
  const engines = field("add-engine");
  engines?.addEventListener("submit", (e) => {
    e.preventDefault();
    const button = engines.querySelector("button");
    button.disabled = true;
    button.textContent = "reading its feed…";
    const body = {name: engines.elements.name.value.trim(), url: engines.elements.url.value.trim()};
    if (engines.elements.token.value) body.token = engines.elements.token.value;
    call("POST", "/v1/settings/articles/engines", body).then(done, (err) => {
      button.disabled = false;
      button.textContent = "add an engine";
      fail(err);
    });
  });
  for (const row of document.querySelectorAll("tr.article-engine")) {
    const path = `/v1/settings/articles/engines/${encodeURIComponent(row.dataset.engine)}`;
    const pause = row.querySelector(".pause-engine");
    pause.addEventListener("click", () => send(pause, "PATCH", path, {paused: row.dataset.paused !== "true"}));
    const remove = row.querySelector(".remove-engine");
    remove.addEventListener("click", async () => {
      if (await confirmAction({title: ["Remove the engine ", {name: row.dataset.engine}, "?"],
        detail: "The articles taken from it stay.", action: "Remove"})) {
        send(remove, "DELETE", path);
      }
    });
    const edit = row.querySelector(".edit-engine");
    edit.addEventListener("click", () => {
      const cell = row.querySelector(".engine-url");
      const actions = row.querySelector("td.action");
      const kept = [...actions.childNodes];
      const address = Object.assign(document.createElement("input"), {type: "url", className: "mono", value: row.dataset.url,
        spellcheck: false, autocomplete: "off"});
      address.setAttribute("aria-label", `the address of ${row.dataset.engine}`);
      const token = Object.assign(document.createElement("input"), {type: "password", placeholder: "the token kept",
        spellcheck: false, autocomplete: "off"});
      token.setAttribute("aria-label", `another token for ${row.dataset.engine}`);
      cell.replaceChildren(address, token);
      const cancel = make("button", {type: "button", class: "btn", text: "cancel"});
      const save = make("button", {type: "button", class: "btn", text: "save"});
      actions.replaceChildren(cancel, " ", save);
      address.focus();
      cancel.addEventListener("click", () => {
        cell.replaceChildren(row.dataset.url);
        actions.replaceChildren(...kept);
      });
      const change = () => {
        const body = {};
        if (address.value.trim() !== row.dataset.url) body.url = address.value.trim();
        if (token.value) body.token = token.value;
        if (!Object.keys(body).length) {
          cancel.click();
          return;
        }
        save.disabled = true;
        save.textContent = "reading its feed…";
        call("PATCH", path, body).then(done, (err) => {
          save.disabled = false;
          save.textContent = "save";
          fail(err);
        });
      };
      save.addEventListener("click", change);
      for (const input of [address, token]) {
        input.addEventListener("keydown", (e) => {
          if (e.key === "Enter") change();
          if (e.key === "Escape") cancel.click();
        });
      }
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
    const working = (text) => { next.disabled = true; next.textContent = text; };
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
      working("checking access…");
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
    newKey.addEventListener("click", async () => {
      if (!await confirmAction({title: ["Make a new key for ", {name: state.name}, "?"],
        detail: "The host has to be given the new one, and the old one taken away.", action: "Make a new key"})) return;
      call("PATCH", `/v1/settings/repositories/${encodeURIComponent(state.name)}`, {new_key: true})
        .then((a) => key(a.public_key, a.key_fingerprint), say);
    });
    forget.addEventListener("click", async () => {
      if (!await confirmAction({title: ["Forget the keys of ", {name: state.name}, "'s host?"],
        detail: "Whatever key it answers with next is trusted.", action: "Forget them"})) return;
      call("PATCH", `/v1/settings/repositories/${encodeURIComponent(state.name)}`, {forget_host_keys: true}).then(done, say);
    });
    cancel.addEventListener("click", () => {
      setter.close();
      // A repository kept on the way shows in the list, branches or not.
      if (state.kept && state.mode === "add") done();
    });
    next.addEventListener("click", () => {
      if (state.step === "access" && state.mode === "add") {
        working(state.method === "ssh" ? "making a key…" : "checking access…");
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
        working("checking access…");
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
        working("adding…");
        call("POST", "/v1/branches", {repository: state.name, branches: chosen,
          notify: notify.value.split(",").map((a) => a.trim()).filter(Boolean)}).then(done, (err) => { show("branches"); say(err); });
      }
    });
    field("add-repository")?.addEventListener("click", () => open("add", null));
    for (const row of document.querySelectorAll("tr.manual-repository")) {
      row.querySelector(".watch-repository").addEventListener("click", () => open("watch", row));
      row.querySelector(".tag-watch")?.addEventListener("click", () => tagWatch?.edit(row.dataset.name));
      row.querySelector(".change-repository").addEventListener("click", () => open("change", row));
      const remove = row.querySelector(".remove-repository");
      remove.addEventListener("click", async () => {
        if (await confirmAction({title: ["Remove ", {name: row.dataset.name}, "?"],
          detail: "Its branches go with their history, and the server forgets its key or credentials.", action: "Remove"})) {
          send(remove, "DELETE", `/v1/settings/repositories/${encodeURIComponent(row.dataset.name)}`);
        }
      });
    }
  }

  // The sources taken from elsewhere: the catalog the binary carries, which the dialog lists
  // apart by what reads them, and a file another server exported.  Either way the server
  // says what it added and what it left out, and why.
  function sourceImports() {
    const dialog = document.getElementById("source-catalog");
    if (!dialog) return;
    const [templated, modelled, empty, error, all, cancel, add] = ["catalog-templated", "catalog-modelled",
      "catalog-empty", "catalog-error", "catalog-all", "catalog-cancel", "catalog-add"].map((id) => document.getElementById(id));
    let offered = [];
    const said = (got) => {
      const lines = [`${got.added.length} source${got.added.length === 1 ? "" : "s"} added.`];
      for (const s of got.skipped) lines.push(`${s.name} left out: ${s.why}.`);
      return lines.join("  ");
    };
    const take = (file, button) => {
      const back = busy(button);
      return call("POST", "/v1/settings/articles/sources/import", file)
        .then((got) => {
          if (got.skipped.length === 0) return done();
          back();
          notice(said(got));
          document.getElementById("notice").addEventListener("close", done, {once: true});
        }, (err) => { back(); throw err; });
    };
    document.getElementById("open-catalog").addEventListener("click", () => {
      error.hidden = true;
      call("GET", "/v1/settings/articles/catalog").then((catalog) => {
        offered = catalog.sources.filter((s) => !s.kept);
        const item = (s) => make("li", {}, make("label", {title: s.url},
          make("input", {type: "checkbox", value: s.name}),
          make("span", {}, make("b", {text: s.name}), " ", make("span", {class: "muted", text: s.template ? `template: ${s.template}` : s.url}))));
        templated.replaceChildren(...offered.filter((s) => s.template).map(item));
        modelled.replaceChildren(...offered.filter((s) => !s.template).map(item));
        empty.hidden = offered.length > 0;
        add.disabled = all.disabled = offered.length === 0;
        dialog.showModal();
      }, fail);
    });
    all.addEventListener("click", () => {
      for (const box of dialog.querySelectorAll(".catalog-list input")) box.checked = true;
    });
    cancel.addEventListener("click", () => dialog.close());
    add.addEventListener("click", () => {
      const chosen = new Set([...dialog.querySelectorAll(".catalog-list input:checked")].map((b) => b.value));
      const sources = offered.filter((s) => chosen.has(s.name)).map(({name, url, template}) => ({name, url, template}));
      if (sources.length === 0) {
        error.textContent = "Choose a source first.";
        error.hidden = false;
        return;
      }
      take({saarbar_sources: 1, sources}, add).then(() => dialog.close(), (err) => {
        error.textContent = err.message;
        error.hidden = false;
      });
    });
    // A file is read here and sent as it is: the server checks every source in it.
    const file = document.getElementById("import-sources-file");
    const opener = document.getElementById("import-sources");
    opener.addEventListener("click", () => file.click());
    file.addEventListener("change", async () => {
      const chosen = file.files[0];
      file.value = "";
      if (!chosen) return;
      let parsed;
      try {
        parsed = JSON.parse(await chosen.text());
      } catch {
        fail(new Error(`${chosen.name} is not JSON: an export of saarbar's sources is.`));
        return;
      }
      if (!Array.isArray(parsed.sources)) {
        fail(new Error(`${chosen.name} is no export of saarbar's sources.`));
        return;
      }
      take(parsed, opener).catch(fail);
    });
  }

  // The webhooks.  A secret the server makes is answered once, and shown in a dialog until
  // it is taken; the page is then loaded again.
  const secretDialog = document.getElementById("webhook-secret");
  const answered = (address) => (answer) => {
    if (!answer.secret) { done(); return; }
    const where = document.getElementById("webhook-secret-address");
    where.hidden = !address;
    where.querySelector("input").value = address || "";
    document.getElementById("webhook-secret-value").value = answer.secret;
    secretDialog.addEventListener("close", done, {once: true});
    secretDialog.showModal();
    document.getElementById("webhook-secret-value").select();
  };
  document.getElementById("webhook-secret-done")?.addEventListener("click", () => secretDialog.close());
  const change = (button, method, path, body, address) => {
    const back = busy(button);
    return call(method, path, body).then(answered(address), (err) => { back(); fail(err); });
  };

  for (const row of document.querySelectorAll("tr.incoming-webhook")) {
    const path = `/v1/settings/webhooks/incoming/${encodeURIComponent(row.dataset.forge)}`;
    const events = () => [...row.querySelectorAll("input[type=checkbox]:checked")].map((c) => c.name);
    const save = (button, newSecret) => {
      if (events().length === 0) {
        fail(new Error("Tick pushes, pull requests or both: to act on neither, remove the webhook."));
        return;
      }
      const hosts = row.querySelector("input[name=hosts]").value.split(/[\s,]+/).filter(Boolean);
      change(button, "PUT", path, {events: events(), hosts, new_secret: newSecret}, row.dataset.address);
    };
    row.querySelector(".save-incoming")?.addEventListener("click", (e) => save(e.currentTarget, false));
    row.querySelector(".new-incoming-secret")?.addEventListener("click", async (e) => {
      const button = e.currentTarget;
      if (await confirmAction({title: "Make a new secret?",
        detail: "The forge's deliveries are refused until it is given the new one.", action: "Make it"})) {
        save(button, true);
      }
    });
    row.querySelector(".remove-incoming")?.addEventListener("click", async (e) => {
      const button = e.currentTarget;
      if (await confirmAction({title: ["Stop reading the webhooks of ", {name: row.querySelector("b").textContent}, "?"],
        detail: "Its deliveries are refused from now on.", action: "Remove"})) {
        send(button, "DELETE", path);
      }
    });
  }

  // The registries' logins.  The secret is sent once and never comes back: changing a login
  // with the field left empty keeps the one kept, checked again with the user given.  The
  // projects ticked are those whose images the login reads, and are always sent, so that
  // one unticked is taken from it.
  const login = document.getElementById("registry-login");
  const projectBoxes = () => [...(login?.querySelectorAll("input[name=projects]") ?? [])];
  login?.addEventListener("submit", (e) => {
    e.preventDefault();
    const host = login.elements.host.value.trim();
    const body = {username: login.elements.username.value.trim(),
      projects: projectBoxes().filter((c) => c.checked).map((c) => c.value)};
    if (login.elements.secret.value) body.secret = login.elements.secret.value;
    send(login.querySelector("button[type=submit]"), "PUT", `/v1/settings/registries/${encodeURIComponent(host)}`, body);
  });
  for (const row of document.querySelectorAll("tr.registry-login")) {
    row.querySelector(".change-login").addEventListener("click", () => {
      const given = (row.dataset.projects || "").split(" ");
      for (const box of projectBoxes()) box.checked = given.includes(box.value);
      login.elements.host.value = row.dataset.host;
      login.elements.username.value = row.dataset.username;
      login.elements.secret.value = "";
      login.elements.secret.placeholder = "left empty, the one kept stays";
      login.elements.username.focus();
    });
    row.querySelector(".remove-login").addEventListener("click", async (e) => {
      const button = e.currentTarget;
      if (await confirmAction({title: ["Remove the login for ", {name: row.dataset.host}, "?"],
        detail: "Its images are read anonymously from now on: a private one's checks fail.", action: "Remove"})) {
        send(button, "DELETE", `/v1/settings/registries/${encodeURIComponent(row.dataset.host)}`);
      }
    });
  }

  const outgoing = document.getElementById("outgoing-webhooks");
  outgoing?.addEventListener("submit", (e) => {
    e.preventDefault();
    const hosts = outgoing.elements.hosts.value.split(/[\s,]+/).filter(Boolean);
    change(outgoing.querySelector("button[type=submit]"), "PUT", "/v1/settings/webhooks/outgoing",
      {hosts, secret: outgoing.elements.secret.value}, "");
  });
})();
