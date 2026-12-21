// A project's branches fold under its heading, and stay folded in this browser, also when
// the list is read again.
const FOLDED_KEY = "folded-projects";
function foldedProjects() {
  try { return new Set(JSON.parse(localStorage.getItem(FOLDED_KEY)) || []); } catch { return new Set(); }
}
function applyFolds() {
  const folded = foldedProjects();
  for (const card of document.querySelectorAll(".project-card[data-project]")) {
    const fold = folded.has(card.dataset.project);
    card.classList.toggle("folded", fold);
    card.querySelector("button.fold").setAttribute("aria-expanded", String(!fold));
  }
}
document.getElementById("list").addEventListener("click", (e) => {
  const button = e.target.closest("button.fold");
  if (!button) return;
  const slug = button.closest(".project-card").dataset.project;
  const folded = foldedProjects();
  if (!folded.delete(slug)) folded.add(slug);
  try { localStorage.setItem(FOLDED_KEY, JSON.stringify([...folded])); } catch {}
  applyFolds();
});
// A project opened on its own, as from the sidebar, is opened to be read, so it unfolds, and
// stays unfolded until folded again.
(() => {
  const opened = new URLSearchParams(location.search).get("project");
  if (!opened) return;
  const folded = foldedProjects();
  if (!folded.delete(opened)) return;
  try { localStorage.setItem(FOLDED_KEY, JSON.stringify([...folded])); } catch {}
})();
applyFolds();

// While a check is in progress, or a branch waits for its first check, the rows are
// refreshed from the server; with neither there is no timer and no requests.  Only the
// projects' cards are replaced, so the filter, the scroll position and anything selected
// stay as they are.  A button asks for a check of its own branch, and starts the refresh so
// the row it changed is followed.
(() => {
  const table = document.getElementById("list");
  const body = () => document.getElementById("groups");
  const checking = () => table.querySelector(".dot.running, tr[data-pending]") !== null;
  const buttons = () => table.querySelectorAll("button.trigger");
  const key = (b) => `${b.dataset.repository}\n${b.dataset.branch}`;
  // When each branch was last asked for a check here.  A refresh already in flight when a
  // button is clicked carries rows built before the check was queued, and those would put
  // the button back the way it was; a refresh begun after the answer is authoritative,
  // whatever it says, the server recording the check before it answers.
  const asked = new Map();
  let timer = null;

  const follow = () => { if (!timer) timer = setInterval(refresh, 5000); };
  const stop = () => { clearInterval(timer); timer = null; };

  async function refresh() {
    if (document.hidden) return;
    const started = Date.now();
    let answer;
    try {
      answer = await fetch(location.href, {credentials: "same-origin"});
    } catch {
      return; // the next tick tries again
    }
    if (!answer.ok) {
      // Nothing more will say what the branches are doing, so the buttons go back to the
      // reader rather than staying grey on a state the page cannot follow.
      stop();
      asked.clear();
      for (const b of buttons()) b.disabled = false;
      return;
    }
    const fresh = new DOMParser().parseFromString(await answer.text(), "text/html")
      .getElementById("groups");
    if (!fresh) return;
    body().replaceWith(fresh);
    paintDates(table);
    paintBars(table);
    applyFolds();
    const present = new Set();
    for (const b of buttons()) {
      present.add(key(b));
      const at = asked.get(key(b));
      if (at === undefined) continue;
      if (at < started) asked.delete(key(b)); else b.disabled = true;
    }
    // A branch the filter or the pruning took leaves a row behind; dropping it here is what
    // lets the timer stop.
    for (const k of asked.keys()) if (!present.has(k)) asked.delete(k);
    if (!checking() && asked.size === 0) stop();
  }

  table.addEventListener("click", async (e) => {
    const b = e.target.closest("button.trigger");
    if (!b || b.disabled) return;
    const {repository, branch} = b.dataset;
    b.disabled = true;
    let answer, said;
    try {
      answer = await fetch(
        `/v1/vulns/${encodeURIComponent(repository)}/${encodeURIComponent(branch)}/check`,
        {method: "POST", credentials: "same-origin"});
      said = await answer.json();
    } catch {
      b.disabled = false;
      notice("Cannot reach the server.");
      return;
    }
    // A check of the branch is under way whether this asked for it or found it already
    // running, so both follow it and both leave the button grey.
    if (answer.status === 202 || (answer.status === 409 && said.check_id)) {
      asked.set(key(b), Date.now());
      // The answer says a check of this branch is under way, so the dot carries it at
      // once; the rest of the row is the server's to say, and a refresh now asks for it
      // rather than leaving it to the next tick.
      b.closest("tr").querySelector(".dot").classList.add("running");
      follow();
      refresh();
      if (answer.status === 409) {
        notice(`A check of ${repository}/${branch} is already in progress.`);
      }
      return;
    }
    b.disabled = false;
    if (answer.status === 401) {
      notice("The dashboard session has expired.  Open your dashboard link again.");
    } else {
      notice(said.error ?? `The server answered ${answer.status}.`);
    }
  });

  if (checking()) follow();
})();

// Stopping a branch's checks, and removing it.  Both change what the table holds, so the
// answer is followed by reading it again from the server rather than editing rows here.
(() => {
  const table = document.getElementById("list");

  const address = (b) =>
    `/v1/vulns/${encodeURIComponent(b.dataset.repository)}/${encodeURIComponent(b.dataset.branch)}`;

  // A branch's menu is a WAI-ARIA menu button.  One menu is open at a time, and anything else
  // closes it: a click elsewhere, Escape, or opening another.  Opened, the focus is on its
  // first item, the arrows, Home and End move it, and Escape gives it back to the button.
  const itemsOf = (menu) => [...menu.querySelectorAll('[role="menuitem"]')];
  const closeMenus = (except) => {
    for (const items of table.querySelectorAll(".menu-items")) {
      if (items === except) continue;
      items.hidden = true;
      items.previousElementSibling.setAttribute("aria-expanded", "false");
    }
  };
  const openMenu = (more, focus) => {
    const items = more.nextElementSibling;
    closeMenus(items);
    items.hidden = false;
    more.setAttribute("aria-expanded", "true");
    const all = itemsOf(items);
    if (focus !== undefined) all.at(focus)?.focus();
  };
  document.addEventListener("click", (e) => {
    if (!e.target.closest(".menu")) closeMenus(null);
  });
  table.addEventListener("keydown", (e) => {
    const more = e.target.closest("button.more");
    if (more && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
      e.preventDefault();
      openMenu(more, e.key === "ArrowDown" ? 0 : -1);
      return;
    }
    const menu = e.target.closest('[role="menu"]');
    if (!menu) return;
    const all = itemsOf(menu);
    const at = all.indexOf(document.activeElement);
    const to = {ArrowDown: at + 1, ArrowUp: at - 1, Home: 0, End: all.length - 1}[e.key];
    if (to !== undefined) {
      e.preventDefault();
      all[(to + all.length) % all.length].focus();
    } else if (e.key === "Escape" || e.key === "Tab") {
      const button = menu.previousElementSibling;
      closeMenus(null);
      if (e.key === "Escape") button.focus();
    }
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeMenus(null);
  });

  table.addEventListener("click", async (e) => {
    const more = e.target.closest("button.more");
    if (more) {
      if (more.nextElementSibling.hidden) openMenu(more, e.detail === 0 ? 0 : undefined);
      else closeMenus(null);
      return;
    }
    const toggle = e.target.closest("button.toggle");
    if (toggle) {
      const done = busy(toggle);
      try {
        await apiCall("POST", `${address(toggle)}/${toggle.dataset.action}`);
      } catch (err) {
        done();
        notice(`Cannot ${toggle.dataset.action} ${toggle.dataset.branch}: ${err.message}`);
        return;
      }
      location.reload();
      return;
    }
    const notifies = e.target.closest("button.notify");
    if (notifies) {
      closeMenus(null);
      openNotifier(notifies);
      return;
    }
    const watched = e.target.closest("button.image-watch");
    if (watched) {
      closeMenus(null);
      imageWatch?.edit(watched.dataset.repository);
      return;
    }
    const tagged = e.target.closest("button.tag-watch");
    if (tagged) {
      closeMenus(null);
      tagWatch?.edit(tagged.dataset.repository);
      return;
    }
    const remove = e.target.closest("button.delete");
    if (!remove) return;
    closeMenus(null);
    // The branch is the one thing to read before answering, so it carries the weight.
    const yes = await confirmAction({
      title: ["Delete ", {name: `${remove.dataset.repository}/${remove.dataset.branch}`}, "?"],
      detail: "The whole check history of this branch goes with it.  This cannot be undone.",
    });
    if (!yes) {
      remove.closest(".menu").querySelector("button.more").focus();
      return;
    }
    try {
      await apiCall("DELETE", address(remove));
    } catch (err) {
      notice(`Cannot delete ${remove.dataset.branch}: ${err.message}`);
      return;
    }
    location.reload();
  });

  // The targets a branch notifies.  Each change is sent at once, and the lists shown are
  // the ones the server answers: the addresses normalised and de-duplicated, the webhooks
  // by their label, never by their URL.
  const notifier = document.getElementById("notifier");
  const notifyList = document.getElementById("notify-list");
  const notifyNone = document.getElementById("notify-none");
  const notifyAdd = document.getElementById("notify-add");
  const chatList = document.getElementById("chat-list");
  const chatNone = document.getElementById("chat-none");
  const chatAdd = document.getElementById("chat-add");
  const hookSection = document.getElementById("hook-section");
  const hookList = document.getElementById("hook-list");
  const hookNone = document.getElementById("hook-none");
  const hookAdd = document.getElementById("hook-add");
  const notifyError = document.getElementById("notifier-error");
  const notifyButtons = [document.getElementById("notifier-add"),
    document.getElementById("chat-add-button"), document.getElementById("hook-add-button")];
  let target = null;   // the menu button of the branch the dialog is about
  let current = [];    // the addresses the server last answered
  let webhooks = [];   // the webhooks the server last answered, as {id, label}
  let hooks = [];      // the JSON webhooks, as {id, label}
  let hookHosts = [];  // the hosts a JSON webhook may point at; none hides them
  let channels = [];   // the chat services offered, each with its targets as {id, label}
  const channelSections = document.getElementById("channel-sections");
  const tabs = document.getElementById("notifier-tabs");
  let shown = "email"; // the means whose tab is selected

  const sayNotify = (text) => {
    notifyError.textContent = text;
    notifyError.hidden = text === "";
  };

  // A row of a list: the text, a link that sends the target a test, and one that removes it,
  // in red.  The test says whether it went.
  const row = (text, remove, test) => {
    const button = make("button", {type: "button", class: "link destructive", text: "Remove"});
    button.addEventListener("click", remove);
    const tryIt = make("button", {type: "button", class: "link", text: "Send a test"});
    tryIt.addEventListener("click", async () => {
      tryIt.disabled = true;
      sayNotify("");
      try {
        await answerTargets("POST", "/test", test);
        tryIt.textContent = "Sent";
      } catch (err) {
        sayNotify(`The test was not sent: ${err.message}`);
        tryIt.disabled = false;
      }
    });
    return make("li", {}, make("span", {text}), tryIt, button);
  };

  const paintTargets = () => {
    notifyNone.hidden = current.length > 0;
    notifyList.replaceChildren(...current.map((a) =>
      row(a, () => change("PUT", "", {notify: current.filter((c) => c !== a)}), {medium: "email", address: a})));
    chatNone.hidden = webhooks.length > 0;
    chatList.replaceChildren(...webhooks.map((w) =>
      row(w.label, () => change("DELETE", `/google_chat/${w.id}`), {medium: "google_chat", id: w.id})));
    document.getElementById("hook-hosts").textContent = hookHosts.join(", ");
    hookNone.hidden = hooks.length > 0;
    hookList.replaceChildren(...hooks.map((w) =>
      row(w.label, () => change("DELETE", `/webhook/${w.id}`), {medium: "webhook", id: w.id})));
    // A section per chat service: its targets, and the field that adds one.
    channelSections.replaceChildren(...channels.map((c) => {
      const section = document.createElement("section");
      section.className = "notify-means";
      const list = document.createElement("ul");
      list.className = "picker targets";
      list.replaceChildren(...c.targets.map((w) => row(w.label, () => change("DELETE", `/${c.medium}/${w.id}`), {medium: c.medium, id: w.id})));
      const none = document.createElement("p");
      none.className = "muted";
      none.textContent = `Nothing is posted to ${c.name}.`;
      none.hidden = c.targets.length > 0;
      section.append(list, none);
      if (c.hint) {
        const label = document.createElement("label");
        label.className = "field";
        const input = document.createElement("input");
        input.autocomplete = "off";
        input.placeholder = c.hint;
        label.append(document.createTextNode(c.medium === "telegram" ? "Add a chat" : "Add a webhook URL"), input);
        const actions = document.createElement("div");
        actions.className = "actions";
        const add = make("button", {type: "button", class: "btn quiet", text: "Add"});
        add.addEventListener("click", async () => {
          if (await change("POST", `/${c.medium}`, {address: input.value})) input.value = "";
        });
        actions.append(add);
        section.append(label, actions);
      }
      return section;
    }));
    paintTabs();
  };

  // A switch of one button per means of notification, holding the number of its targets; the
  // one pressed shows its section and hides the others.  Webhooks have one where hosts are
  // configured.
  const paintTabs = () => {
    const means = [
      {key: "email", name: "E-Mail", count: current.length, section: document.getElementById("email-section")},
      {key: "google_chat", name: "Google Chat", count: webhooks.length, section: document.getElementById("chat-section")},
      ...(hookHosts.length ? [{key: "webhook", name: "Webhooks", count: hooks.length, section: hookSection}] : []),
      ...channels.map((c, i) => ({key: c.medium, name: c.name, count: c.targets.length,
        section: channelSections.children[i]})),
    ];
    if (!means.some((m) => m.key === shown)) shown = "email";
    hookSection.hidden = true;
    tabs.replaceChildren(...means.map((m) => {
      m.section.hidden = m.key !== shown;
      const tab = make("button", {type: "button", "aria-pressed": String(m.key === shown)},
        m.name, make("span", {class: "count", text: ` · ${m.count}`}));
      tab.addEventListener("click", () => { shown = m.key; paintTabs(); });
      return tab;
    }));
  };

  // What the server answers of a branch's targets.
  const took = (said) => {
    ({notify: current, google_chat: webhooks} = said);
    hooks = said.webhooks ?? [];
    hookHosts = said.webhook_hosts ?? [];
    channels = said.channels ?? [];
  };

  const answerTargets = (method, suffix = "", body) => apiCall(method, `${address(target)}/notify${suffix}`, body);

  async function change(method, suffix, body) {
    for (const b of [...notifyButtons, ...channelSections.querySelectorAll("button")]) b.disabled = true;
    sayNotify("");
    try {
      took(await answerTargets(method, suffix, body));
    } catch (err) {
      sayNotify(err.message);
      return false;
    } finally {
      for (const b of [...notifyButtons, ...channelSections.querySelectorAll("button")]) b.disabled = false;
    }
    paintTargets();
    return true;
  }

  async function openNotifier(button) {
    target = button;
    current = [];
    webhooks = [];
    hooks = [];
    channels = [];
    notifyAdd.value = "";
    chatAdd.value = "";
    hookAdd.value = "";
    shown = "email";
    sayNotify("");
    paintTargets();
    const named = document.createElement("strong");
    named.textContent = `${button.dataset.repository}/${button.dataset.branch}`;
    document.getElementById("notifier-what").replaceChildren(
      document.createTextNode("Notifications of "), named);
    notifier.showModal();
    try {
      took(await answerTargets("GET"));
    } catch (err) {
      sayNotify(`Cannot read the notifications: ${err.message}`);
      return;
    }
    paintTargets();
  }

  // The server normalises and validates the addresses and the webhook.
  notifyButtons[0].addEventListener("click", async () => {
    if (await change("PUT", "", {notify: [...current, ...notifyAdd.value.split(/[,\n]/)]})) {
      notifyAdd.value = "";
    }
  });
  notifyButtons[1].addEventListener("click", async () => {
    if (await change("POST", "/google_chat", {url: chatAdd.value})) chatAdd.value = "";
  });
  notifyButtons[2].addEventListener("click", async () => {
    if (await change("POST", "/webhook", {url: hookAdd.value})) hookAdd.value = "";
  });
  document.getElementById("notifier-close").addEventListener("click", () => notifier.close());

})();

// What the two dialogs that add do alike when a project's row opens them.  Such a dialog
// starts on the row's project and names it in its heading, which follows the reader's
// choice.  What the server holds stays in its project whichever one is asked for, so a
// success the answer places in another says so and waits for the reader, where a dialog
// from the toolbar goes straight on.  Closing one puts the choice back, so the toolbar then
// opens as it did.  `prefix` begins the ids of the dialog's parts, `to` is its heading up to
// the project, and `landedTo` the same once something has landed.
function addingDialog(dialog, prefix, to, landedTo) {
  const choice = dialog.querySelector("select.project-choice");
  const heading = document.getElementById(`${prefix}-title`);
  const plain = heading.textContent;
  const form = document.getElementById(`${prefix}-form`);
  const landed = document.getElementById(`${prefix}-landed`);
  const landedWhat = document.getElementById(`${prefix}-landed-what`);
  const landedClose = document.getElementById(`${prefix}-landed-close`);
  const toolbar = {row: null, button: null, before: null};
  // How the dialog was opened.  row is null for the toolbar, and for a row the project's
  // slug, empty for what is in no project; before is the choice as it stood.
  let origin = toolbar;
  let settled = Promise.resolve(); // done once the choice is the one the dialog opened on
  let goOn = null;                 // what follows a success the reader has yet to close

  const nameOf = (slug) => slug === "" ? "no project" : projectNames.get(slug) ?? slug;

  // The choices are read when the page loads, and may not be there yet.  A row's project can
  // be one they lack, as when it appeared since: it is added, or setting the value would
  // leave nothing chosen and the request would go to no project without saying so.
  const putOnRow = async (opening) => {
    await projectChoices;
    if (origin !== opening) return;
    opening.before = choice.value;
    const {project: slug, name} = opening.button.dataset;
    if (![...choice.options].some((o) => o.value === slug)) {
      if (slug) projectNames.set(slug, name);
      choice.append(projectOption({slug, name: name || "no project"}));
      choice.closest(".project-field").hidden = choice.options.length < 2;
    }
    choice.value = slug;
    heading.textContent = `${to} ${nameOf(slug)}`;
  };

  // Whether an answer places what was added in another project than the choice sent.  An
  // answer with no field, as one for a caller who does not see the project would be, never
  // differs.
  const elsewhere = (said, sent) =>
    origin.row !== null && "project" in said && (said.project?.slug ?? "") !== sent;

  choice.addEventListener("change", () => {
    if (origin.row !== null) heading.textContent = `${to} ${nameOf(choice.value)}`;
  });
  landedClose.addEventListener("click", () => dialog.close());

  // Back to how the toolbar opens it, also when a page the browser kept brings it back after
  // a success.
  const reset = () => {
    const {before} = origin;
    origin = toolbar;
    goOn = null;
    form.hidden = false;
    landed.hidden = true;
    heading.textContent = plain;
    if (before !== null) choice.value = before;
  };

  // Close, Cancel and Escape all end here.  The browser queues this event, so a dialog opened
  // again at once has already been reset, and this one is not about it.  Closing a dialog
  // gives focus back to the button that opened it; a redraw may have replaced that button,
  // and then the row's fold button takes it.
  dialog.addEventListener("close", () => {
    if (dialog.open) return;
    const {button} = origin, done = goOn;
    reset();
    if (done) {
      done();
      return;
    }
    if (button && !button.isConnected) {
      const slug = button.closest(".project-card").dataset.project;
      document.querySelector(`.project-card[data-project="${CSS.escape(slug)}"] button.fold`)?.focus();
    }
  });

  return {
    // Called as the dialog opens, with the row's button, or with null from the toolbar.
    opening(button) {
      reset();
      if (!button) return;
      origin = {row: button.dataset.project, button, before: null};
      heading.textContent = `${to} ${button.dataset.name || "no project"}`;
      settled = putOnRow(origin);
    },
    // What a submit waits for, so that it never reads a choice not yet set.
    settled: () => settled,
    // The server's words, with where it landed when a refusal stored it all the same.
    refusal(said, sent, words) {
      if (!elsewhere(said, sent)) return words;
      return `${words.replace(/\.?$/, ".")} It is in ${said.project?.name ?? "no project"}.`;
    },
    // A success: straight on, or first the message saying where it landed.  The paragraph is
    // a live region, so it is shown before it is filled, or nothing would be announced.
    succeeded(said, sent, what, done) {
      if (!elsewhere(said, sent)) {
        done();
        return;
      }
      const name = said.project?.name ?? "no project";
      goOn = done;
      form.hidden = true;
      landed.hidden = false;
      heading.textContent = `${landedTo} ${name}`;
      landedWhat.textContent = `${what} is already in ${name}, and it stays there.`;
      landedClose.focus();
    },
  };
}

// Adding a branch: the organization's repositories, then the branches of the one chosen,
// each list filtered as the reader types.  The lists are read when the dialog opens, so a
// repository added since the page loaded is offered without reloading it.  A server with
// no organization has no such dialog.
(() => {
  const dialog = document.getElementById("adder");
  if (!dialog) return;
  const row = addingDialog(dialog, "adder", "Add a branch to", "Added to");
  const repositoryFilter = document.getElementById("repository-filter");
  const branchFilter = document.getElementById("branch-filter");
  const repositoryList = document.getElementById("repositories");
  const branchList = document.getElementById("branches");
  const branchField = document.getElementById("branch-field");
  const repositoryField = document.getElementById("repository-field");
  const error = document.getElementById("adder-error");
  const add = document.getElementById("adder-add");
  const notify = document.getElementById("notify");
  const notifyChat = document.getElementById("notify-chat");

  let repositories = [];   // what the organization holds
  let branches = [];       // branches of the repository chosen
  let chosen = null;       // the repository chosen, null until one is
  const wanted = new Set(); // the branches ticked

  // One line under the lists, for what went wrong and for a repository with nothing left
  // to offer.
  const say = (text, failed = true) => {
    error.textContent = text;
    error.hidden = text === "";
    error.className = failed ? "failed" : "muted";
  };

  const matching = (items, input) => {
    const q = input.value.trim().toLowerCase();
    return q === "" ? items : items.filter((i) => i.toLowerCase().includes(q));
  };

  // The button says what it would add, and is spent until something is ticked.
  const paint = () => {
    add.disabled = wanted.size === 0;
    add.textContent = wanted.size === 1 ? "Add 1 branch" : `Add ${wanted.size} branches`;
    branchField.hidden = chosen === null;
    branchList.hidden = chosen === null;
  };

  const paintRepositories = () => {
    repositoryList.replaceChildren(...matching(repositories.map((p) => p.name), repositoryFilter)
      .map((name) => {
        const b = document.createElement("button");
        b.type = "button";
        b.textContent = name;
        b.className = name === chosen ? "on" : "";
        b.addEventListener("click", () => chooseRepository(name));
        const li = document.createElement("li");
        li.append(b);
        return li;
      }));
  };

  const paintBranches = () => {
    branchList.replaceChildren(...matching(branches, branchFilter).map((name) => {
      const box = document.createElement("input");
      box.type = "checkbox";
      box.checked = wanted.has(name);
      box.addEventListener("change", () => {
        if (box.checked) wanted.add(name); else wanted.delete(name);
        paint();
      });
      const label = document.createElement("label");
      label.append(box, document.createTextNode(name));
      const li = document.createElement("li");
      li.append(label);
      return li;
    }));
  };

  const read = (url) => apiCall("GET", url);

  async function chooseRepository(name) {
    chosen = name;
    // A repository chosen replaces whatever was ticked: the names belong to the one
    // before it.
    wanted.clear();
    branches = [];
    branchFilter.value = "";
    paintRepositories();
    paintBranches();
    paint();
    say("");
    branchField.classList.add("loading");
    let listed;
    try {
      listed = (await read(`/v1/organization/repositories/${encodeURIComponent(name)}/branches`)).branches;
    } catch (e) {
      if (chosen === name) say(`Cannot read the branches of ${name}: ${e.message}`);
      return;
    } finally {
      // A repository chosen while this one was read keeps the spinner for its own read.
      if (chosen === name) branchField.classList.remove("loading");
    }
    // The answer for a repository no longer chosen is dropped, whenever it arrives.
    if (chosen !== name) return;
    branches = listed;
    // The listing leaves out what is already monitored, so an empty one says the
    // repository has nothing left to add rather than nothing at all.
    if (branches.length === 0) say(`Every branch of ${name} is already monitored.`, false);
    paintBranches();
  }

  const open = async (button) => {
    row.opening(button);
    chosen = null;
    branches = [];
    wanted.clear();
    repositories = [];
    repositoryFilter.value = "";
    branchFilter.value = "";
    notify.value = "";
    notifyChat.value = "";
    repositoryList.replaceChildren();
    branchList.replaceChildren();
    say("");
    paint();
    dialog.showModal();
    repositoryField.classList.add("loading");
    try {
      repositories = (await read("/v1/organization/repositories")).repositories;
    } catch (e) {
      say(`Cannot read the organization: ${e.message}`);
      return;
    } finally {
      repositoryField.classList.remove("loading");
    }
    paintRepositories();
  };

  document.getElementById("add").addEventListener("click", () => open(null));
  // One listener on the list, so a row the refresh replaced keeps working.
  document.getElementById("list").addEventListener("click", (e) => {
    const button = e.target.closest('button.row-add[data-open="adder"]');
    if (button) open(button);
  });

  repositoryFilter.addEventListener("input", paintRepositories);
  branchFilter.addEventListener("input", paintBranches);
  document.getElementById("adder-cancel").addEventListener("click", () => dialog.close());

  add.addEventListener("click", async () => {
    add.disabled = true;
    say("");
    await row.settled();
    const project = document.getElementById("adder-project").value;
    let said;
    try {
      // The server normalises and validates the addresses and the webhooks.
      said = await apiCall("POST", "/v1/branches", {
        project,
        repository: chosen, branches: [...wanted], notify: notify.value.split(/[,\n]/),
        google_chat: notifyChat.value.split("\n"),
      });
    } catch (err) {
      say(err.message);
      paint();
      return;
    }
    // The table is the server's to render, and it now has rows it did not before.
    row.succeeded(said, project, `The repository ${said.repository}`, () => location.reload());
  });
})();

// Uploading an SBOM.  The answer waits for the check, so the dialog says so while it
// runs, and on success opens the subject's page, where the check shows.
(() => {
  const dialog = document.getElementById("sbom-uploader");
  const repository = document.getElementById("sbom-repository");
  const branch = document.getElementById("sbom-branch");
  const file = document.getElementById("sbom-file");
  const error = document.getElementById("sbom-error");
  const send = document.getElementById("sbom-send");
  const say = (message) => { error.textContent = message; error.hidden = !message; };
  const row = addingDialog(dialog, "sbom", "Upload an SBOM to", "Uploaded to");

  const open = (button) => {
    row.opening(button);
    say("");
    dialog.showModal();
  };
  document.getElementById("sbom-open").addEventListener("click", () => open(null));
  // One listener on the list, so a row the refresh replaced keeps working.
  document.getElementById("list").addEventListener("click", (e) => {
    const button = e.target.closest('button.row-add[data-open="sbom"]');
    if (button) open(button);
  });
  document.getElementById("sbom-cancel").addEventListener("click", () => dialog.close());
  send.addEventListener("click", async () => {
    const r = repository.value.trim(), b = branch.value.trim();
    if (!r || !b || !file.files.length) {
      say("Name the subject and its version, and choose the file.");
      return;
    }
    send.disabled = true;
    send.textContent = "checking…";
    say("");
    try {
      const path = `/v1/vulns/${encodeURIComponent(r)}/${encodeURIComponent(b)}`;
      await row.settled();
      const project = document.getElementById("sbom-project").value;
      const answer = await fetch(`${path}/sbom` + (project ? `?project=${encodeURIComponent(project)}` : ""),
        {method: "PUT", credentials: "same-origin",
        headers: {"Content-Type": "application/json"}, body: file.files[0]});
      const said = await answer.json().catch(() => ({}));
      if (!answer.ok) {
        throw new Error(row.refusal(said, project, said.error ?? `The server answered ${answer.status}.`));
      }
      row.succeeded(said, project, `The subject ${r}`,
        () => { location.href = `/dashboard/${encodeURIComponent(r)}/${encodeURIComponent(b)}`; });
    } catch (err) {
      say(err.message === "Failed to fetch" ? "Cannot reach the server." : err.message);
    } finally {
      send.disabled = false;
      send.textContent = "Upload";
    }
  });
})();

// Watching a container image: which of its tags are followed, read from the registry as soon
// as the watch is saved, the answer saying what it found.  From a branch's menu, the dialog
// shows the watch of its image, to change or to stop.
const imageWatch = (() => {
  const dialog = document.getElementById("image-watcher");
  if (!dialog) return null;
  const $ = (id) => document.getElementById(id);
  const [reference, name, pattern, platform, notify, chat, error, send, stop, title, modes, note] = ["image-reference",
    "image-name", "image-pattern", "image-platform", "image-notify", "image-chat", "image-error", "image-send",
    "image-stop", "image-title", "image-modes", "image-mode-note"].map($);
  const projectField = $("image-project").closest(".project-field");
  const row = addingDialog(dialog, "image", "Watch an image in", "Watched in");
  const say = (message) => { error.textContent = message; error.hidden = !message; };
  const kinds = {
    all: {label: "", note: "Every tag the registry lists, the 50 highest versions at most.  An image tagged by " +
      "each commit is better followed by a pattern."},
    pattern: {label: "Regular expression", placeholder: "^1\\.27\\.", note: "The tags the expression matches, " +
      "the 50 highest versions at most, followed as they are pushed and dropped as they go."},
    tag: {label: "Tag", placeholder: "stable", note: "One tag, wherever it is moved: each check reads the image " +
      "it points to then."},
    digest: {label: "Digest", placeholder: "sha256:…", note: "One image, which never changes: its checks follow " +
      "the advisories alone."},
  };
  let mode = "pattern";
  let editing = null; // the name of the watch shown, null for a new one
  let named = false;  // whether the reader typed the name, which then no longer follows the image
  const choose = (m) => {
    mode = m;
    for (const b of modes.querySelectorAll("button")) b.setAttribute("aria-pressed", String(b.dataset.mode === m));
    $("image-pattern-field").hidden = m === "all";
    $("image-pattern-label").textContent = kinds[m].label;
    pattern.placeholder = kinds[m].placeholder ?? "";
    note.textContent = kinds[m].note;
  };
  modes.addEventListener("click", (e) => {
    const b = e.target.closest("button[data-mode]");
    if (b) choose(b.dataset.mode);
  });
  name.addEventListener("input", () => { named = name.value !== ""; });
  // The name follows the image's last part, as nginx for docker.io/library/nginx:1.27.
  reference.addEventListener("input", () => {
    if (named || editing) return;
    const last = reference.value.trim().split("/").pop().split("@")[0].split(":")[0];
    name.value = last.replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^[^A-Za-z0-9]+/, "");
  });
  const lines = (field) => field.value.split("\n").map((l) => l.trim()).filter(Boolean);
  const reset = () => {
    editing = null;
    named = false;
    for (const field of [reference, name, pattern, notify, chat]) field.value = "";
    platform.value = "linux/amd64";
    reference.readOnly = name.readOnly = false;
    stop.hidden = true;
    send.textContent = "Watch";
    projectField.hidden = $("image-project").options.length < 2;
    choose("pattern");
    say("");
  };
  const open = (button) => {
    reset();
    row.opening(button);
    dialog.showModal();
  };
  $("image-open").addEventListener("click", () => open(null));
  // One listener on the list, so a row the refresh replaced keeps working.
  $("list").addEventListener("click", (e) => {
    const button = e.target.closest('button.row-add[data-open="image"]');
    if (button) open(button);
  });
  $("image-cancel").addEventListener("click", () => dialog.close());

  send.addEventListener("click", async () => {
    const n = name.value.trim(), image = reference.value.trim();
    if (!image || !n) {
      say("Name the image, and what the dashboard calls it.");
      return;
    }
    if (mode !== "all" && !pattern.value.trim()) {
      say(`Give the ${kinds[mode].label.toLowerCase()}.`);
      return;
    }
    const back = busy(send, "reading the tags…");
    say("");
    try {
      await row.settled();
      const project = $("image-project").value;
      const body = {image, mode, pattern: pattern.value.trim(), platform: platform.value.trim(),
        notify: lines(notify), google_chat: lines(chat)};
      if (!editing) body.project = project;
      const said = await apiCall("PUT", `/v1/images/${encodeURIComponent(n)}`, body);
      back();
      // The watch is kept even when the registry could not be read, or it follows no tag; the
      // dialog says why, and closing it shows the watch on the dashboard.
      const kept = said.image;
      if (kept.list_error || kept.branches.length === 0) {
        editing = n;
        name.readOnly = true;
        send.textContent = "Save";
        say(kept.list_error
          ? `Kept, but the registry's tags could not be read: ${kept.list_error}.  The next reading, within a quarter of an hour, tries again.`
          : `Kept, but it follows no tag yet: ${kept.list_note || "the registry lists none"}.`);
        dialog.addEventListener("close", () => location.reload(), {once: true});
        return;
      }
      row.succeeded(said, project, `The image ${n}`, () => location.reload());
    } catch (err) {
      back();
      say(err.message);
    }
  });

  stop.addEventListener("click", async () => {
    const n = editing;
    if (!await confirmAction({title: ["Stop watching ", {name: n}, "?"],
      detail: "Its branches go, with the whole check history of each.  This cannot be undone.",
      action: "Stop watching"})) return;
    const back = busy(stop);
    try {
      await apiCall("DELETE", `/v1/images/${encodeURIComponent(n)}`);
    } catch (err) {
      back();
      say(err.message);
      return;
    }
    location.reload();
  });

  return {
    // Shows the watch of an image, to change or to stop.
    async edit(n) {
      let watch;
      try {
        watch = await apiCall("GET", `/v1/images/${encodeURIComponent(n)}`);
      } catch (err) {
        notice(`Cannot read the watch of ${n}: ${err.message}`);
        return;
      }
      open(null);
      editing = n;
      title.textContent = `The watch of ${n}`;
      reference.value = watch.image;
      name.value = n;
      name.readOnly = true;
      pattern.value = watch.pattern ?? "";
      platform.value = watch.platform;
      notify.value = watch.targets.filter((t) => t.medium === "email").map((t) => t.address).join("\n");
      chat.value = watch.targets.filter((t) => t.medium === "google_chat").map((t) => t.address).join("\n");
      projectField.hidden = true;
      stop.hidden = false;
      send.textContent = "Save";
      choose(watch.mode);
      const read = watch.list_error ? `The last reading failed: ${watch.list_error}.` : watch.list_note ?? "";
      if (read) note.textContent = `${note.textContent}  ${read}`;
    },
  };
})();

// Watching a git repository's tags: rules that take a version out of each tag's name and keep
// some, read from the repository as soon as the watch is saved, the answer saying what they
// selected.  A preview reads them without keeping anything.  From a branch's menu, the dialog
// shows the watch of its repository, or makes one.
const tagWatch = (() => {
  const dialog = document.getElementById("tag-watcher");
  if (!dialog) return null;
  const $ = (id) => document.getElementById(id);
  const [list, notify, chat, read, preview, error, send, stop, title] = ["tag-rules", "tag-notify", "tag-chat",
    "tag-read", "tag-preview-what", "tag-error", "tag-send", "tag-stop", "tag-title"].map($);
  const say = (message) => { error.textContent = message; error.hidden = !message; };
  const show = (field, message) => { field.textContent = message; field.hidden = !message; };
  let repository = null;
  const lines = (field) => field.value.split("\n").map((l) => l.trim()).filter(Boolean);
  const pers = [["", "each version"], ["major", "per major line"], ["minor", "per minor line"], ["patch", "per patch line"]];

  // A rule is a row of fields, each labelled, which the reader adds and takes away.
  const addRule = (rule = {}) => {
    const field = (label, input) => make("label", {class: "field"}, label, input);
    const pattern = make("input", {class: "rule-pattern", autocomplete: "off", spellcheck: "false",
      placeholder: "a version, with or without v", value: rule.pattern ?? ""});
    const range = make("input", {class: "rule-range", autocomplete: "off", spellcheck: "false",
      placeholder: "every version, or >=1.2.0 <2", value: rule.range ?? ""});
    const latest = make("input", {class: "rule-latest", type: "number", min: "0", max: "50", inputmode: "numeric",
      placeholder: "all", value: rule.latest ? String(rule.latest) : ""});
    const per = make("select", {class: "rule-per"},
      ...pers.map(([v, label]) => make("option", {value: v, text: label, selected: (rule.per ?? "") === v})));
    const prereleases = make("input", {class: "rule-pre", type: "checkbox", checked: !!rule.prereleases});
    const remove = make("button", {type: "button", class: "btn quiet", text: "remove"});
    const item = make("li", {class: "tag-rule"},
      field("Tag pattern", pattern), field("Versions", range), field("Latest", latest), field("Counted", per),
      make("label", {class: "rule-check"}, prereleases, " pre-releases too"), remove);
    remove.addEventListener("click", () => {
      item.remove();
      list.querySelector("input")?.focus();
    });
    list.append(item);
    return item;
  };
  const rules = () => [...list.querySelectorAll(".tag-rule")].map((item) => ({
    pattern: item.querySelector(".rule-pattern").value.trim(),
    range: item.querySelector(".rule-range").value.trim(),
    latest: Number(item.querySelector(".rule-latest").value || 0),
    per: item.querySelector(".rule-per").value,
    prereleases: item.querySelector(".rule-pre").checked,
  }));
  const body = () => ({rules: rules(), notify: lines(notify), google_chat: lines(chat)});
  const path = () => `/v1/tag-watches/${encodeURIComponent(repository)}`;
  const followed = (tags) => tags.length ? tags.join(", ") : "no tag";

  $("tag-add-rule").addEventListener("click", () => addRule().querySelector("input").focus());
  $("tag-cancel").addEventListener("click", () => dialog.close());

  $("tag-preview").addEventListener("click", async (e) => {
    if (!list.children.length) return say("Give at least one rule.");
    const back = busy(e.currentTarget, "reading the tags…");
    say("");
    show(preview, "");
    try {
      const said = await apiCall("POST", `${path()}/preview`, body());
      show(preview, `Of the ${said.tags} tags, these would be followed: ${followed(said.followed)}.` +
        (said.note ? `  ${said.note}.` : ""));
    } catch (err) {
      say(err.message);
    } finally {
      back();
    }
  });

  send.addEventListener("click", async () => {
    if (!list.children.length) return say("Give at least one rule.");
    const back = busy(send, "reading the tags…");
    say("");
    try {
      const kept = await apiCall("PUT", path(), body());
      back();
      // The watch is kept even when the repository could not be read; the dialog says why, and
      // closing it shows the branches on the dashboard.
      if (kept.list_error) {
        stop.hidden = false;
        send.textContent = "Save";
        say(`Kept, but the tags could not be read: ${kept.list_error}.  The next reading, within a quarter of an hour, tries again.`);
        dialog.addEventListener("close", () => location.reload(), {once: true});
        return;
      }
      dialog.close();
      location.reload();
    } catch (err) {
      back();
      say(err.message);
    }
  });

  stop.addEventListener("click", async () => {
    if (!await confirmAction({title: ["Stop watching the tags of ", {name: repository}, "?"],
      detail: "The tags' branches go, with the whole check history of each; the repository's own branches stay.  " +
        "This cannot be undone.",
      action: "Stop watching"})) return;
    const back = busy(stop);
    try {
      await apiCall("DELETE", path());
    } catch (err) {
      back();
      say(err.message);
      return;
    }
    location.reload();
  });

  return {
    // Shows the watch of a repository's tags, to change or to stop, or a new one.
    async edit(name) {
      // The listing rather than the watch itself, which answers 404 for a repository not
      // watched yet: that is no failure, and the console would say it was.
      let watch;
      try {
        watch = (await apiCall("GET", "/v1/tag-watches")).tag_watches.find((w) => w.repository === name);
      } catch (err) {
        notice(`Cannot read the tag watch of ${name}: ${err.message}`);
        return;
      }
      repository = name;
      title.textContent = watch ? `The tag watch of ${name}` : `Watch the tags of ${name}`;
      list.replaceChildren();
      for (const rule of watch?.rules ?? [{}]) addRule(rule);
      notify.value = (watch?.targets ?? []).filter((t) => t.medium === "email").map((t) => t.address).join("\n");
      chat.value = (watch?.targets ?? []).filter((t) => t.medium === "google_chat").map((t) => t.address).join("\n");
      const last = !watch ? "" : watch.list_error ? `The last reading failed: ${watch.list_error}.` :
        `Followed now: ${followed(watch.branches)}.` + (watch.list_note ? `  ${watch.list_note}.` : "");
      show(read, last);
      show(preview, "");
      say("");
      stop.hidden = !watch;
      send.textContent = watch ? "Save" : "Watch";
      dialog.showModal();
    },
  };
})();

// One project among the choices.
function projectOption(p) {
  const o = document.createElement("option");
  o.value = p.slug;
  o.textContent = p.name === p.slug || !p.slug ? p.name : `${p.name} (${p.slug})`;
  return o;
}

// What goes in a project the reader may add to: the projects where they may add branches,
// or upload SBOMs, offered only when there is a choice.  An admin may leave it unassigned.
// The dialogs wait for this before they start on a row's project, and take its name from
// projectNames, since an option's text carries the slug as well.
const projectNames = new Map();
const projectChoices = (async () => {
  const me = await whoami;
  for (const select of document.querySelectorAll("select.project-choice")) {
    const projects = await projectsWith(select.dataset.permission);
    for (const p of projects) projectNames.set(p.slug, p.name);
    if (me && me.admin) projects.unshift({slug: "", name: "unassigned, for now"});
    select.replaceChildren(...projects.map(projectOption));
    select.closest(".project-field").hidden = projects.length < 2;
  }
})();
