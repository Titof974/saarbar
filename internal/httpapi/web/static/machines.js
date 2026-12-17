// The machines page: add a machine, show the command it reports with, give one a new token,
// and remove one.  The command holds a token the server shows once, so the dialog showing it
// stays open until it is closed, and says when the machine has reported and what its check
// found.  Closing it loads the page again, which the server renders with the machine's row.
(() => {
  const dialog = document.getElementById("machine-command");
  const named = document.getElementById("command-machine");
  const once = document.getElementById("command-once");
  const daily = document.getElementById("command-daily");
  const warning = document.getElementById("command-warning");
  const status = document.getElementById("command-status");
  const open = document.getElementById("command-open");
  for (const block of dialog.querySelectorAll(".code")) copyable(block);
  let watching = null;

  // A machine is named as the dashboard names it, repository/branch.
  const nameOf = (m) => `${m.branch.repository}/${m.branch.branch}`;
  const pathOf = (repository, branch) => `${encodeURIComponent(repository)}/${encodeURIComponent(branch)}`;

  // What the machine's last check found, in words.
  const found = (counts) => {
    const levels = ["critical", "high", "medium", "low", "unknown"].filter((l) => counts[l] > 0);
    return levels.length ? levels.map((l) => `${counts[l]} ${l === "unknown" ? "unrated" : l}`).join(", ") : "no vulnerability";
  };

  // Every few seconds, whether the machine has reported since the command was shown, and
  // once its check is over, what it found.  before is the time of the report it had then.
  const watch = (machine, before) => {
    clearInterval(watching);
    status.textContent = "Waiting for the machine to report…";
    open.hidden = true;
    watching = setInterval(async () => {
      let said;
      try {
        said = await apiCall("GET", "/v1/machines");
      } catch {
        return; // The next try says.
      }
      const m = said.machines.find((x) => nameOf(x) === machine);
      if (!m?.report || m.report.uploaded_at === before) return;
      const reported = `${m.report.uploaded_by} reported ${m.report.components} source packages of ${m.report.name} ${m.report.version}`;
      const check = m.latest?.status;
      if (check === "succeeded") {
        status.textContent = `${reported}, and the check found ${found(m.latest.counts)}.`;
      } else if (check === "failed") {
        status.textContent = `${reported}, and the check failed: ${m.latest.error ?? "see its page"}.`;
      } else {
        status.textContent = `${reported}; the check is under way…`;
        return;
      }
      open.href = `/dashboard/${pathOf(m.branch.repository, m.branch.branch)}`;
      open.hidden = false;
      clearInterval(watching);
    }, 4000);
  };

  // show opens the dialog on a token just made.
  const show = (made, before) => {
    named.textContent = made.machine;
    once.textContent = made.command;
    daily.textContent = made.daily_command;
    // Over http the token crosses the network in clear: the commands are still given, under
    // the server's warning.
    warning.textContent = made.warning ?? "";
    warning.hidden = !made.warning;
    dialog.showModal();
    watch(made.machine, before);
  };
  document.getElementById("command-close").addEventListener("click", () => dialog.close());
  dialog.addEventListener("close", () => {
    clearInterval(watching);
    location.reload();
  });

  // Adding a machine: the projects where the reader may upload SBOMs, offered only when there
  // is a choice, and for an admin leaving it in none.
  const adder = document.getElementById("machine-adder");
  if (adder) {
    const form = document.getElementById("machine-form");
    const project = document.getElementById("machine-project");
    const error = document.getElementById("machine-error");
    const say = (message) => { error.textContent = message; error.hidden = !message; };
    (async () => {
      const me = await whoami;
      const projects = await projectsWith(project.dataset.permission);
      if (me?.admin) projects.unshift({slug: "", name: "unassigned, for now"});
      project.replaceChildren(...projects.map((p) => make("option", {value: p.slug,
        text: p.name === p.slug || !p.slug ? p.name : `${p.name} (${p.slug})`})));
      project.closest(".project-field").hidden = projects.length < 2;
    })();
    document.getElementById("machine-open").addEventListener("click", () => {
      say("");
      adder.showModal();
    });
    document.getElementById("machine-cancel").addEventListener("click", () => adder.close());
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const done = busy(form, "adding…");
      say("");
      try {
        const said = await apiCall("POST", "/v1/machines", {
          name: document.getElementById("machine-name").value.trim(),
          environment: document.getElementById("machine-environment").value.trim(),
          project: project.value,
        });
        adder.close();
        show(said.made, undefined);
      } catch (err) {
        say(err.message);
      } finally {
        done();
      }
    });
  }

  // A machine's row: a new command, which stops the one before, and removing it.
  document.querySelector("table.machines").addEventListener("click", async (e) => {
    const button = e.target.closest("button");
    const row = button?.closest("tr[data-repository]");
    if (!row) return;
    const {repository, branch, reported} = row.dataset;
    const name = `${repository}/${branch}`;
    if (button.classList.contains("new-token")) {
      const yes = await confirmAction({title: ["Make a new command for ", {name}, "?"],
        detail: "Its token stops working at once: a daily job installed with it fails until the new command is run as root.",
        action: "Make it", danger: false});
      if (!yes) return;
      const done = busy(button);
      try {
        const said = await apiCall("POST", `/v1/machines/${pathOf(repository, branch)}/token`);
        show(said.made, reported);
      } catch (err) {
        notice(err.message);
      } finally {
        done();
      }
    } else if (button.classList.contains("remove-machine")) {
      const yes = await confirmAction({title: ["Remove ", {name}, "?"],
        detail: "Its checks and findings go with it, and its token stops working.", action: "Remove"});
      if (yes) await changeThenReload("DELETE", `/v1/vulns/${pathOf(repository, branch)}`, undefined, button);
    }
  });
})();
