// Watching a git repository's tags: rules that take a version out of each tag's name and keep
// some, read from the repository as soon as the watch is saved, the answer saying what they
// selected.  A preview reads them without keeping anything.  The dashboard opens the dialog
// from a git branch's menu, and the settings page from a repository added by hand: both pages
// load this file, before their own, which call tagWatch.edit with the repository's name.  From
// the dashboard's bar, the dialog offers the repositories to choose from, and shows the watch of
// the one chosen.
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
      placeholder: "v$X.$Y.$Z, or empty for any version", value: rule.pattern ?? ""});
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

  // Shows the watch of a repository's tags, to change or to stop, or a new one; with the
  // repositories to choose from when choosing says so.
  const edit = async (name, choosing = false) => {
    // The listing rather than the watch itself, which answers 404 for a repository not
    // watched yet: that is no failure, and the console would say it was.
    let watch;
    try {
      watch = (await apiCall("GET", "/v1/tag-watches")).tag_watches.find((w) => w.repository === name);
    } catch (err) {
      notice(`Cannot read the tag watch of ${name}: ${err.message}`);
      return;
    }
    const field = $("tag-repository-field");
    if (field) {
      field.hidden = !choosing;
      if (choosing) $("tag-repository").value = name;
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
    if (!dialog.open) dialog.showModal();
  };
  $("tag-repository")?.addEventListener("change", (e) => edit(e.target.value, true));
  $("tag-open")?.addEventListener("click", () => edit($("tag-repository").value, true));
  return {edit};
})();
