// A decision is recorded through the API and the page loaded again, so what it shows is
// what the server holds.  An override names a maturity and may name an impact; only a
// dismissal takes an end day; a confirmation of exploitation reaches the branch alone.
// bindTriage sets up the forms under a root: the page's at once, and those of a part of
// the page fetched later, as a threat's line on the threats page unfolds.
function bindTriage(root) {
  for (const form of root.querySelectorAll(".triage-form")) {
    const action = form.querySelector('[name="action"]');
    const scope = form.querySelector('[name="scope"]');
    const show = () => {
      for (const el of form.querySelectorAll(".override-only")) el.hidden = action.value !== "override";
      for (const el of form.querySelectorAll(".dismiss-only")) el.hidden = action.value !== "dismiss";
      scope.hidden = !["dismiss", "false_positive", "override", "reopen"].includes(action.value);
    };
    action.addEventListener("change", show);
    show();
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const data = new FormData(form);
      const body = {repository: form.dataset.repository, branch: form.dataset.branch,
        threat: form.dataset.threat, action: data.get("action"), reason: data.get("reason").trim()};
      if (!scope.hidden) body.scope = data.get("scope");
      if (body.action === "dismiss" && data.get("until")) body.until = data.get("until");
      if (body.action === "override") {
        body.maturity = data.get("maturity");
        if (data.get("impact")) body.impact = data.get("impact");
      }
      const r = await fetch("/v1/threats/triage", {method: "POST", credentials: "same-origin",
        headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
      if (!r.ok) {
        const answer = await r.json().catch(() => ({}));
        notice(answer.error || `recording failed: ${r.status}`);
        return;
      }
      location.reload();
    });
  }
}
bindTriage(document);
