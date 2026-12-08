// The examples call the address the browser reached, which the server can only guess at
// behind a proxy, and each one has a button that copies it.
(() => {
  for (const span of document.querySelectorAll(".docs .origin")) {
    span.textContent = location.origin;
  }
  for (const block of document.querySelectorAll(".docs .code")) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "btn copy";
    button.textContent = "copy";
    button.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(block.querySelector("pre").textContent);
        button.textContent = "copied";
      } catch {
        button.textContent = "not copied";
      }
      setTimeout(() => { button.textContent = "copy"; }, 1500);
    });
    block.append(button);
  }
})();

// A signed-in person makes the token an agent connects with, sees the commands that carry
// it once, and lists and revokes their tokens.  The token itself is never read back.
(() => {
  const form = document.getElementById("token-form");
  if (!form) return;
  const rows = document.getElementById("tokens");
  const none = document.getElementById("no-tokens");
  const made = document.getElementById("token-made");
  const endpoint = `${location.origin}/mcp`;

  const call = apiCall;

  function cell(child) {
    const td = document.createElement("td");
    if (typeof child === "string") td.textContent = child;
    else if (child) td.append(child);
    return td;
  }

  function when(iso) {
    if (!iso) return "never";
    const t = document.createElement("time");
    t.dateTime = iso;
    t.textContent = showDate(iso);
    return t;
  }

  async function list() {
    const {tokens} = await call("GET", "/v1/tokens");
    none.hidden = tokens.length > 0;
    rows.replaceChildren(...tokens.map((t) => {
      const tr = document.createElement("tr");
      const hint = document.createElement("code");
      hint.textContent = `${t.hint}…`;
      const revoke = make("button", {type: "button", class: "link destructive", text: "revoke"});
      revoke.addEventListener("click", async () => {
        if (!await confirmAction({title: ["Revoke ", {name: t.name}, "?"],
          detail: "An agent using it is shut out at once.", action: "Revoke"})) return;
        try {
          await call("DELETE", `/v1/tokens/${t.id}`);
          await list();
        } catch (e) {
          notice(e.message);
        }
      });
      tr.append(cell(t.name), cell(hint), cell(when(t.created_at)), cell(when(t.last_used_at)), cell(revoke));
      return tr;
    }));
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const back = busy(form, "making…");
    try {
      const {token} = await call("POST", "/v1/tokens", {name: form.elements.name.value});
      document.getElementById("connect-claude").textContent =
        `claude mcp add --transport http --scope user saarbar ${endpoint} --header "Authorization: Bearer ${token}"`;
      document.getElementById("connect-codex").textContent =
        `[mcp_servers.saarbar]\nurl = "${endpoint}"\nbearer_token_env_var = "SAARBAR_TOKEN"`;
      document.getElementById("connect-codex-env").textContent = `export SAARBAR_TOKEN=${token}`;
      made.hidden = false;
      form.reset();
      await list();
      made.scrollIntoView({block: "nearest"});
    } catch (e) {
      notice(e.message);
    } finally {
      back();
    }
  });

  list().catch((e) => notice(e.message));
})();
