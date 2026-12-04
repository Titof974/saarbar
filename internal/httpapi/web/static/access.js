// Each change is made through the API and the page loaded again, so what it shows is what
// the server holds.
(() => {
  async function call(method, path, body) {
    const r = await fetch(path, {method, credentials: 'same-origin',
      headers: body ? {'Content-Type': 'application/json'} : {}, body: body ? JSON.stringify(body) : undefined});
    if (!r.ok) {
      const answer = await r.json().catch(() => ({}));
      notice(answer.error || `${method} failed: ${r.status}`);
      return;
    }
    location.reload();
  }
  const enc = encodeURIComponent;
  const on = (selector, event, f) => { for (const el of document.querySelectorAll(selector)) el.addEventListener(event, f); };
  document.getElementById("add-user").addEventListener("submit", (e) => {
    e.preventDefault();
    call("PUT", `/v1/users/${enc(e.target.login.value.trim())}`);
  });
  on(".remove-user", "click", (e) => {
    const login = e.target.dataset.login;
    if (confirm(`Stop letting ${login} in, taking back their roles and groups?`)) call("DELETE", `/v1/users/${enc(login)}`);
  });
  on(".admin", "click", (e) => {
    const login = e.target.dataset.login;
    if (confirm(`Make ${login} an admin, who sees and manages everything?`)) call("PUT", `/v1/admins/${enc(login)}`);
  });
  on(".unadmin", "click", (e) => call("DELETE", `/v1/admins/${enc(e.target.dataset.login)}`));

  // A role's boxes are ticked from its permissions, which the template lists in a data block.
  const held = JSON.parse(document.getElementById("roles-data").textContent);
  for (const row of document.querySelectorAll("tr.role")) {
    const role = held.find((r) => r.name === row.dataset.role);
    for (const box of row.querySelectorAll("input[type=checkbox]")) box.checked = role.permissions.includes(box.value);
    const permissions = () => [...row.querySelectorAll("input:checked")].map((b) => b.value);
    row.querySelector(".save-role").addEventListener("click", () =>
      call("PUT", `/v1/roles/${enc(row.dataset.role)}`, {description: row.dataset.description, permissions: permissions()}));
    row.querySelector(".delete-role").addEventListener("click", () => {
      if (confirm(`Delete the role ${row.dataset.role}?`)) call("DELETE", `/v1/roles/${enc(row.dataset.role)}`);
    });
  }
  document.getElementById("add-role").addEventListener("submit", (e) => {
    e.preventDefault();
    call("PUT", `/v1/roles/${enc(e.target.name.value.trim())}`, {description: e.target.description.value.trim(), permissions: ["read"]});
  });

  for (const section of document.querySelectorAll("section.group")) {
    const group = enc(section.dataset.group);
    section.querySelector(".add-member").addEventListener("submit", (e) => {
      e.preventDefault();
      call("PUT", `/v1/groups/${group}/members/${enc(e.target.login.value.trim())}`);
    });
    for (const b of section.querySelectorAll(".remove-member")) {
      b.addEventListener("click", () => call("DELETE", `/v1/groups/${group}/members/${enc(b.dataset.login)}`));
    }
    section.querySelector(".delete-group").addEventListener("click", () => {
      if (confirm(`Delete the group ${section.dataset.group}, with the roles given to it?`)) call("DELETE", `/v1/groups/${group}`);
    });
  }
  document.getElementById("add-group").addEventListener("submit", (e) => {
    e.preventDefault();
    call("POST", "/v1/groups", {name: e.target.name.value.trim(), description: e.target.description.value.trim()});
  });

  on(".revoke", "click", (e) => {
    if (confirm("Take this role back?")) call("DELETE", `/v1/grants/${e.target.dataset.grant}`);
  });
  document.getElementById("add-grant").addEventListener("submit", (e) => {
    e.preventDefault();
    const f = e.target, login = f.login.value.trim(), group = f.group ? f.group.value : "";
    if (!login === !group) { notice("Give the role to a login or to a group."); return; }
    call("POST", "/v1/grants", {role: f.role.value, login, group});
  });
})();
