// Each change is made through the API and the page loaded again, so what it shows is what
// the server holds.  A change that takes something away asks first, in the page's dialog.
(() => {
  const enc = encodeURIComponent;
  const on = (selector, f) => {
    for (const el of document.querySelectorAll(selector)) el.addEventListener("click", () => f(el));
  };
  const submit = (form, f) => form.addEventListener("submit", (e) => {
    e.preventDefault();
    f(form);
  });
  // Asks, then makes the change, the button grey while it is under way.
  const askThen = async (button, question, method, path, body) => {
    if (await confirmAction(question)) changeThenReload(method, path, body, button);
  };

  submit(document.getElementById("add-user"), (f) =>
    changeThenReload("PUT", `/v1/users/${enc(f.login.value.trim())}`, undefined, f));
  on(".remove-user", (b) => askThen(b, {
    title: ["Stop letting ", {name: b.dataset.login}, " in?"],
    detail: "Their roles, their groups and their admin are taken back with them.", action: "Remove",
  }, "DELETE", `/v1/users/${enc(b.dataset.login)}`));
  on(".admin", (b) => askThen(b, {
    title: ["Make ", {name: b.dataset.login}, " an admin?"],
    detail: "An admin sees every project and manages it all.", action: "Make admin", danger: false,
  }, "PUT", `/v1/admins/${enc(b.dataset.login)}`));
  on(".unadmin", (b) => askThen(b, {
    title: [{name: b.dataset.login}, " is no longer an admin?"],
    detail: "They keep the roles given to them, and see only the projects those reach.", action: "Take back",
  }, "DELETE", `/v1/admins/${enc(b.dataset.login)}`));

  // A role's boxes are ticked from its permissions, which the template lists in a data block.
  const held = JSON.parse(document.getElementById("roles-data").textContent);
  for (const row of document.querySelectorAll("tr.role")) {
    const role = held.find((r) => r.name === row.dataset.role);
    for (const box of row.querySelectorAll("input[type=checkbox]")) box.checked = role.permissions.includes(box.value);
    const permissions = () => [...row.querySelectorAll("input:checked")].map((b) => b.value);
    const save = row.querySelector(".save-role");
    save.addEventListener("click", () => changeThenReload("PUT", `/v1/roles/${enc(row.dataset.role)}`,
      {description: row.dataset.description, permissions: permissions()}, save));
    const remove = row.querySelector(".delete-role");
    remove.addEventListener("click", () => askThen(remove, {
      title: ["Delete the role ", {name: row.dataset.role}, "?"],
      detail: "Wherever it is given, it is taken back.",
    }, "DELETE", `/v1/roles/${enc(row.dataset.role)}`));
  }
  submit(document.getElementById("add-role"), (f) => changeThenReload("PUT", `/v1/roles/${enc(f.name.value.trim())}`,
    {description: f.description.value.trim(), permissions: ["read"]}, f));

  for (const section of document.querySelectorAll("section.group")) {
    const name = section.dataset.group, group = enc(name);
    submit(section.querySelector(".add-member"), (f) =>
      changeThenReload("PUT", `/v1/groups/${group}/members/${enc(f.login.value.trim())}`, undefined, f));
    for (const b of section.querySelectorAll(".remove-member")) {
      b.addEventListener("click", () => askThen(b, {
        title: ["Take ", {name: b.dataset.login}, " out of ", {name}, "?"],
        detail: "They lose the roles the group is given, unless given them otherwise.", action: "Take out",
      }, "DELETE", `/v1/groups/${group}/members/${enc(b.dataset.login)}`));
    }
    const remove = section.querySelector(".delete-group");
    remove.addEventListener("click", () => askThen(remove, {
      title: ["Delete the group ", {name}, "?"],
      detail: "The roles given to it are taken back from its members.",
    }, "DELETE", `/v1/groups/${group}`));
  }
  submit(document.getElementById("add-group"), (f) => changeThenReload("POST", "/v1/groups",
    {name: f.name.value.trim(), description: f.description.value.trim()}, f));

  on(".revoke", (b) => askThen(b, {title: "Take this role back?",
    detail: "Someone left with no role still signs in, and sees nothing, until an admin removes them from the users.", action: "Take back"},
    "DELETE", `/v1/grants/${b.dataset.grant}`));
  submit(document.getElementById("add-grant"), (f) => {
    const login = f.login.value.trim(), group = f.group ? f.group.value : "";
    if (!login === !group) { notice("Give the role to a login or to a group."); return; }
    changeThenReload("POST", "/v1/grants", {role: f.role.value, login, group}, f);
  });
})();
