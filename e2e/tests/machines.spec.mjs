// The machines page shows the commands a machine reports with, and above them the server's
// warning when they reach it over http.  The tests' server listens on a loopback address,
// which is never warned of: the answer making the machine is given here.
import {test, expect} from "@playwright/test";
import {consoleErrors} from "./helpers.mjs";

const made = (warning) => ({
  machine: "web-01/production",
  token: "sbrm_example",
  script_url: "http://saarbar.example.org/v1/machines/web-01/production/script",
  command: "printf … | curl -fsS -K - 'http://saarbar.example.org/v1/machines/web-01/production/script' | sh",
  daily_command: "printf … | curl -fsS -K - 'http://saarbar.example.org/v1/machines/web-01/production/script' | sudo sh -s daily",
  ...(warning ? {warning} : {}),
});

for (const warning of ["These commands reach the server over http: the machine's token crosses the network in clear.", ""]) {
  test(`a machine's commands ${warning ? "over http are warned of" : "over https are not"}`, async ({page}) => {
    const errors = consoleErrors(page);
    await page.route("**/v1/machines", async (route) => {
      if (route.request().method() !== "POST") return route.continue();
      await route.fulfill({status: 201, json: {made: made(warning)}});
    });
    await page.goto("/machines");
    await page.locator("#machine-open").click();
    await page.locator("#machine-name").fill("web-01");
    await page.locator("#machine-form button[type=submit]").click();
    await expect(page.locator("#command-daily")).toContainText("sudo sh -s daily");
    const shown = page.locator("#command-warning");
    if (warning) {
      await expect(shown).toBeVisible();
      await expect(shown).toHaveText(warning);
    } else {
      await expect(shown).toBeHidden();
    }
    const overflow = await page.evaluate(() =>
      document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow).toBeLessThanOrEqual(0);
    expect(errors).toEqual([]);
  });
}

// A machine's findings open its check, as a branch's do on the repositories page.  The
// machine is made and reports through the API, as the script would, with an Alpine system:
// the stand-in scanner finds nothing there, and the check's counts are still shown.
test("a machine's findings open its check", async ({page, request}, info) => {
  const errors = consoleErrors(page);
  const name = `vm-edge-${info.project.name}`;
  const res = await request.post("/v1/machines", {data: {name, environment: "e2e", project: "shop"}});
  expect(res.status()).toBe(201);
  const {made} = await res.json();
  const report = await request.post(made.script_url.replace(/\/script$/, "/report"), {
    headers: {Authorization: `Bearer ${made.token}`, "Content-Type": "text/plain"},
    data: "# saarbar machine report 1\nhostname: edge.example.org\n[os-release]\nID=alpine\n" +
      "VERSION_ID=3.20.3\nPRETTY_NAME=\"Alpine Linux v3.20\"\n[apk]\nP:musl\nV:1.2.5-r0\nA:x86_64\no:musl\n\n",
  });
  expect(report.ok()).toBe(true);

  await page.goto("/machines");
  const row = page.locator(`tr[data-repository="${name}"]`);
  await row.locator(".counts").click();
  await expect(page).toHaveURL(new RegExp(`/dashboard/${name}/e2e#check=\\d+$`));
  expect(errors).toEqual([]);
});
