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
