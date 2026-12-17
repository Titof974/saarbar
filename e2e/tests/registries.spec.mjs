// The settings page's registries tab sends the projects ticked for a login, which reads the
// images of those projects alone, and ticks a login's own projects when it is changed.
import {test, expect} from "@playwright/test";
import {PROJECT} from "../seed.mjs";
import {consoleErrors} from "./helpers.mjs";

test("a registry's login is kept for the projects ticked", async ({page}) => {
  const errors = consoleErrors(page);
  // No registry answers the tests' server, which would check the login against it: the
  // request is answered here, once read.
  const sent = [];
  await page.route("**/v1/settings/registries/**", async (route) => {
    sent.push(route.request().postDataJSON());
    await route.fulfill({json: {encryption: true, registries: []}});
  });
  await page.goto("/settings#tab=registries");
  const form = page.locator("#registry-login");
  await expect(form).toBeVisible();
  await form.locator("input[name=host]").fill("registry.example.org");
  await form.locator("input[name=username]").fill("robot");
  await form.locator("input[name=secret]").fill("example-token");
  await form.locator(`input[name=projects][value="${PROJECT}"]`).check();
  await form.locator("button[type=submit]").click();
  await expect.poll(() => sent.length).toBe(1);
  expect(sent[0]).toEqual({username: "robot", secret: "example-token", projects: [PROJECT]});
  expect(errors).toEqual([]);
});
