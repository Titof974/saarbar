// The settings page's webhooks tab sends, with a forge's events, the hosts of its repositories
// typed beside it, which are all the forge's webhook acts for.
import {test, expect} from "@playwright/test";
import {consoleErrors} from "./helpers.mjs";

test("a forge's webhook is kept for the hosts typed", async ({page}) => {
  const errors = consoleErrors(page);
  // The change is answered here, once read, so that the server's own settings stay as the
  // other tests find them.
  const sent = [];
  await page.route("**/v1/settings/webhooks/incoming/gitea", async (route) => {
    sent.push(route.request().postDataJSON());
    await route.fulfill({json: {encryption: true, forges: [], outgoing: {hosts: []}}});
  });
  await page.goto("/settings#tab=webhooks");
  const row = page.locator('tr.incoming-webhook[data-forge="gitea"]');
  await expect(row).toBeVisible();
  await expect(row.locator("input[name=hosts]")).toHaveAttribute("placeholder", "gitea.example.org");
  await expect(page.locator('tr.incoming-webhook[data-forge="github"] input[name=hosts]')).toHaveAttribute("placeholder", "github.com");
  await row.locator("input[name=hosts]").fill("gitea.example.org, git.example.org");
  await row.locator(".save-incoming").click();
  await expect.poll(() => sent.length).toBe(1);
  expect(sent[0]).toEqual({events: ["push", "pull_request"], hosts: ["gitea.example.org", "git.example.org"], new_secret: false});
  expect(errors).toEqual([]);
});
