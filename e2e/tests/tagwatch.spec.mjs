// The dialog that watches a repository's tags, opened from the dashboard's bar and from the
// settings page: rules are added and removed, previewed, saved, and the watch is stopped.
//
// The tests have no git server.  The repository's address, git.example.org, leads to none, so
// the server can never read its tags, and two things follow:
// - saving a watch succeeds, but the dialog reports that the tags could not be read;
// - a preview could only fail, so the tests answer that request themselves, with made-up tags.
import {test, expect} from "@playwright/test";
import {consoleErrors} from "./helpers.mjs";

const REPOSITORY = "tagged-lib";
const ADDRESS = "git@git.example.org:team/tagged-lib.git";

async function call(base, method, path, body) {
  const res = await fetch(base + path, {method, headers: {"Content-Type": "application/json"},
    body: body === undefined ? undefined : JSON.stringify(body)});
  if (!res.ok && res.status !== 409) {
    throw new Error(`${method} ${path}: ${res.status} ${await res.text()}`);
  }
  return res;
}

// The repository, and a branch of it a pipeline asked for, whose check fails at once.
test.beforeAll(async ({}, info) => {
  const base = info.project.use.baseURL;
  await call(base, "POST", "/v1/settings/repositories", {address: ADDRESS, method: "ssh", name: REPOSITORY});
  await call(base, "POST", "/v1/checks", {repository: ADDRESS, branch: "main"});
});

for (const scheme of ["light", "dark"]) {
  test(`a repository's tags are watched by rules, in the ${scheme} theme`, async ({page}) => {
    await page.emulateMedia({colorScheme: scheme});
    const errors = consoleErrors(page);
    const previewed = [];
    await page.route(`**/v1/tag-watches/${REPOSITORY}/preview`, async (route) => {
      previewed.push(route.request().postDataJSON());
      await route.fulfill({json: {followed: ["v2.1.0", "v2.0.3"], note: "", tags: 7}});
    });
    await page.goto("/dashboard");
    // No branch's menu offers it: the watch is the repository's.
    await expect(page.locator("button.tag-watch")).toHaveCount(0);
    await page.locator("#tag-open").click();

    const dialog = page.locator("#tag-watcher");
    await expect(dialog).toBeVisible();
    await expect(dialog.locator("#tag-repository")).toHaveValue(REPOSITORY);
    await expect(dialog.locator(".tag-rule")).toHaveCount(1);

    // A second rule, then taken away; with none left, the dialog asks for one.
    await dialog.locator("#tag-add-rule").click();
    await expect(dialog.locator(".tag-rule")).toHaveCount(2);
    for (let n = 2; n > 0; n--) {
      await dialog.locator(".tag-rule").last().getByRole("button", {name: "remove"}).click();
      await expect(dialog.locator(".tag-rule")).toHaveCount(n - 1);
    }
    await dialog.locator("#tag-preview").click();
    await expect(dialog.locator("#tag-error")).toHaveText("Give at least one rule.");

    await dialog.locator("#tag-add-rule").click();
    const rule = dialog.locator(".tag-rule");
    await expect(rule.locator(".rule-pattern")).toHaveAttribute("placeholder", /v\$X\.\$Y\.\$Z/);
    await rule.locator(".rule-pattern").fill("v$X.$Y.$Z");
    await rule.locator(".rule-range").fill(">=2.0.0");
    await rule.locator(".rule-latest").fill("2");
    await rule.locator(".rule-per").selectOption("minor");
    await dialog.locator("#tag-preview").click();
    await expect(dialog.locator("#tag-preview-what")).toHaveText(
      "Of the 7 tags, these would be followed: v2.1.0, v2.0.3.");
    expect(previewed[0].rules).toEqual([{pattern: "v$X.$Y.$Z", range: ">=2.0.0", latest: 2, per: "minor", prereleases: false}]);

    const overflow = await page.evaluate(() =>
      document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow).toBeLessThanOrEqual(0);

    // The host does not answer: the watch is kept, and says so.
    await dialog.locator("#tag-send").click();
    await expect(dialog.locator("#tag-error")).toContainText("Kept, but the tags could not be read");
    await expect(dialog.locator("#tag-stop")).toBeVisible();
    expect(errors).toEqual([]);

    // Opened again, the dialog shows the rules kept, and the watch is stopped.
    await page.reload();
    await page.locator("#tag-open").click();
    await expect(dialog.locator(".rule-range")).toHaveValue(">=2.0.0");
    await expect(dialog.locator("#tag-read")).toContainText("The last reading failed");
    await dialog.locator("#tag-stop").click();
    await expect(page.locator("#confirm-go")).toHaveText("Stop watching");
    await page.locator("#confirm-go").click();
    const origin = new URL(page.url()).origin;
    await expect.poll(async () => (await (await call(origin, "GET", "/v1/tag-watches")).json()).tag_watches.length)
      .toBe(0);
    expect(errors).toEqual([]);
  });
}

// The dashboard's bar opens the dialog on a repository chosen there, its own branches aside.
test("a repository's tags are watched from the dashboard's bar", async ({page}) => {
  const errors = consoleErrors(page);
  await page.goto("/dashboard");
  await page.locator("#tag-open").click();
  const dialog = page.locator("#tag-watcher");
  await expect(dialog).toBeVisible();
  await expect(dialog.locator("#tag-repository")).toHaveValue(REPOSITORY);
  await expect(dialog.locator("#tag-title")).toHaveText(`Watch the tags of ${REPOSITORY}`);
  await expect(dialog.locator(".tag-rule")).toHaveCount(1);
  const overflow = await page.evaluate(() =>
    document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);
  await dialog.locator("#tag-cancel").click();
  await expect(dialog).toBeHidden();
  expect(errors).toEqual([]);
});

// The settings page opens the same dialog from a repository added by hand.
test("a repository added by hand opens its tag watch from the settings", async ({page}) => {
  const errors = consoleErrors(page);
  await page.route(`**/v1/tag-watches/${REPOSITORY}/preview`,
    (route) => route.fulfill({json: {followed: ["v1.0.0"], note: "", tags: 1}}));
  await page.goto("/settings#tab=repositories");
  const row = page.locator(`tr.manual-repository[data-name="${REPOSITORY}"]`);
  await row.locator("button.tag-watch").click();
  const dialog = page.locator("#tag-watcher");
  await expect(dialog).toBeVisible();
  await expect(dialog.locator("#tag-title")).toHaveText(`Watch the tags of ${REPOSITORY}`);
  await expect(dialog.locator(".tag-rule")).toHaveCount(1);
  await dialog.locator("#tag-preview").click();
  await expect(dialog.locator("#tag-preview-what")).toHaveText("Of the 1 tags, these would be followed: v1.0.0.");
  const overflow = await page.evaluate(() =>
    document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);
  await dialog.locator("#tag-cancel").click();
  await expect(dialog).toBeHidden();
  expect(errors).toEqual([]);
});
