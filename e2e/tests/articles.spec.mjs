// The articles page counts the articles read, and the settings page's articles tab keeps how
// they are cleaned up and cleans them up now, after asking.
import {test, expect} from "@playwright/test";
import {consoleErrors} from "./helpers.mjs";

test("the articles page counts the articles read", async ({page}) => {
  const errors = consoleErrors(page);
  await page.goto("/articles");
  await expect(page.getByRole("heading", {name: /^Articles read: \d+$/})).toBeVisible();
  expect(errors).toEqual([]);
});

test("the articles' cleanup is kept, and run now after asking", async ({page}) => {
  const errors = consoleErrors(page);
  // Each width's run starts from no bound, whatever the one before it saved.
  const reset = await page.request.put("/v1/settings/articles/cleanup", {data: {keep_days: 0, keep_articles: 0, keep_mb: 0}});
  expect(reset.ok()).toBe(true);
  await page.goto("/settings#tab=articles");
  const form = page.locator("#article-cleanup");
  await expect(form).toBeVisible();
  await expect(page.locator("#clean-up-now")).toBeDisabled();

  await form.locator("input[name=keep_days]").fill("90");
  await form.locator("input[name=keep_mb]").fill("500");
  const saved = page.waitForResponse((r) => r.url().endsWith("/v1/settings/articles/cleanup") && r.request().method() === "PUT");
  await form.locator("button[type=submit]").click();
  expect((await saved).ok()).toBe(true);
  // The page reads the settings again, kept, and the tab with them.
  await expect(form.locator("input[name=keep_days]")).toHaveValue("90");
  await expect(form.locator("input[name=keep_articles]")).toHaveValue("");
  await expect(form.locator("input[name=keep_mb]")).toHaveValue("500");

  const now = page.locator("#clean-up-now");
  await expect(now).toBeEnabled();
  await now.click();
  const dialog = page.locator("#confirm");
  await expect(dialog).toBeVisible();
  await page.locator("#confirm-cancel").click();
  await expect(dialog).toBeHidden();

  await now.click();
  const cleaned = page.waitForResponse((r) => r.url().endsWith("/v1/articles/cleanup"));
  await page.locator("#confirm-go").click();
  expect((await cleaned).ok()).toBe(true);
  // The page reads the settings again, the bounds kept.
  await expect(page.locator("#article-cleanup input[name=keep_days]")).toHaveValue("90");
  expect(errors).toEqual([]);
});
