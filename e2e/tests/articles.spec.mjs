// The articles page counts the articles read.
import {test, expect} from "@playwright/test";
import {consoleErrors} from "./helpers.mjs";

test("the articles page counts the articles read", async ({page}) => {
  const errors = consoleErrors(page);
  await page.goto("/articles");
  await expect(page.getByRole("heading", {name: /^Articles read: \d+$/})).toBeVisible();
  expect(errors).toEqual([]);
});
