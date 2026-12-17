// Every page opens with nothing reported in its console, in each theme, and at a phone's
// width fits it without scrolling sideways.
import {test, expect} from "@playwright/test";
import {consoleErrors} from "./helpers.mjs";
import {SUBJECT, VERSION} from "../seed.mjs";

const PAGES = [
  "/dashboard", "/threats", "/graph", "/inventory", "/ask", "/research", "/advisories",
  "/articles", "/reports/weekly", "/access", "/settings", "/settings#tab=registries", "/api", "/glossary",
  `/dashboard/${SUBJECT}/${VERSION}`, `/dashboard/${SUBJECT}/${VERSION}/sbom`,
];

for (const scheme of ["light", "dark"]) {
  for (const path of PAGES) {
    test(`${path} in the ${scheme} theme`, async ({page}) => {
      await page.emulateMedia({colorScheme: scheme});
      const errors = consoleErrors(page);
      const res = await page.goto(path);
      expect(res.status()).toBe(200);
      await page.waitForLoadState("networkidle");
      expect(await page.evaluate(() => document.documentElement.dataset.theme)).toBe(scheme);
      expect(errors).toEqual([]);
      const overflow = await page.evaluate(() =>
        document.documentElement.scrollWidth - document.documentElement.clientWidth);
      expect(overflow).toBeLessThanOrEqual(0);
    });
  }
}
