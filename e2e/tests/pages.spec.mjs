// Every page opens with nothing reported in its console, in each theme, and at a phone's
// width fits it without scrolling sideways.  A page named with #tab= opens on that tab, so
// that a tab the server does not show cannot pass as the page's first.
import {test, expect} from "@playwright/test";
import {consoleErrors} from "./helpers.mjs";
import {SUBJECT, VERSION} from "../seed.mjs";

const SETTINGS_TABS = ["repositories", "registries", "models", "articles", "webhooks", "mcp"];

const PAGES = [
  "/dashboard", "/threats", "/graph", "/inventory", "/machines", "/ask", "/research", "/advisories",
  "/articles", "/reports/weekly", "/access", "/settings", "/api", "/glossary",
  ...SETTINGS_TABS.map((tab) => `/settings#tab=${tab}`),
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
      const tab = new URLSearchParams(path.split("#")[1] ?? "").get("tab");
      if (tab) {
        await expect(page.locator(`[role="tab"][data-tab="${tab}"]`)).toHaveAttribute("aria-selected", "true");
      }
      expect(errors).toEqual([]);
      const overflow = await page.evaluate(() =>
        document.documentElement.scrollWidth - document.documentElement.clientWidth);
      expect(overflow).toBeLessThanOrEqual(0);
    });
  }
}
