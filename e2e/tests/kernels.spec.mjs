// A machine whose SBOM lists its kernel says, above its findings, that the kernel was left
// out of the scan: nothing found on it is not nothing there.  The subjects made here come
// after the seeded one by name: the graph page opens on the first, which has to be in the graph.
import {test, expect} from "@playwright/test";
import {consoleErrors} from "./helpers.mjs";

const deb = (name, version) => ({type: "library", name, version,
  purl: `pkg:deb/ubuntu/${name}@${version}?distro=ubuntu-24.04`});
const upload = (request, subject, components) =>
  request.put(`/v1/vulns/${subject}/production/sbom?project=shop`, {data: {
    bomFormat: "CycloneDX", specVersion: "1.6", version: 1,
    components: [...components, {type: "library", name: "pkg-0", version: "1.0.0", purl: "pkg:npm/pkg-0@1.0.0"}]}});

test("a machine's kernel is said not to be scanned", async ({page, request}, info) => {
  const errors = consoleErrors(page);
  const subject = `vm-${info.project.name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`;
  const res = await upload(request, subject, [deb("linux", "6.8.0-124.124"), deb("linux", "6.8.0-155.155"), deb("bash", "5.2")]);
  expect(res.ok()).toBe(true);
  for (const colorScheme of ["light", "dark"]) {
    await page.emulateMedia({colorScheme});
    await page.goto(`/dashboard/${subject}/production`);
    const note = page.getByRole("note");
    await expect(note).toContainText("The kernel is not scanned: linux 6.8.0-124.124, linux 6.8.0-155.155.");
    const overflow = await page.evaluate(() =>
      document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow).toBeLessThanOrEqual(0);
  }
  expect(errors).toEqual([]);
});

test("a subject without a kernel is told nothing of one", async ({page}) => {
  await page.goto("/dashboard/shop-app/production");
  await expect(page.locator("#result h2")).toBeVisible();
  await expect(page.getByRole("note")).toHaveCount(0);
});
