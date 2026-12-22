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

// The tests' server reads no catalog of exploited flaws: the count is given here.
test("the exploited flaws looked up on a kernel are counted", async ({page, request}, info) => {
  const subject = `vm-looked-${info.project.name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`;
  expect((await upload(request, subject, [deb("linux", "6.8.0-124.124")])).ok()).toBe(true);
  await page.route(`**/v1/vulns/${subject}/production/checks/*`, async (route) => {
    const response = await route.fetch();
    await route.fulfill({response, json: {...await response.json(), exploited_kernel_flaws_checked: 38}});
  });
  await page.goto(`/dashboard/${subject}/production`);
  await expect(page.getByRole("note")).toContainText("Only its 38 flaws known to be exploited are looked up.");
});

test("a subject without a kernel is told nothing of one", async ({page}) => {
  await page.goto("/dashboard/shop-app/production");
  await expect(page.locator("#result h2")).toBeVisible();
  await expect(page.getByRole("note")).toHaveCount(0);
});

// A machine that runs an older kernel than the last one installed.  The report is what the
// machine's script sends, let in by the token its making answered.
test("a machine due a reboot says so on both pages", async ({page, request}, info) => {
  const errors = consoleErrors(page);
  const name = `vm-rebooting-${info.project.name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`;
  const added = await request.post("/v1/machines", {data: {name}});
  expect(added.ok()).toBe(true);
  const {made} = await added.json();
  const dpkg = (pkg, version, source) => ["ii ", pkg, version, "amd64", source, version].join("\t");
  const sent = await request.post(`/v1/machines/${name}/production/report`, {
    headers: {Authorization: `Bearer ${made.token}`, "Content-Type": "text/plain", Accept: "text/plain"},
    data: ["# saarbar machine report 1", `hostname: ${name}`, "[os-release]", "ID=ubuntu", 'VERSION_ID="24.04"',
      'PRETTY_NAME="Ubuntu 24.04 LTS"', "[kernel]", "6.8.0-124-generic", "[dpkg]",
      dpkg("linux-image-6.8.0-124-generic", "6.8.0-124.124", "linux-signed"),
      dpkg("linux-image-6.8.0-155-generic", "6.8.0-155.155", "linux-signed"), ""].join("\n")});
  expect(sent.ok()).toBe(true);
  expect(await sent.text()).toContain("a reboot is due");
  for (const colorScheme of ["light", "dark"]) {
    await page.emulateMedia({colorScheme});
    await page.goto("/machines");
    await expect(page.locator(`tr[data-repository="${name}"]`)).toContainText("reboot due");
    await page.goto(`/dashboard/${name}/production`);
    await expect(page.locator("#reboot-due")).toContainText("6.8.0-155-generic was installed");
    const overflow = await page.evaluate(() =>
      document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow).toBeLessThanOrEqual(0);
  }
  expect(errors).toEqual([]);
});

// What is known of every flaw of a kernel stands above the findings.  The tests' server reads
// no advisory: the counts are given here.
test("every flaw of a kernel is counted apart from the findings", async ({page, request}, info) => {
  const errors = consoleErrors(page);
  const name = `vm-scanned-${info.project.name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`;
  expect((await upload(request, name, [deb("linux", "6.8.0-155.155")])).ok()).toBe(true);
  await page.route(`**/v1/vulns/${name}/production/checks/*`, async (route) => {
    const response = await route.fetch();
    await route.fulfill({response, json: {...await response.json(), kernel_flaws: [{ecosystem: "Ubuntu:24.04:LTS",
      package: "linux", version: "6.8.0-155.155", flaws: 2634, read: 2634, read_at: "2026-01-02T03:04:05Z",
      fixable: {critical: 0, high: 2, medium: 1, low: 0, unknown: 0},
      unfixed: {critical: 1, high: 0, medium: 2600, low: 0, unknown: 30}}]}});
  });
  for (const colorScheme of ["light", "dark"]) {
    await page.emulateMedia({colorScheme});
    await page.goto(`/dashboard/${name}/production`);
    const note = page.getByRole("note");
    await expect(note).toContainText("The kernel is scanned apart");
    await expect(note).toContainText("3 (2 high, 1 medium) of its flaws are fixed in a later version, "
      + "and 2,631 (1 critical, 2,600 medium, 30 unrated) have no fix yet");
    await expect(note.locator("time")).toHaveText("2026-01-02 03:04:05");
    const overflow = await page.evaluate(() =>
      document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow).toBeLessThanOrEqual(0);
  }
  expect(errors).toEqual([]);
});

// The first reading of an Ubuntu kernel takes a while: its page says so until it is over.
test("the first load of an Ubuntu kernel is warned of on its page", async ({page, request}, info) => {
  const errors = consoleErrors(page);
  const name = `vm-loading-${info.project.name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`;
  expect((await upload(request, name, [deb("linux", "6.8.0-155.155")])).ok()).toBe(true);
  let reading;
  await page.route(`**/v1/vulns/${name}/production/checks/*`, async (route) => {
    const response = await route.fetch();
    await route.fulfill({response, json: {...await response.json(), kernel_flaws: [
      {package: "linux", version: "6.8.0-155.155", flaws: 2634, read: 700, fixable: {}, unfixed: {}, ...reading}]}});
  });
  for (const [ecosystem, read_at, warned] of [["Ubuntu:24.04:LTS", undefined, 1], ["Debian:12", undefined, 0],
    ["Ubuntu:24.04:LTS", "2026-01-02T03:04:05Z", 0]]) {
    reading = {ecosystem, read_at};
    await page.goto(`/dashboard/${name}/production`);
    await expect(page.getByRole("note")).toContainText("linux 6.8.0-155.155: ");
    await expect(page.locator(".first-load")).toHaveCount(warned);
  }
  reading = {ecosystem: "Ubuntu:24.04:LTS"};
  for (const colorScheme of ["light", "dark"]) {
    await page.emulateMedia({colorScheme});
    await page.goto(`/dashboard/${name}/production`);
    await expect(page.locator(".first-load")).toContainText("several gigabytes");
    const overflow = await page.evaluate(() =>
      document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow).toBeLessThanOrEqual(0);
  }
  expect(errors).toEqual([]);
});

// A flaw known to be exploited says which module it is in and how that stood on the machine,
// and the page gives the lines that block those only waiting to be loaded.  The tests' server
// reads no catalog of exploited flaws: which module each finding is in is given here.
test("the module of a kernel's flaw is told, with how to block it", async ({page, request}, info) => {
  const errors = consoleErrors(page);
  const name = `vm-modules-${info.project.name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`;
  const made = await request.post("/v1/machines", {data: {name, project: "shop"}});
  expect(made.ok()).toBe(true);
  const loaded = Array.from({length: 120}, (_, i) => `module_${i}`);
  const report = ["# saarbar machine report 1", "[os-release]", "ID=ubuntu", 'VERSION_ID="24.04"', "[modules]", ...loaded,
    "[modules-dep]", "tls", "rds", "[modules-blocked]", "rds", "[dpkg]",
    "ii \tbash\t5.2.21-2ubuntu4\tamd64\tbash\t5.2.21-2ubuntu4", ""].join("\n");
  expect((await request.post(`/v1/machines/${name}/production/report`,
    {data: report, headers: {Authorization: `Bearer ${(await made.json()).made.token}`, "Content-Type": "text/plain"}})).ok()).toBe(true);
  const finding = (osv_id, more) => ({osv_id, ecosystem: "Ubuntu:24.04:LTS", package: "linux", version: "6.8.0-155.155",
    severity: "high", summary: "A flaw", source_path: "bom.cdx.json", ...more});
  await page.route(`**/v1/vulns/${name}/production/checks/*`, async (route) => {
    const response = await route.fetch();
    await route.fulfill({response, json: {...await response.json(),
      findings: [finding("UBUNTU-CVE-2024-1086"), finding("UBUNTU-CVE-2025-39682"), finding("UBUNTU-CVE-2010-3904"),
        finding("UBUNTU-CVE-2022-0847"), finding("UBUNTU-CVE-2024-53104", {ignored: true, ignore_reason: "no camera"})],
      kernel_modules: [{advisory: "UBUNTU-CVE-2024-1086", module: "nf_tables", status: "loaded"},
        {advisory: "UBUNTU-CVE-2025-39682", module: "tls", status: "loadable"},
        {advisory: "UBUNTU-CVE-2010-3904", module: "rds", status: "blocked"},
        {advisory: "UBUNTU-CVE-2024-53104", module: "uvcvideo", status: "loadable"}]}});
  });
  for (const colorScheme of ["light", "dark"]) {
    await page.emulateMedia({colorScheme});
    await page.goto(`/dashboard/${name}/production`);
    for (const [cve, said] of [["2024-1086", "module nf_tables: loaded"], ["2025-39682", "module tls: not loaded, but can be"],
      ["2010-3904", "module rds: blocked"]]) {
      await expect(page.getByRole("row", {name: `UBUNTU-CVE-${cve}`}).locator(".flaw-module")).toHaveText(said);
    }
    // One in the kernel's own code says nothing, and one suppressed is not to be blocked.
    await expect(page.getByRole("row", {name: "UBUNTU-CVE-2022-0847"}).locator(".flaw-module")).toHaveCount(0);
    await expect(page.locator(".module-blocking pre")).toHaveText("install tls /bin/false");
    await page.getByRole("tab", {name: "SBOM & VEX"}).click();
    const modules = page.locator("#kernel-modules");
    await expect(modules.locator("summary")).toHaveText("Kernel modules 120 loaded, 1 blocked");
    await modules.locator("summary").click();
    await expect(modules).toContainText("module_0, module_1,");
    const overflow = await page.evaluate(() =>
      document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow).toBeLessThanOrEqual(0);
  }
  expect(errors).toEqual([]);
});
