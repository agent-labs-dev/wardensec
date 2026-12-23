import { describe, expect, it } from "vitest";
import { ALICE, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { HOSTILE } from "../__fixtures__/vulns.js";
import type { ProductEntry, VulnDetailReader, WhereAnswer } from "../model/vuln-detail.js";
import { claimViolations, plainViolations, remnantViolations, screenText } from "../words/plain.js";
import { whereBody } from "./vuln-inventory.js";

// "Where do we run...?" from a product picker built from the inventory's own identities, and the search that accepts
// only an advisory id or a picked product.

const PHP: ProductEntry = {
  key: "p-0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d",
  label: "php",
  ecosystem: "composer",
  resources: 2,
};
const SSL: ProductEntry = { key: "p-ffffffffffffffffffffffffffffffff", label: HOSTILE, ecosystem: "deb", resources: 1 };
const ANSWER: WhereAnswer = {
  product: PHP,
  rows: [
    { handle: "res-1", name: "web-1", kind: "instance", version: "8.3.1", reported_by: "ssm", matched: 2 },
    { handle: null, name: HOSTILE, kind: "image", version: HOSTILE, reported_by: "inspector", matched: 0 },
  ],
  unread: 3,
};

function reader(over: Partial<VulnDetailReader> = {}): VulnDetailReader {
  return {
    advisory: () => Promise.resolve(null),
    resource: () => Promise.resolve(null),
    products: () => Promise.resolve([PHP, SSL]),
    where: (key) => Promise.resolve(key === PHP.key ? ANSWER : null),
    ...over,
  };
}

describe("the picker", () => {
  it("shows no picker instructions for an empty inventory", () => {
    const empty = whereBody({ kind: "products", products: [], answer: null }, null);
    expect(empty).toContain("Products appear after a scan");
    expect(empty).not.toMatch(/pick|select/i);
  });
  const products = [PHP, SSL];

  it("lists the inventory's own products, fenced, and nothing a request typed", () => {
    const html = whereBody({ kind: "products", products, answer: null }, null);
    expect(html).toContain(`<option value="${PHP.key}">‹php› (PHP packages, 2)</option>`);
    expect(html).not.toContain("<img");
    expect(html).not.toContain('type="text"');
    expect(screenText(html)).toContain("Pick a product from the list.");
  });

  it("answers where it runs: the version it reports, who reported it, and a link to the resource", () => {
    const html = whereBody({ kind: "products", products, answer: ANSWER }, PHP.key);
    expect(html).toContain('<option value="p-0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d" selected>');
    expect(html).toContain('href="/vulnerabilities/r/res-1"');
    const text = screenText(html);
    expect(text).toContain("2 running images, functions and machines report this product");
    expect(text).toContain(
      "3 running images, functions and machines could not be read at all, so this list may be missing some.",
    );
    expect(text).toContain("SSM");
    expect(html).not.toContain("<img");
    for (const g of [plainViolations(text, { keepers: 1 }), remnantViolations(text), claimViolations(text)])
      expect(g).toEqual([]);
  });

  it("says plainly when nothing reports it, and when the inventory could not be read or is not there yet", () => {
    expect(
      screenText(whereBody({ kind: "products", products, answer: { ...ANSWER, rows: [], unread: 0 } }, PHP.key)),
    ).toContain("No running image, function or machine reports this product.");
    expect(screenText(whereBody({ kind: "unread" }, null))).toContain("not a clean result");
    expect(screenText(whereBody({ kind: "first_run" }, null))).toContain("No scan has written the inventory yet");
    expect(screenText(whereBody({ kind: "unknown_product" }, null))).toContain("That product is not in the inventory.");
  });
});

describe("the search", () => {
  async function h(r: VulnDetailReader | undefined = reader()) {
    const harness = await consoleHarness();
    if (r !== undefined) harness.deps.vulnDetail = r;
    return harness;
  }

  it("sends an advisory id to its page, whatever the case it was typed in", async () => {
    const c = await h();
    const res = await c.get(ALICE, "/vulnerabilities/search?q=cve-2026-12345");
    expect(res.status).toBe(303);
    expect(res.headers.location).toBe("/vulnerabilities/a/CVE-2026-12345");
  });

  it("sends a picked product to the answer", async () => {
    const c = await h();
    const res = await c.get(VIEWER, `/vulnerabilities/search?p=${PHP.key}`);
    expect(res.status).toBe(303);
    expect(res.headers.location).toBe(`/vulnerabilities/where?p=${PHP.key}`);
  });

  it("refuses free text in words and searches nothing", async () => {
    let asked = 0;
    const c = await h(
      reader({
        products: () => {
          asked += 1;
          return Promise.resolve([]);
        },
        advisory: () => {
          asked += 1;
          return Promise.resolve(null);
        },
        where: () => {
          asked += 1;
          return Promise.resolve(null);
        },
      }),
    );
    for (const q of ["php", "where do we run php", "CVE-2026-12345 OR 1=1", "<script>alert(1)</script>", "%"]) {
      const res = await c.get(ALICE, `/vulnerabilities/search?q=${encodeURIComponent(q)}`);
      expect(res.status, q).toBe(400);
      expect(screenText(res.body), q).toContain("It does not search free text.");
      expect(res.body).not.toContain("<script>alert");
    }
    expect((await c.get(ALICE, "/vulnerabilities/search?p=php")).status).toBe(400);
    expect(asked).toBe(0);
  });

  it("an empty query opens the advisory search form", async () => {
    const c = await h();
    const page = await c.get(ALICE, "/vulnerabilities/search?q=");
    expect(page.status).toBe(200);
    expect(page.body).toContain('name="q"');
  });

  it("the picker page asks the reader only for a key it can name", async () => {
    const seen: string[] = [];
    const c = await h(
      reader({
        where: (k) => {
          seen.push(k);
          return Promise.resolve(null);
        },
      }),
    );
    expect((await c.get(ALICE, "/vulnerabilities/where?p=php")).status).toBe(200);
    expect(seen).toEqual([]);
    const ok = await c.get(ALICE, `/vulnerabilities/where?p=${PHP.key}`);
    expect(seen).toEqual([PHP.key]);
    expect(screenText(ok.body)).toContain("That product is not in the inventory.");
  });

  it("keeps the known product picker when the locations read fails", async () => {
    const c = await h(reader({ where: () => Promise.reject(new Error("Denied")) }));
    const page = await c.get(VIEWER, `/vulnerabilities/where?p=${PHP.key}`);
    expect(page.status).toBe(200);
    expect(page.body).toContain(`<option value="${PHP.key}" selected>`);
    expect(page.body).toContain(`href="/vulnerabilities/where?p=${PHP.key}">Retry inventory</a>`);
    expect(screenText(page.body)).toContain("locations could not be loaded at");
    expect(page.body).not.toContain("No scan has written the inventory");
  });

  it("the Vulnerabilities page carries the search box and a link to the picker", async () => {
    const c = await h();
    c.deps.vulns = () => import("../__fixtures__/vulns.js").then((m) => m.model());
    const page = await c.get(ALICE, "/vulnerabilities");
    expect(page.body).toContain('action="/vulnerabilities/search"');
    expect(page.body).toContain('href="/vulnerabilities/where"');
    expect(page.body).toContain('href="/vulnerabilities/a/CVE-2026-12345"');
  });
});
