import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { SELF_CODE_LIST, selfCodeSpec } from "../src/rules/selfcodes/index.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import { BOOK_MAX_BYTES, buildRunbooks, INDEX_ID, main, PAGE_MAX_BYTES, ROOT, RUNBOOK_ID } from "./build-runbooks.js";

// The runbooks are embedded in the image by a build step, into one file the console reads from /app. The step is closed
// and deterministic, and it fails the build rather than ship a half book.

function dirWith(files: Record<string, string>): string {
  const dir = makeTempDir("wd-runbooks-");
  for (const [name, text] of Object.entries(files)) writeFileSync(join(dir, name), text);
  return dir;
}

const INDEX = "# Runbooks\n\n| [`R-01`](R-01.md) | first |\n";
const R01 = "# R-01 — First thing\n\nDo this.\n";

describe("the book", () => {
  it("holds every page sorted by id, README.md as `index`, with its title from the first heading", () => {
    const book = buildRunbooks(dirWith({ "R-02.md": "no heading here\n", "R-01.md": R01, "README.md": INDEX }));
    expect(book.v).toBe(1);
    expect(book.pages.map((p) => [p.id, p.title])).toEqual([
      ["R-01", "R-01 — First thing"],
      ["R-02", "R-02"],
      [INDEX_ID, "Runbooks"],
    ]);
    expect(book.pages.find((p) => p.id === "R-01")?.markdown).toBe(R01);
  });

  it("is the same bytes for the same files, whatever order they were written in, and normalises line endings", () => {
    const a = buildRunbooks(dirWith({ "README.md": INDEX, "R-01.md": R01 }));
    const b = buildRunbooks(dirWith({ "R-01.md": R01.replace(/\n/g, "\r\n"), "README.md": INDEX }));
    expect(JSON.stringify(b)).toBe(JSON.stringify(a));
    expect(a.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(buildRunbooks(dirWith({ "README.md": INDEX, "R-01.md": `${R01}more\n` })).sha256).not.toBe(a.sha256);
  });

  it("ignores what is not Markdown", () => {
    const book = buildRunbooks(dirWith({ "README.md": INDEX, "notes.txt": "x", "R-01.md": R01 }));
    expect(book.pages.map((p) => p.id)).toEqual(["R-01", INDEX_ID]);
  });

  it("fails the build on an id that is not a runbook id, a NUL, an oversize page or book, and a missing index", () => {
    expect(() => buildRunbooks(dirWith({ "README.md": INDEX, "bad id.md": "x" }))).toThrow(/not a runbook id/);
    expect(() => buildRunbooks(dirWith({ "README.md": INDEX, "R-01.md": "a\0b" }))).toThrow(/NUL/);
    expect(() => buildRunbooks(dirWith({ "README.md": INDEX, "R-01.md": "x".repeat(PAGE_MAX_BYTES + 1) }))).toThrow(
      /over/,
    );
    const many: Record<string, string> = { "README.md": INDEX };
    for (let i = 0; i < BOOK_MAX_BYTES / (PAGE_MAX_BYTES - 1) + 2; i++)
      many[`R-${i}.md`] = "x".repeat(PAGE_MAX_BYTES - 1);
    expect(() => buildRunbooks(dirWith(many))).toThrow(/the book is/);
    expect(() => buildRunbooks(dirWith({ "R-01.md": R01 }))).toThrow(/index, is missing/);
  });

  it("takes only ids the console route accepts", () => {
    for (const ok of ["R-01", "SELF-revoke", "defend-drill", "index"]) expect(RUNBOOK_ID.test(ok), ok).toBe(true);
    for (const bad of ["", "-x", "a b", "a/b", "a.b", "..", "R_01", "x".repeat(65)]) {
      expect(RUNBOOK_ID.test(bad), bad).toBe(false);
    }
  });
});

describe("the command line", () => {
  it("writes the file and says what it wrote", () => {
    const out = join(makeTempDir("wd-runbooks-out-"), "dist", "runbooks.json");
    const lines: string[] = [];
    expect(main(["--out", out, "--dir", dirWith({ "README.md": INDEX, "R-01.md": R01 })], (s) => lines.push(s))).toBe(
      0,
    );
    expect(existsSync(out)).toBe(true);
    const book = JSON.parse(readFileSync(out, "utf8")) as { pages: unknown[] };
    expect(book.pages).toHaveLength(2);
    expect(lines.join("")).toContain("2 runbooks");
  });

  it("exits 64 without --out or with an unknown argument, and 65 with a fault in the tree", () => {
    const say: string[] = [];
    expect(main([], (s) => say.push(s))).toBe(64);
    expect(main(["--nope"], (s) => say.push(s))).toBe(64);
    const out = join(makeTempDir("wd-runbooks-out-"), "r.json");
    expect(main(["--out", out, "--dir", dirWith({ "R-01.md": R01 })], (s) => say.push(s))).toBe(65);
    expect(existsSync(out)).toBe(false);
    expect(main(["--help"], (s) => say.push(s))).toBe(0);
  });
});

describe("this repository's runbooks", () => {
  const book = buildRunbooks(join(ROOT, "runbooks"));
  const ids = new Set(book.pages.map((p) => p.id));

  it("embeds every page of runbooks/ and every page has a title", () => {
    expect(ids.size).toBeGreaterThan(40);
    expect(ids.has(INDEX_ID)).toBe(true);
    for (const p of book.pages) expect(p.title.length, p.id).toBeGreaterThan(0);
  });

  // The console embeds this book for offline use. Keep procedures for proving a release or running
  // internal checks out of the image so the console book contains only operator instructions.
  it("embeds operator runbooks only: nothing named for a release or a proof", () => {
    for (const page of book.pages) {
      expect(page.id, page.id).toMatch(/^(index|R-[A-Za-z0-9-]+|SELF-[A-Za-z0-9-]+|defend-[a-z-]+)$/);
      expect(page.id, page.id).not.toMatch(/alpha|beta|rc\d|proof|bench|swarm/i);
    }
  });

  // A page can carry an internal step under an operator's title, so the text of every page is read too.
  it("carries no internal proof step", () => {
    const internalProof =
      /Verify uninstall support|interrupt immediately|Repeat stopped removal|on a separate installation|authorized\s+inspection session/i;
    for (const page of book.pages) expect(page.markdown, page.id).not.toMatch(internalProof);
  });

  it("holds every runbook a self code names, so the link the console draws for a code opens a page", () => {
    for (const code of SELF_CODE_LIST) {
      const rb = selfCodeSpec(code).runbook;
      if (rb !== undefined) expect(ids.has(rb), `${code} -> ${rb}`).toBe(true);
    }
  });

  it("is small enough to read whole at start", () => {
    expect(Buffer.byteLength(JSON.stringify(book))).toBeLessThan(BOOK_MAX_BYTES);
  });
});
