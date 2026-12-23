import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { CONSOLE_LINK } from "../src/console/pages/runbook.js";
import { ROOT } from "./capabilities.js";

// ==================================================================================================================
// The documents link to each other, and a link that resolves to nothing is a reader stopped mid-task: an operator on
// a runbook whose "see INSTALL.md, step 4" goes nowhere, or a contributor sent to a design section that was renamed.
// Neither shows in review, because a broken link reads like a working one. So this test pins three things:
//
//   1. every relative link in the shipped Markdown resolves to a file or directory in the repository;
//   2. every link with a fragment into a Markdown file names a heading that file has, by the slug a Markdown viewer
//      gives it;
//   3. every document in docs/ and docs/reference/ is linked from docs/INDEX.md or the README, so none is orphaned.
//
// Links inside code fences and inline code are text, not links, and are skipped. Absolute URLs are not fetched: this
// test runs offline.
// ==================================================================================================================

function markdownIn(dir: string): string[] {
  return readdirSync(join(ROOT, dir))
    .filter((name) => name.endsWith(".md"))
    .map((name) => (dir === "." ? name : `${dir}/${name}`))
    .sort();
}

const DOCS: string[] = [
  ...markdownIn("."),
  ...markdownIn("docs"),
  ...markdownIn("docs/reference"),
  ...markdownIn("runbooks"),
  "data/README.md",
];

// Text outside code fences.
function unfenced(text: string): string {
  return text.replace(/^```[^\n]*\n[\s\S]*?^```\s*$/gm, "");
}

// Text a reader sees as prose: fences and inline code removed, so a link written as an example is not checked.
function prose(text: string): string {
  return unfenced(text).replace(/`[^`\n]*`/g, "");
}

interface Link {
  from: string;
  href: string;
}

function links(rel: string): Link[] {
  const text = prose(readFileSync(join(ROOT, rel), "utf8"));
  return (
    [...text.matchAll(/\]\(([^)\s]+)\)/g)]
      .map((m) => m[1] as string)
      .filter((href) => !/^[a-z][a-z0-9+.-]*:/i.test(href))
      // a runbook links the console's own pages (/settings#people). The console draws them as links; they name no file
      // in the repository, and tools/runbooks.test.ts holds each one to a page and an anchor the console has.
      .filter((href) => !CONSOLE_LINK.test(href))
      .map((href) => ({ from: rel, href }))
  );
}

// The slug a Markdown viewer gives a heading: lower case, punctuation other than hyphen and underscore dropped,
// each space a hyphen, and a repeat numbered from -1.
function slugs(text: string): Set<string> {
  const seen = new Map<string, number>();
  const out = new Set<string>();
  for (const m of unfenced(text).matchAll(/^#{1,6} (.*)$/gm)) {
    const base = (m[1] as string)
      .trim()
      .toLowerCase()
      .replace(/<[^>]+>/g, "")
      .replace(/[^\p{L}\p{N}\s_-]/gu, "")
      .replace(/\s/g, "-");
    const n = seen.get(base) ?? 0;
    out.add(n === 0 ? base : `${base}-${n}`);
    seen.set(base, n + 1);
  }
  return out;
}

const ALL: Link[] = DOCS.flatMap(links);

function target(link: Link): { path: string; fragment: string | undefined } {
  const [path, fragment] = link.href.split("#") as [string, string | undefined];
  const abs = path === "" ? join(ROOT, link.from) : resolve(dirname(join(ROOT, link.from)), decodeURIComponent(path));
  return { path: abs, fragment };
}

// These files are generated when the source snapshot is published. The export scan checks their targets.
const generatedPublicLinks = new Set(["LICENSE-EE", "ee/README.md", "ee/PATHS.txt"]);

describe("relative links in the shipped Markdown", () => {
  it("finds the documents and their links, so a moved tree fails loudly instead of passing vacuously", () => {
    expect(DOCS).toContain("docs/architecture.md");
    expect(DOCS).toContain("docs/reference/CATALOG.md");
    expect(ALL.length).toBeGreaterThan(100);
  });

  it("resolve to a file or directory inside the repository", () => {
    const broken: string[] = [];
    for (const link of ALL) {
      if (link.from === "README.md" && generatedPublicLinks.has(link.href)) continue;
      const { path } = target(link);
      const inside = !relative(ROOT, path).startsWith("..");
      if (!inside || !existsSync(path)) broken.push(`${link.from}: ${link.href}`);
    }
    expect(broken).toEqual([]);
  });

  it("name a heading the target has, when they carry a fragment into Markdown", () => {
    const broken: string[] = [];
    for (const link of ALL) {
      const { path, fragment } = target(link);
      if (fragment === undefined || !path.endsWith(".md") || !existsSync(path) || statSync(path).isDirectory()) {
        continue;
      }
      if (!slugs(readFileSync(path, "utf8")).has(fragment)) broken.push(`${link.from}: ${link.href}`);
    }
    expect(broken).toEqual([]);
  });

  it("slug headings the way a viewer does", () => {
    const s = slugs("# A — B\n## 8.3 Explicit `Deny` (hub)\n## Same\n## Same\n```\n# not a heading\n```\n");
    expect([...s]).toEqual(["a--b", "83-explicit-deny-hub", "same", "same-1"]);
  });
});

describe("the documents index", () => {
  const index = readFileSync(join(ROOT, "docs/INDEX.md"), "utf8");
  const readme = readFileSync(join(ROOT, "README.md"), "utf8");

  it("is reached from the README, and reaches the reference documents", () => {
    expect(readme).toContain("](docs/INDEX.md)");
    for (const name of markdownIn("docs/reference")) {
      expect(index, name).toContain(`](${name.slice("docs/".length)})`);
    }
  });

  it("is, with the README, where every other document in docs/ is linked from", () => {
    for (const rel of markdownIn("docs")) {
      if (rel === "docs/INDEX.md") continue;
      const name = rel.slice("docs/".length);
      // The operational document merges into the runbooks and deletes is the one document nothing links.
      if (/^[A-Z]+\.md$/.test(name) && name !== "DECOYS.md") continue;
      expect(readme.includes(`](docs/${name})`) || index.includes(`](${name})`), name).toBe(true);
    }
  });
});
