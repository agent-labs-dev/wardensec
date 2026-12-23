import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ROOT } from "./capabilities.js";

// ==================================================================================================================
// The product claims gate. Any passkey qualifies, one keeper suffices and an organisation is a stronger option, so a
// sentence that states the strict posture as the default is false, and a false sentence in a doc, a console page or a setup card sends a solo founder away. This
// gate scans the product's words, the operator's documents for a closed list of strict-default
// claims and fails on any that is not allowed.
//
// A claim is allowed only inside a sentence tagged as describing an option: the sentence carries one of OPTION_TAGS
// ("a stronger option", "opt-in", "a signed choice"...), because the strict choices remain fully built and are offered.
// A quotation is not an exemption: every string a console page or a setup card shows is a quoted literal in the code,
// and the designs specify screen words in quotes, so a quote is exactly where a claim reaches a reader.
//
// A sentence of the product's own words that states a claim for a reason is a closed list (DESIGN_RECORDED): file,
// claim, how many times, and why it stands. A new occurrence fails, and an entry that does not match its count fails
// too, so the list only shrinks. The designs are outside this repository.
// ==================================================================================================================

// The closed list. Each is matched case-insensitively over whitespace-normalised text.
const CLAIMS: readonly string[] = [
  "hardware keys only",
  "requires a hardware key",
  "require a hardware key",
  "synced passkeys may read but never sign",
  "Defend needs a second keeper",
  "two keepers are required",
  "an estate is one AWS organization",
  "an estate is one AWS organisation",
  "requires an organisation",
  "requires an organization",
  "require an organisation",
  "require an organization",
  "two or three hardware keys per keeper",
  // T1, T7: hardware keys as what every keeper holds.
  "keepers holding hardware keys",
  "attested, device-bound hardware key",
  // T2.
  "not on Warden's list of hardware keys",
  // T3.
  "then a second keeper in their terminal",
  "sign with your security key",
  "needs two keepers",
  // T4: the browser-genesis warning a solo founder always saw.
  "your keys were registered through a page served by your cluster",
  // T5: posture phrased as a fault.
  "an administrator of this account can silence both",
  // T6.
  "what the owner must have: an organisation",
  "what the owner must have: an organization",
  // 7.5: the Watch licence is free; running Warden on AWS is not.
  "free to run",
  "costs nothing to run",
  "no cost to run",
  "nothing to pay",
];

// The closed list of tags that mark a sentence as describing an option.
const OPTION_TAGS: readonly RegExp[] = [
  /\bstronger options?\b/i,
  /\boptional\b/i,
  /\bopt-in\b/i,
  /\ban option\b/i,
  /\bsigned (choice|policy)\b/i,
];

const DESIGN_RECORDED: readonly { file: string; claim: string; count: number; why: string }[] = [
  {
    file: "src/setup/cost.ts",
    claim: "nothing to pay",
    count: 1,
    why: "the cost readout's own words gate (7.5, AM-20)",
  },
];

const DIRS = ["src", "tools", "docs", "runbooks", "install", "deploy", "infra", "policy"];
const SCANNED = /\.(ts|md|ya?ml|json|txt|html)$/;
// Tests spell claims to prove refusals, fixtures are not words anyone reads, and this file spells the list on purpose.
const SKIPPED = /(\.test\.ts$|\/__fixtures__\/|\/node_modules(\/|$))/;

function scannedFiles(): string[] {
  const out: string[] = [];
  const walk = (rel: string): void => {
    let entries: import("node:fs").Dirent[];
    try {
      entries = readdirSync(join(ROOT, rel), { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const child = `${rel}/${e.name}`;
      if (SKIPPED.test(child)) continue;
      if (e.isDirectory()) walk(child);
      else if (SCANNED.test(e.name)) out.push(child);
    }
  };
  for (const dir of DIRS) walk(dir);
  // Every Markdown file at the root: the front page and whatever sits beside it.
  const root = readdirSync(ROOT, { withFileTypes: true }).filter((e) => e.isFile() && e.name.endsWith(".md"));
  return [...out, ...root.map((e) => e.name)].sort();
}

// Sentences, the way a reader meets them: a markdown table cell, a list item or a paragraph is a unit, wrapped lines
// inside a unit are joined, and a unit splits at sentence ends.
function sentences(text: string): string[] {
  const units: string[] = [];
  for (const block of text.split(/\n\s*\n/)) {
    const lines = block.split("\n");
    let current: string[] = [];
    const flush = (): void => {
      if (current.length > 0) units.push(current.join(" "));
      current = [];
    };
    for (const line of lines) {
      if (/^\s*\|/.test(line)) {
        flush();
        units.push(...line.split("|"));
      } else if (/^\s*([-*+]|\d+\.|#+)\s/.test(line)) {
        flush();
        current.push(line);
      } else {
        current.push(line);
      }
    }
    flush();
  }
  return units
    .flatMap((u) => u.replace(/\s+/g, " ").split(/(?<=[.!?])\s+(?=[A-Z"`(*[])/))
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

interface Hit {
  claim: string;
  sentence: string;
}

// The claims a text makes outside a sentence tagged as describing an option.
function unallowedClaims(text: string): Hit[] {
  const hits: Hit[] = [];
  for (const sentence of sentences(text)) {
    if (OPTION_TAGS.some((t) => t.test(sentence))) continue;
    const lower = sentence.toLowerCase();
    for (const claim of CLAIMS) {
      const needle = claim.toLowerCase();
      for (let at = lower.indexOf(needle); at >= 0; at = lower.indexOf(needle, at + 1)) {
        hits.push({ claim, sentence });
      }
    }
  }
  return hits;
}

describe("the claims gate itself", () => {
  it("finds each claim stated plainly", () => {
    for (const claim of CLAIMS) {
      expect(
        unallowedClaims(`Warden ${claim} today.`).map((h) => h.claim),
        claim,
      ).toContain(claim);
    }
  });

  it("allows each claim inside a sentence tagged as an option, and nowhere else", () => {
    for (const claim of CLAIMS) {
      expect(unallowedClaims(`As a stronger option, ${claim} is offered.`), claim).toEqual([]);
      // A quotation is still a claim: it is how a page's own words sit in the code.
      expect(
        unallowedClaims(`text: "${claim}",`).map((h) => h.claim),
        claim,
      ).toContain(claim);
    }
    // A tag in the next sentence does not reach back.
    expect(unallowedClaims("Defend needs a second keeper. This is optional.")).toHaveLength(1);
  });

  it("reads a claim wrapped across lines and one table cell at a time", () => {
    expect(unallowedClaims("Every install\nrequires an\norganisation.")).toHaveLength(1);
    expect(unallowedClaims("| Defend needs a second keeper | optional |")).toHaveLength(1);
    expect(unallowedClaims("| As an option, Defend needs a second keeper | x |")).toEqual([]);
  });
});

describe("the product's words, the operator's documents and the final designs", () => {
  const files = scannedFiles();

  it("scan the places a claim could be read", () => {
    for (const f of [
      "README.md",
      "CONTRIBUTING.md",
      "src/console/pages/passkeys.ts",
      "src/install/copy.ts",
      "tools/acts/a15.ts",
    ]) {
      expect(files, f).toContain(f);
    }
    // Every document an operator or a contributor is handed: the root's, docs/ and runbooks/, whatever they are named.
    const markdown = (dir: string): string[] =>
      readdirSync(join(ROOT, dir), { recursive: true, encoding: "utf8" })
        .filter((name) => name.endsWith(".md"))
        .map((name) => `${dir}/${name}`);
    const documents = [...markdown("docs"), ...markdown("runbooks")];
    expect(documents.length).toBeGreaterThan(20);
    for (const f of documents) expect(files, f).toContain(f);
    expect(files).not.toContain("tools/claims.test.ts");
  });

  it("make no strict-default claim outside a sentence about an option", () => {
    const found: string[] = [];
    const recorded = new Map<string, number>();
    for (const file of files) {
      for (const hit of unallowedClaims(readFileSync(join(ROOT, file), "utf8"))) {
        if (DESIGN_RECORDED.some((r) => r.file === file && r.claim === hit.claim)) {
          const key = `${file}\u0000${hit.claim}`;
          recorded.set(key, (recorded.get(key) ?? 0) + 1);
          continue;
        }
        found.push(`${file}: "${hit.claim}" in: ${hit.sentence.slice(0, 200)}`);
      }
    }
    expect(found).toEqual([]);
    // Each recorded design sentence is still there exactly as often as recorded: a new one fails, and one the design
    // owner rewrote is removed from the list.
    for (const r of DESIGN_RECORDED) {
      expect(recorded.get(`${r.file}\u0000${r.claim}`) ?? 0, `${r.file}: ${r.claim}`).toBe(r.count);
    }
  });
});
