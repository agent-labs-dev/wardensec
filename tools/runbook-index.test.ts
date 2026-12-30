import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { AUTHORITY_KINDS } from "../src/authority/kernel/body.js";
import { standdownLapseSeconds, timing } from "../src/authority/kernel/classes.js";
import { REMOVE_REASONS } from "../src/authority/kernel/keepers.js";
import { RECOVERY_DOORS } from "../src/authority/kernel/regenesis.js";
import { soloLockSeconds } from "../src/authority/kernel/solo.js";
import { usageText } from "../src/cli/words.js";
import { loadCatalog } from "../src/rules/index.js";
import { SELF_CODE_LIST, selfCodeArea, selfCodeSpec } from "../src/rules/selfcodes/index.js";
import { recoverLines } from "../src/setup/recover.js";

// ==================================================================================================================
// runbooks/README.md is the index somebody opens while a pager is going off, so the failure that matters is not a
// typo — it is a runbook that exists and is not listed, or a row that points at a page nobody wrote. Neither is
// visible in review: the index reads as complete whatever it leaves out.
//
// Three things are pinned here, and nothing else about the prose:
//   1. the set of pages in runbooks/ equals the set of rows in the index (a new runbook without a row fails, and so
//      does a row for a deleted runbook);
//   2. every row's link resolves to a file on disk, and names the same id the row's first cell does;
//   3. every rule in src/rules/catalog.yaml is named in the row of each template it points at (`remediation` and
//      `remediations`), so adding a rule or re-pointing one at another runbook fails until the index says so.
//
// What this cannot see: R-15 is the one template the catalog never names — it is attached to a single V-025 check in
// src/render/check-copy.ts — so its rule cell is held by (1) and (2) only. The situation column is prose and is not
// asserted at all.
// ==================================================================================================================

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const RUNBOOKS = join(ROOT, "runbooks");
const INDEX = readFileSync(join(RUNBOOKS, "README.md"), "utf8");

// A row is "| [`R-01`](R-01.md) | ... |": the id is spelled twice, in the cell and in the link, so a row cannot name
// one runbook and send the reader to another.
const ROW = /^\| \[`([A-Za-z0-9-]+)`\]\(([A-Za-z0-9-]+\.md)\) \|(.*)$/gm;

interface Row {
  id: string;
  href: string;
  rest: string;
}

const rows: Row[] = [...INDEX.matchAll(ROW)].map((m) => ({
  id: m[1] ?? "",
  href: m[2] ?? "",
  rest: m[3] ?? "",
}));

const rowById = new Map(rows.map((r) => [r.id, r]));
const pages = readdirSync(RUNBOOKS)
  .filter((name) => name.endsWith(".md") && name !== "README.md")
  .map((name) => name.replace(/\.md$/, ""));

function ruleIds(cell: string): string[] {
  return [...new Set(cell.match(/V-[0-9]{3}[a-z]?/g) ?? [])].sort();
}

describe("runbooks/README.md indexes every runbook, and only runbooks that exist", () => {
  it("finds rows at all, so a reshaped table fails loudly instead of passing vacuously", () => {
    expect(rows.length).toBeGreaterThanOrEqual(22);
    expect(rowById.size).toBe(rows.length);
  });

  it("lists exactly the pages in runbooks/", () => {
    expect([...rowById.keys()].sort()).toEqual([...pages].sort());
  });

  it("links to a file that exists, under the id the row names", () => {
    for (const row of rows) {
      expect(row.href, row.id).toBe(`${row.id}.md`);
      expect(existsSync(join(RUNBOOKS, row.href)), row.href).toBe(true);
    }
  });

  it("carries the finding runbooks R-01..R-19 and the five operational ones", () => {
    const finding = Array.from({ length: 20 }, (_, i) => `R-${String(i + 1).padStart(2, "0")}`);
    for (const id of finding) expect(rowById.has(id), id).toBe(true);
    for (const id of ["R-console-edge", "R-missed-run", "R-move-instance", "R-upkeep", "SELF-revoke"]) {
      expect(rowById.has(id), id).toBe(true);
    }
  });
});

describe("the rule column agrees with src/rules/catalog.yaml", () => {
  const catalog = loadCatalog();

  it("names every rule in the row of each template that rule points at", () => {
    for (const rule of catalog.rules) {
      for (const template of [rule.remediation, ...rule.remediations]) {
        const row = rowById.get(template);
        expect(row, `${rule.id} points at ${template}, which the index does not list`).toBeDefined();
        expect(ruleIds(row?.rest ?? ""), `${template} row`).toContain(rule.id);
      }
    }
  });

  it("names no rule the catalog does not have", () => {
    const known = new Set(catalog.rules.map((r) => r.id));
    for (const row of rows) {
      for (const id of ruleIds(row.rest)) expect(known.has(id), `${row.id} names ${id}`).toBe(true);
    }
  });
});

// From a self code to its page (rule 7: one runbook per code). A code names its runbook on its index entry; the reader
// who arrives from the code must find it on that page, and the reader who opens the index must find it on that page's
// row. The finding runbooks R-01 to R-21 are indexed by rule, not by code, so the row half holds for the operational
// pages only.
const FINDING_PAGE = /^R-[0-9]{2}$/;

function codesNaming(runbook: string): string[] {
  return SELF_CODE_LIST.filter((c) => selfCodeSpec(c).runbook === runbook).sort();
}

describe("self codes and their runbooks", () => {
  it("names every self code on the page it points at", () => {
    for (const code of SELF_CODE_LIST) {
      const runbook = selfCodeSpec(code).runbook;
      if (runbook === undefined) continue;
      const page = readFileSync(join(RUNBOOKS, `${runbook}.md`), "utf8");
      expect(page.includes(`\`${code}\``), `${runbook}.md does not name ${code}`).toBe(true);
    }
  });

  it("names on each operational row exactly the self codes that point at its page", () => {
    const known = new Set<string>(SELF_CODE_LIST);
    for (const row of rows) {
      if (FINDING_PAGE.test(row.id)) continue;
      const named = [...new Set([...row.rest.matchAll(/`([A-Z][A-Z0-9_]+)`/g)].map((m) => m[1] ?? ""))]
        .filter((c) => known.has(c))
        .sort();
      expect(named, `${row.id} row`).toEqual(codesNaming(row.id));
    }
  });

  it("indexes the observability pages, one per family, each reached by at least one code", () => {
    const obsPages = [
      ...new Set(SELF_CODE_LIST.filter((c) => selfCodeArea(c) === "obs").map((c) => selfCodeSpec(c).runbook)),
    ];
    // registers the delivery codes in the observability area, on their own page (calls it R-notify).
    expect(obsPages.sort()).toEqual([
      "R-obs-analytics",
      "R-obs-export",
      "R-obs-notify",
      "R-obs-plane",
      "R-obs-run",
      "R-obs-sight",
    ]);
    for (const id of obsPages) expect(rowById.has(id ?? ""), id).toBe(true);
    for (const id of pages.filter((p) => p.startsWith("R-obs-"))) expect(codesNaming(id).length, id).toBeGreaterThan(0);
  });
});

// ==================================================================================================================
// the authority runbooks. Six pages for the situations a keeper meets with the ledger rather than with the
// estate: a lost passkey, a key to freeze, a stand-down to answer, a recovery, a stray object in the authority bucket,
// and the account owner's new generation. Their failure is the same as any runbook's, plus one: a page that names a
// code, a record kind, a command or a wait the build does not have sends a person under pressure to a door that is not
// there. So every such name is read off the build, never off the page:
//   - a self code a page names exists, and a record kind it names is one the kernel records;
//   - a `warden authority` or `warden setup` command it names is one the entry point parses;
//   - the waits it states are the kernel's own timings;
//   - the recovery doors and the new-generation commands are the ones the recover page and `setup recover` print.
// R-01 keeps its ledger table (every authority code still points there) and sends the reader on to these pages.
// ==================================================================================================================

const AUTHORITY_PAGES = [
  "R-lost-key",
  "R-freeze",
  "R-standdown",
  "R-regenesis",
  "R-authority-stray",
  "R-new-generation",
] as const;

function page(id: string): string {
  return readFileSync(join(RUNBOOKS, `${id}.md`), "utf8");
}

function inlineCode(text: string): string[] {
  return [...text.matchAll(/`([^`\n]+)`/g)].map((m) => m[1] ?? "");
}

// A self code is spelled in upper snake case and starts with one of the words the authority, license, Witness and
// release areas use. Other upper-case names on these pages (an environment variable, a hub tag) start otherwise.
const CODE_LIKE =
  /^(AUTHORITY|KEEPER|LICENSE|WITNESS|CLOCK|DECISION|RELEASE|GENESIS|NOTIFY|PASS|UNVERIFIED)_[A-Z0-9_]+$/;
const KIND_NAMESPACES = new Set(AUTHORITY_KINDS.filter((k) => k.includes(".")).map((k) => k.split(".")[0] ?? ""));

const ROOT_SRC = (rel: string): string => readFileSync(join(ROOT, rel), "utf8");
const AUTHORITY_VERBS = new Set([...usageText("setup").matchAll(/^ {2}authority ([a-z-]+)/gm)].map((m) => m[1] ?? ""));
const SETUP_COMMANDS = new Set(
  [
    ...(
      /const SETUP_COMMANDS:\s*ReadonlySet<string>\s*=\s*new Set\(\[([\s\S]*?)\]\)/.exec(
        ROOT_SRC("src/setup/dispatch-surface.ts"),
      )?.[1] ?? ""
    ).matchAll(/"([a-z]+)"/g),
  ].map((m) => m[1] ?? ""),
);

const hours = (s: number): string => `${String(s / 3600)} hours`;
const days = (s: number): string => `${String(s / 86_400)} days`;

describe("the signed records runbooks", () => {
  it("ships all six, each indexed", () => {
    for (const id of AUTHORITY_PAGES) expect(rowById.has(id), id).toBe(true);
  });

  it("reads the command and code lists off the build, so the checks below are not vacuous", () => {
    expect([...AUTHORITY_VERBS].sort()).toEqual(["export", "show", "sign-offline", "submit", "verify"]);
    expect(SETUP_COMMANDS.has("recover")).toBe(true);
  });

  it("names only self codes that exist", () => {
    const known = new Set<string>(SELF_CODE_LIST);
    for (const id of AUTHORITY_PAGES) {
      for (const code of inlineCode(page(id)).filter((c) => CODE_LIKE.test(c))) {
        expect(known.has(code), `${id} names ${code}`).toBe(true);
      }
    }
  });

  it("names only record kinds the kernel records", () => {
    const kinds = new Set<string>(AUTHORITY_KINDS);
    for (const id of AUTHORITY_PAGES) {
      for (const span of inlineCode(page(id))) {
        const kind = /^([a-z]+)\.[a-z_]+$/.exec(span);
        if (kind === null || !KIND_NAMESPACES.has(kind[1] ?? "")) continue;
        expect(kinds.has(span), `${id} names ${span}`).toBe(true);
      }
    }
  });

  it("names only commands the entry points parse", () => {
    for (const id of AUTHORITY_PAGES) {
      const text = page(id);
      for (const m of text.matchAll(/warden authority ([a-z-]+)/g)) {
        expect(AUTHORITY_VERBS.has(m[1] ?? ""), `${id}: warden authority ${m[1] ?? ""}`).toBe(true);
      }
      for (const m of text.matchAll(/warden setup ([a-z-]+)/g)) {
        expect(SETUP_COMMANDS.has(m[1] ?? ""), `${id}: warden setup ${m[1] ?? ""}`).toBe(true);
      }
    }
  });

  it("is reached from R-01's ledger section", () => {
    const ledger = page("R-01").split("\n## The ledger\n")[1]?.split("\n## ")[0] ?? "";
    expect(ledger.length).toBeGreaterThan(0);
    for (const id of AUTHORITY_PAGES) expect(ledger, id).toContain(`(${id}.md)`);
  });

  it("R-lost-key walks the doors the recover page shows, in its words", () => {
    const text = page("R-lost-key");
    for (const door of RECOVERY_DOORS.filter((d) => d.id.startsWith("spare_")))
      expect(text, door.id).toContain(door.situation);
    expect(text).toContain("`credential.revoke`");
    expect(REMOVE_REASONS).toContain("lost_keys");
    expect(text).toContain("`keeper.remove`");
    expect(text).toContain("`lost_keys`");
    expect(text).toContain("(R-new-generation.md)");
    const raiseHours = soloLockSeconds("keeper.confirm.census_raise", null) / 3600;
    const raiseWait = `${raiseHours} ${raiseHours === 1 ? "hour" : "hours"}`;
    expect(text).toMatch(new RegExp(`from one approver to two waits ${raiseWait}\\.`));
  });

  it("R-freeze states the kernel's freeze lapse and repeat limit", () => {
    const text = page("R-freeze");
    expect(text).toContain("`credential.freeze`");
    expect(text).toContain(hours(timing("freeze_lapse_s")));
    expect(text).toContain(days(timing("freeze_repeat_s")));
    expect(text).toContain("(R-standdown.md)");
  });

  it("R-standdown states the countermand window and the Defend stand-down lapse", () => {
    const text = page("R-standdown");
    expect(text).toContain("`countermand`");
    expect(text).toContain(hours(timing("countermand_window_s")));
    const lapse = standdownLapseSeconds("defend.pause");
    expect(lapse).not.toBeNull();
    expect(text).toContain(`${String((lapse ?? 0) / 60)} minutes`);
    expect(text).toContain(`${String(timing("standdown_solo_durable_s") / 60)}-minute solo lock`);
  });

  it("R-standdown and the index cover standing orders and cluster readers", () => {
    const rows = page("R-standdown").split("\n");
    const index = page("README")
      .split("\n")
      .find((line) => line.includes("](R-standdown.md)"));
    for (const [kind, meaning, event] of [
      ["defend.order_end", "a signed standing order ends", "ended a standing order"],
      ["cluster.unenrol", "a cluster's in-cluster reader is unenrolled", "unenrolled a cluster"],
    ] as const) {
      expect(AUTHORITY_KINDS).toContain(kind);
      expect(rows).toContain(`| \`${kind}\` | ${meaning} |`);
      expect(index).toContain(event);
    }
  });

  it("R-regenesis says what the launch scope offers instead, for as long as the kernel says it is not offered", () => {
    const regenesis = RECOVERY_DOORS.find((d) => d.id === "regenesis");
    expect(regenesis?.offered_v1).toBe(false);
    const text = page("R-regenesis");
    expect(text).toContain("The recovery commitment flow is unavailable in this release.");
    expect(text).toContain("(R-new-generation.md)");
    expect(text).toContain(days(timing("recovery_lock_min_s")));
  });

  it("R-new-generation carries the setup refusal and the spare-passkey instruction", () => {
    const text = page("R-new-generation");
    for (const line of recoverLines()) expect(text).toContain(line);
    expect(text).toContain("#administrator-removal");
    expect(text).not.toMatch(/setup do --step A18|warden setup recover --new-generation/);
  });

  it("R-authority-stray names the codes a stray or a second version raises", () => {
    const text = page("R-authority-stray");
    for (const code of ["AUTHORITY_STRAY", "AUTHORITY_TAMPERED"]) expect(text).toContain(`\`${code}\``);
  });
});
