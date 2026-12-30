import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { POLICY_KEYS } from "../src/authority/kernel/policykeys.js";
import { usageText } from "../src/cli/words.js";
import { CONSOLE_LINK, CONSOLE_LINK_PAGES } from "../src/console/pages/runbook.js";
import { rowId } from "../src/console/pages/settings/row.js";
import { SECTIONS } from "../src/console/pages/settings/state.js";
import { INSTALL_PAGE } from "../src/console/words/install.js";
import { runbookMarkdown } from "../src/console/words/runbook-hosting.js";
import { CHECK_COPY } from "../src/render/check-copy.js";
import { loadCatalog } from "../src/rules/index.js";
import { LEGACY_UNDECLARED, SELF_CODE_LIST, selfCodeSpec } from "../src/rules/selfcodes/index.js";
import { buildRunbooks, INDEX_ID } from "./build-runbooks.js";
import { isPublicSnapshot } from "./open-core-paths.js";
import { ROOT } from "./policy-docs.js";

// The operational runbooks are console flows. A person under a pager reads a path through the console (Settings,
// Install, a finding's own buttons) and, folded behind a note, the commands an expert would run when the console cannot
// be reached. The file holds those rewritten pages to that shape, and holds the whole book to the rest of the cleanup:
// no page names a command, a file or a document the cleanup deleted, every console link goes to a page and an anchor
// the console has, and every self code and every check id reaches a page that exists.

const RUNBOOKS = join(ROOT, "runbooks");
// The two documents the cleanup deleted, by stem: written apart so this file does not itself name them (the dead-path
// reader gate, tools/dead-path-readers.test.ts, would count that as a reader).
const GONE_DOCS = ["RUNNING", "DESIGN"] as const;
const read = (rel: string): string => readFileSync(join(ROOT, rel), "utf8");
const page = (id: string): string => read(`runbooks/${id}.md`);
it("keeps source paths out of customer-facing runbooks", () => {
  for (const file of readdirSync(RUNBOOKS).filter((name) => name.endsWith(".md"))) {
    expect(readFileSync(join(RUNBOOKS, file), "utf8"), file).not.toContain("src/");
  }
});

it("R-08 says the grant itself, a Deny or a boundary may narrow a grant of every KMS action", () => {
  const rows = page("R-08").split("\n");
  const kms = rows.find((row) => row.startsWith("| `KMS_STAR` |")) ?? "";
  expect(kms).toMatch(/a Deny or a boundary may take back actions or Regions, or add a condition/i);
  expect(kms).toMatch(/all but the ones its `NotAction` leaves out/);
  expect(kms).toMatch(/the grant itself may leave most actions out.*read all three/i);
  expect(kms).not.toMatch(/decrypt|re-encrypt|deletion|in the account|as a whole/i);
  const boundary = rows.find((row) => row.startsWith("| `boundary: true`")) ?? "";
  expect(boundary).toMatch(/leaves at least part of the grant.*may still cap the actions, resources or conditions/);
  expect(boundary).not.toMatch(/caps nothing|permits the same/);
});

const ids = readdirSync(RUNBOOKS)
  .filter((n) => n.endsWith(".md") && n !== "README.md")
  .map((n) => n.slice(0, -3))
  .sort();

// The pages written as console flows, and R-upkeep, which holds what living with an install over months asks.
const FLOWS = ["R-console-edge", "R-missed-run", "R-move-instance", "SELF-revoke", "R-16", "R-17", "R-upkeep"] as const;

/** The text with every folded block taken out: what a reader sees before opening any expert note. */
function visible(md: string): string {
  return md.replace(/<details>\n<summary>[^\n]*<\/summary>[\s\S]*?\n<\/details>/g, "");
}

/** Every fenced block, with whether a folded block holds it. */
function fences(md: string): { folded: boolean; body: string }[] {
  const out: { folded: boolean; body: string }[] = [];
  let folded = false;
  let open: string[] | null = null;
  for (const line of md.split("\n")) {
    if (open === null && line.trim() === "<details>") folded = true;
    else if (open === null && line.trim() === "</details>") folded = false;
    else if (line.startsWith("```")) {
      if (open === null) open = [];
      else {
        out.push({ folded, body: open.join("\n") });
        open = null;
      }
    } else if (open !== null) open.push(line);
  }
  return out;
}

it("keeps exactly the chosen hosting instructions and rejects malformed sections", () => {
  const md =
    "# Read first\n<!-- hosting:ecs -->\nread ECS tasks\n<!-- /hosting:ecs -->\n<!-- hosting:eks -->\nread EKS workloads\n<!-- /hosting:eks -->";
  expect(runbookMarkdown(md, "ecs")).toBe("# Read first\nread ECS tasks");
  expect(runbookMarkdown(md, "eks")).toBe("# Read first\nread EKS workloads");
  for (const invalid of [
    md.replace("<!-- /hosting:eks -->", ""),
    md.replace("<!-- /hosting:ecs -->", "<!-- /hosting:eks -->"),
    md.replace("read ECS tasks", "<!-- hosting:ecs -->"),
  ]) {
    expect(() => runbookMarkdown(invalid, "ecs")).toThrow(/runbook hosting/);
  }
});

describe("the cleanup's moves", () => {
  it("keeps retired pages out of the book and the release ceremony in private docs only", () => {
    expect(existsSync(join(RUNBOOKS, "R-secrets.md"))).toBe(false);
    expect(readdirSync(join(ROOT, "docs")).map((n) => n.toLowerCase())).not.toContain(
      `${GONE_DOCS[0].toLowerCase()}.md`,
    );
    expect(existsSync(join(RUNBOOKS, "release-ceremony.md"))).toBe(false);
    expect(existsSync(join(ROOT, "docs/release-ceremony.md"))).toBe(!isPublicSnapshot());
  });

  it("builds the book from what is left, and every page the flows below name is in it", () => {
    const book = buildRunbooks(RUNBOOKS);
    const inBook = new Set(book.pages.map((p) => p.id));
    expect(inBook.has(INDEX_ID)).toBe(true);
    for (const id of FLOWS) expect(inBook.has(id), id).toBe(true);
    expect(inBook.has("R-secrets")).toBe(false);
  });
});

describe("what the operations document carried now has a home a reader can find", () => {
  it("keeps the first week, the dead-man proof and the calendar on R-upkeep", () => {
    const upkeep = page("R-upkeep");
    for (const heading of ["## The first week", "## Prove the dead-man alarm fires", "## The maintenance calendar"]) {
      expect(upkeep.split("\n"), heading).toContain(heading);
    }
  });

  it("tests the Pager only from a healthy alarm and checks the new event and normal evaluation", () => {
    const upkeep = page("R-upkeep").replace(/\s+/g, " ");
    expect(upkeep).toContain("`cloudwatch:SetAlarmState`");
    expect(upkeep).toContain("verify the alarm is healthy (`OK`), actions are enabled");
    expect(upkeep).toContain("find the new test state change by its time and reason");
    expect(upkeep).toContain("every intended recipient");
    expect(upkeep).toContain("ordinary CloudWatch evaluation");
  });

  it("keeps the hidden-object recovery on R-01, and the hourly log run on R-missed-run", () => {
    expect(page("R-01").split("\n")).toContain("## A state object is hidden, not deleted");
    expect(page("R-missed-run").split("\n")).toContain("## The hourly log run");
  });

  // nothing at launch labels a decoy drill, so no runbook reads a touch as one.
  it("promises no dry run label on R-23", () => {
    expect(page("R-23")).not.toMatch(/during_drill|dry run/i);
  });

  it("keeps the console closed across upgrades and names the separate signed reopening and signing stop", () => {
    const flat = page("R-console-edge").replace(/\s+/g, " ");
    expect(flat).toContain("The console stays closed during release upgrades. Reopening requires its own signed plan.");
    expect(flat).toContain("To reopen it, sign and submit the plan from `warden edge start`.");
    expect(flat).toContain("The signing page stays reachable so reopening can be signed.");
    expect(flat).toContain("To close signing too, the account administrator signs in to AWS");
    expect(flat).toContain("Delete that rule to reopen signing.");
    expect(flat).toContain("Passkey sign-in is on by default on new installs (`PasskeySignIn=on`).");
    expect(flat).toContain("signs `PasskeySignIn=on` under [Install, Parameters](/install#parameters).");
    expect(flat).toContain("Keep the password and authenticator app for recovery.");
  });

  it("asks for a signed pause before a return to v0.1.0 under Warden's own pause", () => {
    const flat = page("R-release-transition").replace(/\s+/g, " ");
    expect(flat).toContain(
      "an approver must first sign a Defend pause (`defend.pause`), because v0.1.0 standing orders read only signed pauses.",
    );
    expect(flat).toContain("**Pause again, then turn off** once Defend holds nothing");
    // v0.1.0's Settings offers only Resume while a signed pause stands, so the cover comes before the rollback.
    expect(flat).toContain("Have a signed pause that covers the whole return to v0.1.0 before you start it.");
    expect(flat).toContain("signed by one approver and not cosigned by a second ends 60 minutes after it was signed");
    expect(flat).toContain("You cannot renew it early in v0.1.0");
    expect(flat).toContain("If you cannot keep a signed pause standing until v0.1.0 may act again, stop");
    expect(flat).toContain("once the install holds 10,000 Defend slots");
    expect(flat).toContain("Events discarded past that cap have no rollback protection");
  });

  it("claims for a failed or held case alert only what its record and its fixed text show", () => {
    const row = (name: string) =>
      page("R-obs-notify")
        .split("\n")
        .find((line) => line.startsWith(`| \`${name}\` |`)) ?? "";
    expect(row("failed")).toContain("the last of them in the last 24 hours");
    expect(row("failed")).toContain("The earlier tries can be older.");
    expect(row("refused")).toContain(
      "When the check holds back those too, the email says only that a message was held",
    );
    expect(row("refused")).not.toContain("a fixed alert with the case reference");
  });

  it("keeps the inventory of what Warden holds, with each rotation, on SELF-revoke", () => {
    expect(page("SELF-revoke").split("\n")).toContain("## What Warden holds");
  });
});

describe("the rewritten runbooks are console flows with the expert commands folded away", () => {
  it("sends the reader to a console page in the first screen of each", () => {
    for (const id of FLOWS) {
      const head = page(id).split("\n").slice(0, 25).join("\n");
      expect(head, id).toMatch(
        /\]\(\/(settings|install|ledger|runs|findings|cases|agents|defend|now|risks)(#[a-z0-9_-]+)?\)/,
      );
    }
  });

  it("keeps every fenced command inside a folded block whose summary says it is for experts", () => {
    for (const id of FLOWS) {
      const md = page(id);
      const blocks = fences(md);
      for (const b of blocks)
        expect(b.folded, `${id}: a command outside a folded block: ${b.body.split("\n")[0]}`).toBe(true);
      const opens = md.split("\n").filter((l) => l.trim() === "<details>").length;
      const closes = md.split("\n").filter((l) => l.trim() === "</details>").length;
      expect(opens, id).toBe(closes);
      expect(opens, id).toBeGreaterThan(0);
      for (const m of md.matchAll(/^<details>\n(.*)$/gm)) {
        expect(m[1], `${id}: a folded block without its summary`).toMatch(/^<summary>Expert commands[^<]*<\/summary>$/);
      }
    }
  });

  it("names no AWS or Kubernetes command in the prose a reader sees first", () => {
    for (const id of FLOWS) {
      const seen = visible(page(id));
      const loud = [...seen.matchAll(/`((?:aws|kubectl|npm run|helm|dig|curl) [^`]*)`/g)].map((m) => m[1]);
      expect(loud, `${id} shows a command outside its folded blocks`).toEqual([]);
    }
  });
});

// Words and paths the cleanup retired. A runbook that still sends a reader to one is worse than silent: it reads as a
// way out. The console-flow pages, the index and R-01 (where every self code lands) are held to all of it; the finding
// runbooks R-02..R-21 are not on this list.
const RETIRED: readonly [string, RegExp][] = [
  ["render:deploy", /render:deploy/],
  ["a values file", /values file|values-ledger|\$VALUES|\bvalues\.yaml/],
  ["deploy/ tree", /\bdeploy\/(templates|values)|`deploy\/`/],
  ["operators.yaml", /operators\.yaml/],
  ["policy/ files", /policy\/(allowlists|suppressions|operators|content-bearing)/],
  ["R-secrets", /R-secrets/],
  ["the deleted operations document", new RegExp(`${GONE_DOCS[0]}\\.md`)],
  ["the deleted design document", new RegExp(`${GONE_DOCS[1]}\\.md`)],
  ["suppress command", /warden suppress|dist\/main\.js suppress/],
  ["the scan-suspended constant", /SCAN_SUSPENDED/],
  ["the manifest check", /check:manifests/],
  ["Slack identity pins", /SLACK_TEAM_ID|SLACK_BOT_ID|chat:write/],
];

describe("no page names what the cleanup deleted", () => {
  for (const id of [...FLOWS, "README", "R-01"]) {
    it(`${id}`, () => {
      const md = id === "README" ? read("runbooks/README.md") : page(id);
      for (const [what, re] of RETIRED) expect(md, `${id} still names ${what}`).not.toMatch(re);
    });
  }

  it("cites the deleted design document in no runbook at all", () => {
    for (const id of ids) expect(page(id), id).not.toContain(`${GONE_DOCS[1]}.md`);
  });
});

describe("every console link is a page and an anchor the console has", () => {
  // Defend's part of Settings is no policy row: its anchor is on the page in every state (settings/watching.test.ts).
  const settingsAnchors = new Set<string>([...SECTIONS, "s-defend", ...POLICY_KEYS.map((k) => rowId(k))]);
  const installAnchors = new Set<string>(INSTALL_PAGE.sections.map((s) => s.id));

  it("reads the anchors off the build, so the check below is not vacuous", () => {
    expect(settingsAnchors.has("people")).toBe(true);
    expect(settingsAnchors.has(rowId("scan.paused"))).toBe(true);
    expect(installAnchors.has("health")).toBe(true);
    expect(CONSOLE_LINK_PAGES).toContain("settings");
  });

  it("links only the closed list of pages, and an anchor that exists on each", () => {
    let seen = 0;
    for (const id of ids) {
      for (const m of page(id).matchAll(/\]\((\/[^)\s]*)\)/g)) {
        const target = m[1] as string;
        seen += 1;
        expect(CONSOLE_LINK.test(target), `${id}: ${target}`).toBe(true);
        const [path, anchor] = target.split("#");
        if (anchor === undefined) continue;
        if (path === "/settings") expect(settingsAnchors.has(anchor), `${id}: ${target}`).toBe(true);
        else if (path === "/install") expect(installAnchors.has(anchor), `${id}: ${target}`).toBe(true);
        else throw new Error(`${id}: ${target} names an anchor on a page whose anchors this test does not know`);
      }
    }
    expect(seen, "the book links the console at all").toBeGreaterThan(20);
  });
});

describe("every warden command a flow names is one the entry points parse", () => {
  const launcher = read("launcher/warden");
  const launcherWords = new Set(
    (/^\s*(setup \| upgrade[^)]*)\) ;;/m.exec(launcher)?.[1] ?? "").split("|").map((w) => w.trim()),
  );
  const cliWords = new Set([...usageText("setup").matchAll(/^ {2}([a-z]+) /gm)].map((m) => m[1] ?? ""));
  const known = new Set([...launcherWords, ...cliWords]);

  it("reads both command lists off the build", () => {
    for (const w of ["refresh", "door", "upgrade", "rollback", "uninstall", "footprint", "recover"]) {
      expect(launcherWords.has(w), w).toBe(true);
    }
    for (const w of ["show", "verify", "authority", "license"]) expect(cliWords.has(w), w).toBe(true);
  });

  it("names only those", () => {
    for (const id of [...FLOWS, "R-01"]) {
      for (const m of page(id).matchAll(/(?<![-\w/.])(?<!-n )warden ([a-z][a-z-]*)/g)) {
        const word = m[1] as string;
        if (word === "manual" || word === "move") continue; // the tail of a Job name in a kubectl line
        expect(known.has(word), `${id}: warden ${word}`).toBe(true);
      }
    }
  });
});

describe("every self code and every check id reaches a runbook that exists and names it", () => {
  const book = new Set(buildRunbooks(RUNBOOKS).pages.map((p) => p.id));
  const catalog = loadCatalog();
  const v025 = catalog.rules.find((r) => r.id === "V-025");

  it("sends a code that declares no runbook to V-025's, which is R-01", () => {
    expect(v025?.remediation).toBe("R-01");
    expect(LEGACY_UNDECLARED.length).toBeGreaterThan(0);
  });

  it("gives every code a page in the book, and the page names the code", () => {
    for (const code of SELF_CODE_LIST) {
      const runbook = selfCodeSpec(code).runbook ?? (v025?.remediation as string);
      expect(book.has(runbook), `${code} -> ${runbook}`).toBe(true);
      expect(page(runbook), `${runbook}.md does not name ${code}`).toContain(code);
    }
  });

  it("gives every check copy a rule whose remediation page is in the book", () => {
    const rules = new Map(catalog.rules.map((r) => [r.id, r]));
    for (const key of Object.keys(CHECK_COPY)) {
      const rule = rules.get(key.split("::")[0] as string);
      expect(rule, key).toBeDefined();
      for (const t of [rule?.remediation, ...(rule?.remediations ?? [])])
        expect(book.has(t as string), `${key} -> ${t}`).toBe(true);
    }
  });
});
