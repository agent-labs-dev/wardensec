import { describe, expect, it } from "vitest";
import { EKS_ONLY_SENTENCES } from "../src/console/__fixtures__/eks-only-sentences.js";
import {
  orgTrailMemberFindings,
  ownDefaultGroupFindings,
  parentZoneCheck,
  STARTUP_BACKLOG_S,
  startupLaneReceipts,
  startupStallSignals,
} from "../src/console/__fixtures__/scenario-checks.js";
import { SCENARIO_NAMES } from "../src/console/__fixtures__/scenarios.js";
import { RAIL } from "../src/console/html.js";
import { loadedConfig } from "../src/console/pages/__fixtures__/console.js";
import { dumpViolations, screenText } from "../src/console/words/plain.js";
import { TRAIL_OWNER_ACCOUNT } from "../src/rules/__fixtures__/V-002.js";
import { SCAN_VARIANTS } from "./console-fresh.js";
import {
  ECS,
  EDGE_IN_PARENT_ZONE,
  LANE_STARTUP_BACKLOG,
  LOCAL_SCENARIOS,
  type LocalConsole,
  localConsole,
  ORG_TRAIL_MEMBER,
} from "./console-local.js";

// The scenarios a false first-day statement needs (console-fresh.ts SCAN_VARIANTS): each built from the inputs a live
// install read, run through the product's own checks, so a statement check can be run against the local console. These
// tests hold the inputs and the pages' soundness, never what the pages conclude from them: that is the product's.

const as = { cookie: "wardensec_local_as=alice" };
const get = async (c: LocalConsole, path: string) => {
  const out = await c.serve({ method: "GET", url: path, headers: as, body: "" });
  return { status: out.status, body: String(out.body) };
};

// Every page a person opens from the rail and the pages the hand-check walks, and the first finding's own page.
const PAGES = [
  ...new Set([
    ...RAIL.map((r) => r.href),
    "/",
    "/needs",
    "/install",
    "/settings",
    "/assurance",
    "/defend",
    "/cases",
    "/findings",
    "/overview",
    "/runs",
    "/rules",
    "/agents",
    "/chat",
    "/posture",
    "/ledger",
    "/passkeys",
    "/vulnerabilities",
  ]),
];
// What a page shows when a value did not reach its template.
const BROKEN = /\bundefined\b|\bNaN\b|\[object [A-Za-z]|Invalid Date/;
const NEW_SCENARIOS = [ECS, ORG_TRAIL_MEMBER, EDGE_IN_PARENT_ZONE, LANE_STARTUP_BACKLOG] as const;

async function pagesOf(c: LocalConsole): Promise<Map<string, string>> {
  const findings = await get(c, "/findings");
  const fid = /href="\/f\/([^"#?]+)"/.exec(findings.body)?.[1];
  const out = new Map<string, string>();
  for (const path of [...PAGES, ...(fid === undefined ? [] : [`/f/${fid}`])]) {
    const r = await get(c, path);
    expect([200, 301], path).toContain(r.status);
    if (r.status === 200) out.set(path, r.body);
  }
  return out;
}

describe("the local console's scenarios", () => {
  it("are every name WARDEN_LOCAL_SCENARIO takes, each once, the first-scan variants among them", () => {
    expect(LOCAL_SCENARIOS).toEqual([
      ...SCENARIO_NAMES,
      "starting",
      "first-ended",
      "first-scan",
      "single",
      "single-ended",
      "attack-single",
      "attack-suspected",
      "suspected-estimate",
      "ecs",
      "org-trail-member",
      "edge-in-parent-zone",
      "lane-startup-backlog",
    ]);
    expect(new Set(LOCAL_SCENARIOS).size).toBe(LOCAL_SCENARIOS.length);
    expect(Object.keys(SCAN_VARIANTS).sort()).toEqual([...NEW_SCENARIOS].sort());
  });

  it("names every scenario in the default console's banner", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "quiet" });
    const banner = c.banner(8787);
    for (const name of LOCAL_SCENARIOS) expect(banner, name).toContain(name);
  }, 60_000);
});

describe.each(NEW_SCENARIOS)("the %s scenario", (name) => {
  it("serves every page without an error, a raw dump or a value that did not render", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: name });
    expect(c.banner(8787)).toContain(`scenario ${name}`);
    const pages = await pagesOf(c);
    expect(pages.size).toBeGreaterThan(15);
    for (const [path, body] of pages) {
      const text = screenText(body);
      expect(BROKEN.exec(text)?.[0], `${name} ${path}`).toBeUndefined();
      // A finding page shows its agent brief as a block on purpose; the rail pages hold no raw block.
      if (!path.startsWith("/f/")) expect(dumpViolations(body), `${name} ${path}`).toEqual([]);
    }
  }, 180_000);
});

describe("the inputs the scenarios hold", () => {
  const scanMs = Date.parse("2026-11-26T00:00:00Z");
  const firstEndedMs = scanMs - 10 * 60_000;
  const at = { account: "123456789012", region: "us-east-1", firstEndedMs };

  it("lane-startup-backlog: a first cycle that drained a quarter hour's backlog, then cycles that wait seconds", async () => {
    const parse = (t: string) => JSON.parse(t) as { ended: string; oldest_age_s: number };
    const later = startupLaneReceipts({ ...at, nowMs: scanMs + 18 * 60_000 }).map(parse);
    expect(later.at(-1)?.oldest_age_s).toBe(STARTUP_BACKLOG_S);
    expect(STARTUP_BACKLOG_S).toBeGreaterThan(900);
    // Newest first: at least six cycles in the hour, the newest fresh.
    expect(later.length).toBeGreaterThanOrEqual(6);
    expect(later[0]?.oldest_age_s).toBeLessThan(60);
    expect(later.slice(0, -2).every((r) => r.oldest_age_s < 10)).toBe(true);
    // The quarter hour the scan's own check reads holds the first cycle's backlog: the series it is given carries it.
    const atScan = startupLaneReceipts({ ...at, nowMs: scanMs }).map(parse);
    expect(
      atScan.some((r) => r.oldest_age_s === STARTUP_BACKLOG_S && Date.parse(r.ended) >= scanMs - 15 * 60_000),
    ).toBe(true);
    expect(await startupStallSignals({ ...at, scanMs })).not.toContainEqual(
      expect.objectContaining({ code: "LANE_STALLED" }),
    );
  });

  it("edge-in-parent-zone: the zone the edge stack names has no NS records of its own", async () => {
    const console = loadedConfig().config.console;
    // A name under a parent zone, with the parent's four name servers recorded, as setup records them for that choice.
    expect(console.edge.zone?.split(".").length).toBeGreaterThanOrEqual(3);
    expect(console.edge.zone_name_servers).toHaveLength(4);
    for (const authorityReachable of [true, false]) {
      const out = await parentZoneCheck({
        console,
        account: at.account,
        region: at.region,
        nowMs: scanMs,
        authorityReachable,
      });
      expect(out.signals.filter((s) => s.code === "EDGE_DELEGATION_DRIFT")).toEqual([]);
      expect(out.receipts.find((r) => r.code === "EDGE_DELEGATION_DRIFT")?.status).toBe(
        authorityReachable ? "complete" : "unobserved",
      );
    }
  });

  it("org-trail-member: the only trail is another account's organization trail, judged there", () => {
    const rows = orgTrailMemberFindings();
    expect(rows.map((f) => f.facts.check)).toEqual(["trail_cwlogs_unobserved"]);
    expect(rows[0]?.facts.owner_account).toBe(TRAIL_OWNER_ACCOUNT);
  });

  it("ecs: the network Warden's stack made keeps AWS's default group, open to itself and outward", () => {
    expect(ownDefaultGroupFindings().map((f) => f.facts.check)).toEqual(["default_sg_open"]);
  });
});

describe("the ecs scenario", () => {
  it("is an ECS console: no cluster, the board's ECS lines, the default group on Findings, no EKS-only sentence", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: ECS });
    const install = (await get(c, "/install")).body;
    expect((await get(c, "/install/reference/placement")).body).toContain('data-hosting="ecs"');
    expect(screenText((await get(c, "/findings")).body)).toContain("Default security group allows traffic");
    // The live-event reader's block reads the startup receipts: fresh cycles since the backlog.
    expect(screenText(install)).toMatch(
      /Live-event reader, last hour The newest cycle ended [^.]*\. Its oldest message waited \d s\./,
    );
    expect(screenText(install)).toContain("A scan recorded a live-event reader stall.");
    expect(screenText(install)).not.toContain("The live-event reader has stalled");
    expect(screenText(install)).toContain("Read from the organization's management account.");
    expect(screenText(await get(c, "/").then((r) => r.body))).toContain("1 critical problem.");
    expect(screenText(await get(c, "/posture").then((r) => r.body))).toMatch(/1 critical/);
    const findings = screenText((await get(c, "/findings")).body);
    expect(findings).toMatch(/1 critical/);
    expect(findings).toContain("GuardDuty is off in 17 regions");
    const pages = await pagesOf(c);
    for (const [path, body] of pages) {
      const text = screenText(body);
      expect(text, path).not.toMatch(/public DNS no longer names|no longer delegated/i);
      for (const s of EKS_ONLY_SENTENCES) expect(text, `${path} says "${s}" on ECS`).not.toContain(screenText(s));
    }
  }, 180_000);
});

describe.each([ECS, EDGE_IN_PARENT_ZONE])("unchecked public DNS on %s", (scenario) => {
  it("shows the console address in one muted Install row and keeps it off Home and Needs", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: scenario });
    const install = (await get(c, "/install")).body;
    const line = "Warden could not check public DNS for console.wardensec.example.com.";
    expect(install).toContain(`<p class="muted" data-console-dns-unchecked>${line}</p>`);
    for (const path of ["/", "/needs"]) expect((await get(c, path)).body).not.toContain(line);
    expect(install.split("</section>").find((part) => part.includes('id="needs"')) ?? "").not.toContain(line);
  }, 180_000);
});
