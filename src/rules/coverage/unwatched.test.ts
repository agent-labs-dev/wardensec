import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import neverQuiet from "../../authority/kernel/data/never-quiet.json" with { type: "json" };
import { Coverage } from "../../model/index.js";
import { replay } from "../../replay/scenario.js";
import { AFTER_VIEW, BEFORE_VIEW, BLIND_NEW_REGION, OPTED_IN_REGION } from "../../replay/scenarios/blind-new-region.js";
import { scopeGapNew } from "../../run/analyse.js";
import type { ScopePlan } from "../../run/scope.js";
import { coverageOf, knownPlacesView } from "../../run/steps/common.js";
import { ACCOUNT, OTHER_ACCOUNT, REGION, REGION2, resetCounters } from "../__fixtures__/estate.js";
import { RULES, RuleCtxInput, runDetection } from "../index.js";
import { isSelfCode, selfCodeArea, selfCodeSpec } from "../selfcodes.js";
import {
  type KnownPlacesView,
  NO_UNWATCHED,
  newlyUnwatched,
  SCOPE_GAP_NAMED_MAX,
  scopeGapSignals,
  type UnwatchedPlaces,
  unwatchedCounts,
  unwatchedPlaces,
} from "./unwatched.js";

// (.5, closes AB M3): coverage that counts only the scope reads 100 % while an intruder works in a region or account
// the scope never named. The places Warden knows and does not read are counted, sealed, and a place newly among
// them is SCOPE_GAP_NEW, raised through V-025 so it holds with every observability module gone.

const THIRD = "333333333333";
const FOURTH = "444444444444";
const EU = "eu-west-1";

function view(over: Partial<KnownPlacesView> = {}): KnownPlacesView {
  return {
    scoped_accounts: [ACCOUNT],
    org_accounts: null,
    regions: [{ account: ACCOUNT, status: "OK", covered: [REGION], not_covered: [] }],
    cluster_lists: [{ account: ACCOUNT, region: REGION, status: "OK" }],
    clusters: [],
    ...over,
  };
}

describe("unwatched known places", () => {
  it("leaves a single-account install with every enabled region in scope with nothing unwatched", () => {
    const u = unwatchedPlaces(view(), null);
    expect(u).toEqual({ accounts: [], regions: [], clusters: [] });
    expect(scopeGapSignals(u, u, ACCOUNT)).toEqual([]);
  });

  it("counts organization accounts outside the scope, enabled regions the scan skips and excluded clusters", () => {
    const u = unwatchedPlaces(
      view({
        scoped_accounts: [ACCOUNT, OTHER_ACCOUNT],
        org_accounts: [FOURTH, ACCOUNT, THIRD, OTHER_ACCOUNT],
        regions: [
          { account: ACCOUNT, status: "OK", covered: [REGION], not_covered: [REGION2, EU] },
          { account: OTHER_ACCOUNT, status: "OK", covered: [REGION, REGION2], not_covered: [] },
        ],
        cluster_lists: [
          { account: ACCOUNT, region: REGION, status: "OK" },
          { account: OTHER_ACCOUNT, region: REGION2, status: "OK" },
        ],
        clusters: [
          { account: ACCOUNT, region: REGION, name: "watched-from-aws", mode: "aws" },
          { account: ACCOUNT, region: REGION, name: "home", mode: "resident" },
          { account: OTHER_ACCOUNT, region: REGION2, name: "left-out", mode: "excluded" },
        ],
      }),
      null,
    );
    expect(u).toEqual({
      accounts: [THIRD, FOURTH],
      regions: [
        { account: ACCOUNT, region: EU },
        { account: ACCOUNT, region: REGION2 },
      ],
      clusters: [{ account: OTHER_ACCOUNT, region: REGION2, cluster: "left-out" }],
    });
    expect(unwatchedCounts({ accounts: 2, regions: 3, clusters: 2 }, u)).toEqual({
      accounts: { watched: 2, unwatched: 2 },
      regions: { watched: 3, unwatched: 2 },
      clusters: { watched: 2, unwatched: 1 },
    });
  });

  it("carries the previous run's places forward where a source did not answer, so a failed read never empties the record", () => {
    const previous: UnwatchedPlaces = {
      accounts: [THIRD],
      regions: [{ account: ACCOUNT, region: REGION2 }],
      clusters: [{ account: ACCOUNT, region: REGION, cluster: "left-out" }],
    };
    // The organisation list unread, ListRegions denied (the static stand-in names nothing), ListClusters failed.
    const failed = unwatchedPlaces(
      view({
        org_accounts: null,
        regions: [{ account: ACCOUNT, status: "DENIED", covered: [REGION], not_covered: [] }],
        cluster_lists: [{ account: ACCOUNT, region: REGION, status: "FAILED" }],
      }),
      previous,
    );
    expect(failed).toEqual(previous);
    expect(scopeGapSignals(failed, previous, ACCOUNT)).toEqual([]);
    // The next good read that still sees them raises nothing either: no flap.
    const back = unwatchedPlaces(
      view({
        org_accounts: [ACCOUNT, THIRD],
        regions: [{ account: ACCOUNT, status: "OK", covered: [REGION], not_covered: [REGION2] }],
        clusters: [{ account: ACCOUNT, region: REGION, name: "left-out", mode: "excluded" }],
      }),
      failed,
    );
    expect(back).toEqual(previous);
    expect(scopeGapSignals(back, failed, ACCOUNT)).toEqual([]);
  });

  it("drops a place once it is watched, and a place an authoritative listing no longer returns", () => {
    const previous: UnwatchedPlaces = {
      accounts: [THIRD],
      regions: [{ account: ACCOUNT, region: REGION2 }],
      clusters: [{ account: ACCOUNT, region: REGION, cluster: "gone" }],
    };
    const u = unwatchedPlaces(
      view({
        scoped_accounts: [ACCOUNT, THIRD],
        org_accounts: null,
        regions: [{ account: ACCOUNT, status: "DENIED", covered: [REGION, REGION2], not_covered: [] }],
      }),
      previous,
    );
    expect(u).toEqual(NO_UNWATCHED);
  });

  it("drops the previous run's places of an account no longer in scope (the account itself is what is unwatched)", () => {
    const previous: UnwatchedPlaces = {
      accounts: [],
      regions: [{ account: THIRD, region: REGION2 }],
      clusters: [{ account: THIRD, region: REGION, cluster: "x" }],
    };
    const u = unwatchedPlaces(view({ org_accounts: [ACCOUNT, THIRD] }), previous);
    expect(u).toEqual({ accounts: [THIRD], regions: [], clusters: [] });
  });

  it("writes the same bytes for the same places in any order", () => {
    const a = unwatchedPlaces(
      view({ regions: [{ account: ACCOUNT, status: "OK", covered: [REGION], not_covered: [EU, REGION2, EU] }] }),
      null,
    );
    const b = unwatchedPlaces(
      view({ regions: [{ account: ACCOUNT, status: "OK", covered: [REGION], not_covered: [REGION2, EU] }] }),
      null,
    );
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
  });
});

describe("SCOPE_GAP_NEW", () => {
  it("is a high, pinned, never-quiet core self code with its own runbook section, outside the obs area", () => {
    expect(isSelfCode("SCOPE_GAP_NEW")).toBe(true);
    expect(selfCodeArea("SCOPE_GAP_NEW")).toBe("core");
    const spec = selfCodeSpec("SCOPE_GAP_NEW");
    expect(spec.band).toEqual(["high", "high"]);
    expect(spec.channel).toBe("page");
    expect(spec.runbook).toBe("R-obs-sight");
    const page = readFileSync(fileURLToPath(new URL("../../../runbooks/R-obs-sight.md", import.meta.url)), "utf8");
    expect(page.split("\n").filter((l) => l === "## `SCOPE_GAP_NEW`")).toHaveLength(1);
    expect(neverQuiet.self_codes).toContain("SCOPE_GAP_NEW");
  });

  it("is never order-eligible: no clause names it", () => {
    const dir = fileURLToPath(new URL("../clauses/", import.meta.url));
    // Every file under the clauses tree, subdirectories included (a directory is not a file to read).
    for (const f of readdirSync(dir, { recursive: true, encoding: "utf8" })) {
      if (!f.endsWith(".ts")) continue;
      expect(readFileSync(`${dir}${f}`, "utf8"), f).not.toContain("SCOPE_GAP_NEW");
    }
  });

  it("raises nothing without a previous record: a first run, or the first run after an upgrade", () => {
    const u = unwatchedPlaces(view({ org_accounts: [ACCOUNT, THIRD] }), null);
    expect(u.accounts).toEqual([THIRD]);
    expect(scopeGapSignals(u, null, ACCOUNT)).toEqual([]);
  });

  it("raises one signal per newly unwatched place, scoped to the place, with a closed subject", () => {
    const previous: UnwatchedPlaces = { accounts: [THIRD], regions: [], clusters: [] };
    const current: UnwatchedPlaces = {
      accounts: [THIRD, FOURTH],
      regions: [{ account: ACCOUNT, region: EU }],
      clusters: [{ account: ACCOUNT, region: REGION2, cluster: "new-one" }],
    };
    expect(newlyUnwatched(current, previous).accounts).toEqual([FOURTH]);
    expect(scopeGapSignals(current, previous, ACCOUNT)).toEqual([
      { code: "SCOPE_GAP_NEW", account: FOURTH, subject: "account", facts: { kind: "account" } },
      { code: "SCOPE_GAP_NEW", account: ACCOUNT, region: EU, subject: "region", facts: { kind: "region" } },
      {
        code: "SCOPE_GAP_NEW",
        account: ACCOUNT,
        cluster: "new-one",
        subject: "cluster",
        facts: { kind: "cluster", region: REGION2 },
      },
    ]);
  });

  it("raises a place that was watched last run and is unwatched now (the scope narrowed)", () => {
    const previous = unwatchedPlaces(
      view({ regions: [{ account: ACCOUNT, status: "OK", covered: [REGION, EU], not_covered: [] }] }),
      null,
    );
    const current = unwatchedPlaces(
      view({ regions: [{ account: ACCOUNT, status: "OK", covered: [REGION], not_covered: [EU] }] }),
      previous,
    );
    expect(scopeGapSignals(current, previous, ACCOUNT).map((s) => [s.account, s.region])).toEqual([[ACCOUNT, EU]]);
  });

  it("names at most a bounded number of places per kind and counts the rest on one hub line", () => {
    const many = Array.from({ length: SCOPE_GAP_NAMED_MAX + 7 }, (_, i) => String(i + 1).padStart(12, "0"));
    const signals = scopeGapSignals({ accounts: many, regions: [], clusters: [] }, NO_UNWATCHED, ACCOUNT);
    expect(signals).toHaveLength(SCOPE_GAP_NAMED_MAX + 1);
    expect(signals.at(-1)).toEqual({
      code: "SCOPE_GAP_NEW",
      account: ACCOUNT,
      subject: "account_more",
      facts: { kind: "account", more: 7 },
    });
  });

  it("files a high V-025 finding per signal that parses through the rule context", () => {
    resetCounters();
    const signals = scopeGapSignals(
      { accounts: [THIRD], regions: [{ account: ACCOUNT, region: EU }], clusters: [] },
      NO_UNWATCHED,
      ACCOUNT,
    );
    const out = runDetection({
      ctx: RuleCtxInput.parse({
        clock: { now: "2026-09-08T06:00:00Z" },
        run: { run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN", hub_account: ACCOUNT },
        self: { signals },
      }),
      rules: RULES,
    });
    const gaps = out.findings.filter((f) => f.facts.code === "SCOPE_GAP_NEW");
    expect(gaps.map((f) => [f.account, f.region ?? "-", f.severity.assigned, f.facts.subject]).sort()).toEqual([
      [ACCOUNT, EU, "high", "region"],
      [THIRD, "-", "high", "account"],
    ]);
  });
});

describe("replay blind-new-region", () => {
  it("raises SCOPE_GAP_NEW for the opted-in region and not for the region already unwatched", () => {
    const previous = unwatchedPlaces(BEFORE_VIEW, null);
    const current = unwatchedPlaces(AFTER_VIEW, previous);
    expect(current.regions.map((r) => r.region).sort()).toEqual([OPTED_IN_REGION, REGION2].sort());
    expect(scopeGapSignals(current, previous, ACCOUNT).map((s) => s.region)).toEqual([OPTED_IN_REGION]);
  });

  it("is detected end to end by the rule engine", () => {
    resetCounters();
    const result = replay(BLIND_NEW_REGION);
    expect(result.errors).toEqual([]);
    expect(result.steps.map((s) => [s.id, s.held])).toEqual([["region-opted-in-outside-scope", true]]);
    expect(result.detected).toBe(1);
  });
});

describe("the run seals the record and compares against the baseline's", () => {
  function plan(notCovered: readonly string[]): ScopePlan {
    return {
      hub_account: ACCOUNT,
      accounts: [
        { account: ACCOUNT, session: "hub", status: "OK", in_org: false, regions: [REGION], provisional: false },
      ],
      org: { mode: "none", accounts: null },
      known_places: {
        regions: [
          {
            account: ACCOUNT,
            api: "account:ListRegions",
            status: "OK",
            enabled: [REGION, ...notCovered],
            covered: [REGION],
            not_covered: [...notCovered],
          },
        ],
        clusters: [],
      },
      clusters: [],
      receipts: [],
      controls: [],
      cells: [],
      regions_by_account: { [ACCOUNT]: [REGION] },
    } as unknown as ScopePlan;
  }

  it("maps the scope plan to the view", () => {
    expect(knownPlacesView(plan([EU]))).toEqual(
      view({ regions: [{ account: ACCOUNT, status: "OK", covered: [REGION], not_covered: [EU] }], cluster_lists: [] }),
    );
  });

  it("writes the unwatched places into the manifest's coverage block, and a block without them still parses", () => {
    const cov = coverageOf(plan([EU]), [], [], "2026-09-08T06:00:00Z", [], null);
    expect(cov.unwatched).toEqual({ accounts: [], regions: [{ account: ACCOUNT, region: EU }], clusters: [] });
    expect(Coverage.parse(cov).unwatched).toEqual(cov.unwatched);
    const { unwatched: _dropped, ...older } = cov;
    expect(Coverage.parse(older).unwatched).toBeUndefined();
  });

  it("raises SCOPE_GAP_NEW from the baseline's record, and nothing from a baseline without one", () => {
    const before = coverageOf(plan([]), [], [], "2026-09-08T06:00:00Z", [], null).unwatched;
    expect(scopeGapNew(plan([EU]), before).map((s) => [s.code, s.region])).toEqual([["SCOPE_GAP_NEW", EU]]);
    expect(scopeGapNew(plan([EU]), undefined)).toEqual([]);
  });
});
