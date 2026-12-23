import { describe, expect, it } from "vitest";
import { ACCOUNT, event, finding, RUN_ID } from "../model/__fixtures__/samples.js";
import type { EventRecord } from "../model/event.js";
import { type Finding, findingIdFor, fingerprintFor } from "../model/finding.js";
import type { IsoDateTime } from "../model/primitives.js";
import { property } from "../testing/rng.js";
import { buildCaseSeeds, customOnly, provenanceOfRule } from "./cases.js";
import {
  ANCHOR_QUALIFIERS,
  ATTACK_SIGNALS,
  caseStatus,
  type StatusFact,
  type StatusInput,
  type StatusSignal,
} from "./status.js";
import { buildEvidenceStore, type EvidenceStore, ReadonlyMapView } from "./store.js";

// A case seeded only by customer findings, or by pack findings whose rule has not graduated with measured precision,
// may be Suspected and may join others by code-confirmed links, but never reads Under attack on their strength. A
// vendor code finding that joins makes it an ordinary case.

const tid = (n: number): `t/${string}` => `t/00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const T = (min: number): string => new Date(Date.parse("2026-09-08T06:00:00Z") + min * 60_000).toISOString();

function ev(n: number, key: string): EventRecord {
  const base = event();
  return JSON.parse(
    JSON.stringify({
      ...base,
      tid: tid(n),
      time: T(n),
      event_name: "ListUsers",
      read_only: true,
      request: {},
      response_ref: undefined,
      resources: [],
      principal: {
        ...base.principal,
        arn_h: `${"0".repeat(28)}${String(1000 + n)}`,
        handle: "user-7",
        access_key_h: key,
      },
    }),
  ) as EventRecord;
}

function fnd(n: number, rule: string): Finding {
  const base = finding();
  const fingerprint = fingerprintFor(rule as Finding["rule_id"], 1, [`seed-${n}`]);
  return {
    ...base,
    finding_id: findingIdFor(fingerprint),
    fingerprint,
    rule_id: rule as Finding["rule_id"],
    mode: "log",
    state: "NEW",
    severity: { floor: "high", ceiling: "high", assigned: "high", reasons: [] },
    first_seen: T(n),
    last_seen: T(n),
    resources: [{ handle: "user-7", type: "AWS::IAM::User", asset_class: "identity" }],
    evidence: [{ ref: tid(n), fields: ["event_name"], ahash_at_eval: "a".repeat(64) }],
    facts: {},
  } as Finding;
}

// The store's schema admits only vendor rule ids until customer findings join the board (open item), so the store is
// built with a vendor id in each finding's place and handed to the seed builder with the real ids.
function seedsOf(findings: Finding[], graduated: readonly string[] = []) {
  const key = "1".padStart(32, "0");
  const built = buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: "2026-09-08T09:10:00Z",
    horizon: "2026-09-08T09:00:00Z",
    evidence: [],
    events: findings.map((_, i) => ev(i + 1, key)),
    findings: findings.map((f) => ({ ...f, rule_id: "V-004" })),
    history: { baseline: [], resolved: [] },
    aggregates: null,
    coverage: { receipts: [], controls: [], regions_by_account: { [ACCOUNT]: ["us-east-1"] }, clusters: [] },
  });
  const store: EvidenceStore = {
    ...built,
    findings: new ReadonlyMapView(findings.map((f) => [f.finding_id, f] as const)),
  };
  return buildCaseSeeds(store, [], { graduated }).cases;
}

describe("a case's provenance", () => {
  it("names customer and pack rules by their ids, and a graduated pack rule as code", () => {
    expect(provenanceOfRule("CR-001")).toBe("custom");
    expect(provenanceOfRule("P-004")).toBe("pack");
    expect(provenanceOfRule("P-004", ["P-004"])).toBe("code");
    expect(provenanceOfRule("V-002")).toBe("code");
    expect(customOnly(["CR-001", "P-004"])).toBe(true);
    expect(customOnly(["CR-001", "V-004"])).toBe(false);
    expect(customOnly(["CR-001", "P-004"], ["P-004"])).toBe(false);
    expect(customOnly([])).toBe(false);
  });

  it("marks a seed made only of customer or shadow pack findings, and not one a code finding joined", () => {
    const only = seedsOf([fnd(1, "CR-001"), fnd(2, "P-003")]);
    expect(only).toHaveLength(1);
    expect(only[0]?.custom_only).toBe(true);
    const joined = seedsOf([fnd(1, "CR-001"), fnd(2, "V-004")]);
    expect(joined).toHaveLength(1);
    expect(joined[0]?.custom_only).toBeUndefined();
    expect(seedsOf([fnd(1, "P-003")], ["P-003"])[0]?.custom_only).toBeUndefined();
  });
});

describe("a custom-only case never reads Under attack", () => {
  const NOW = Date.parse("2026-10-01T12:00:00.000Z");
  const iso = (ms: number): IsoDateTime => new Date(ms).toISOString() as IsoDateTime;
  const base = (over: Partial<StatusInput> = {}): StatusInput => ({
    now: iso(NOW),
    tick_ms: 900_000,
    seeds: [iso(NOW - 3_600_000)],
    signals: [],
    facts: [],
    actors: [],
    holds: [],
    workloads: [],
    decisions: [],
    coverage: [],
    ...over,
  });

  it("whatever signals and confirmed facts it carries, where the same history without the mark can", () => {
    let loudWithout = 0;
    property({ seed: 9091, runs: 400 }, (r) => {
      const at = () => iso(NOW - r.int(0, 6 * 3_600_000));
      const signals: StatusSignal[] = Array.from({ length: r.int(0, 3) }, () => ({
        at: at(),
        kind: r.pick(ATTACK_SIGNALS),
        iac: r.chance(0.2),
      }));
      const facts: StatusFact[] = Array.from({ length: r.int(0, 4) }, () => ({
        at: at(),
        kind: r.pick(["seen_active", ...ANCHOR_QUALIFIERS, "reaches_jewel", "from_outside"] as const),
      }));
      const h = base({ signals, facts });
      if (caseStatus(h).status === "active_attack") loudWithout += 1;
      const marked = caseStatus({ ...h, custom_only: true });
      expect(marked.status).not.toBe("active_attack");
      expect(marked.open_status).toBe("suspected");
    });
    // The property is not vacuous: the same histories unmarked do reach Under attack.
    expect(loudWithout).toBeGreaterThan(50);
  });

  it("stays Suspected with a confirmed sighting and a qualifier, and still closes by a signed close", () => {
    const h = base({
      facts: [
        { at: iso(NOW - 60_000), kind: "seen_active" },
        { at: iso(NOW - 60_000), kind: "escalates" },
      ],
    });
    expect(caseStatus(h).status).toBe("active_attack");
    expect(caseStatus({ ...h, custom_only: true }).status).toBe("suspected");
    const closed = caseStatus({
      ...h,
      custom_only: true,
      now: iso(NOW + 60_000),
      decisions: [{ kind: "close", through: iso(NOW), effective_at: iso(NOW) }],
    });
    expect(closed).toMatchObject({ status: "closed", open_status: "suspected" });
  });
});
