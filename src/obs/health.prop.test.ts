import { describe, expect, it } from "vitest";
import { ASSURANCE_ROWS, type AssuranceRowId } from "../rules/selfcodes.js";
import type { TrustedTime } from "../time/trusted.js";
import { baseDraft, iso, lcg, T0, ulid, witnessView } from "./__fixtures__/telemetry.js";
import { type AssuranceRead, type HealthInput, healthOf, INTEGRITY_CHECKS, verdictFrom } from "./health.js";
import { HEALTH_CHECK_IDS } from "./labels.js";
import { buildTelemetry, type RunTelemetry, type RunTelemetryDraft } from "./telemetry.js";
import { checkRunbook, checkSentence } from "./words.js";

// the health contract under posture versus drift. Posture is not an input to the verdict: no posture row alone changes
// it, and the baseline estate (one account, one keeper, one synced passkey, colocated Witness, no guard, audit logs off
// by signed choice, one channel) with healthy runs reads `healthy`. A departure from a signed row fails the integrity
// check `assurance.drift`.

const HOUR = 3600;
const FINISH = T0 + 600_000;
const RANK = { healthy: 0, attention: 1, failing: 2, unknown: 2 } as const;

function telemetry(profile: "full" | "log", edit: (d: RunTelemetryDraft) => void = () => undefined): RunTelemetry {
  const d = baseDraft();
  d.profile = profile;
  if (profile === "log") d.run_id = ulid(2);
  d.collect.status.OK = 900;
  d.collect.cells_expected = 900;
  d.alarms_read_at = iso(T0);
  // One keeper: the baseline's authority.
  d.integrity.authority = { seq: 1, ok: true, refused_new: 0, pending_locked: 0, active_quiet: 0, keepers: 1 };
  edit(d);
  return buildTelemetry(d, { scopeSize: 50 });
}

function time(aws_ms: number): TrustedTime {
  return {
    local_ms: aws_ms,
    aws_ms,
    skew_ms: 0,
    now: { early: aws_ms, late: aws_ms },
    skewed: false,
    slow_readings: 0,
  };
}

// The baseline estate with healthy runs: the Witness lives in this account, and every posture row is as signed.
function baseline(assurance: AssuranceRead | null | "absent" = noDrift()): HealthInput {
  const full = telemetry("full");
  const log = telemetry("log");
  const w = witnessView();
  w.at = iso(FINISH + 300_000);
  w.placement = "colocated";
  w.heads = { full: full.run_id, log: log.run_id };
  const input: HealthInput = {
    telemetry: { full, log, orders: null },
    heads: {
      full: { run_id: full.run_id, state: "COMPLETE", finished_at: iso(FINISH), ingested_at: iso(FINISH + 5_000) },
      log: { run_id: log.run_id, state: "COMPLETE", finished_at: iso(FINISH), ingested_at: iso(FINISH + 5_000) },
      orders: null,
    },
    recent_full: [],
    orders_on: false,
    witness: w,
    witness_prev: null,
    witness_absent: false,
    intervals_s: { full: 6 * HOUR, log: HOUR },
    exports: [],
    scrape: null,
    projection_at: null,
    filters: "match",
    rollups: { missing: 0, unsealed: 0 },
    now: time(FINISH + 600_000),
  };
  if (assurance !== "absent") input.assurance = assurance;
  return input;
}

function noDrift(): AssuranceRead {
  return { rows: ASSURANCE_ROWS.map((id) => ({ id, drift: false })) };
}
const drifted = (...ids: AssuranceRowId[]): AssuranceRead => ({
  rows: ASSURANCE_ROWS.map((id) => ({ id, drift: ids.includes(id) })),
});
const statusOf = (input: HealthInput, scope: "full" | "integrity") =>
  healthOf(input, scope).checks.find((c) => c.id === "assurance.drift")?.status;

describe("the baseline estate reads healthy", () => {
  it("is healthy in both scopes with one keeper, a colocated Witness and every row as signed", () => {
    for (const scope of ["full", "integrity"] as const) {
      const v = healthOf(baseline(), scope);
      expect(v.verdict, scope).toBe("healthy");
      expect(statusOf(baseline(), scope)).toBe("pass");
    }
  });

  it("stays healthy when the panel was not read: assurance.drift is unknown, outside the core", () => {
    for (const read of [null, "absent"] as const) {
      for (const scope of ["full", "integrity"] as const) {
        expect(healthOf(baseline(read), scope).verdict).toBe("healthy");
        expect(statusOf(baseline(read), scope)).toBe("unknown");
      }
    }
  });
});

describe("assurance.drift", () => {
  it("is an integrity check with fixed sentences and a runbook", () => {
    expect(HEALTH_CHECK_IDS).toContain("assurance.drift");
    expect(INTEGRITY_CHECKS.has("assurance.drift")).toBe(true);
    for (const s of ["pass", "attention", "fail", "unknown"] as const) {
      expect(checkSentence("assurance.drift", s)).toMatch(/^[A-Z].*\.$/);
    }
    expect(checkRunbook("assurance.drift")).toMatch(/^R-/);
  });

  it("fails on any departure from a signed row, in both scopes, counting the rows", () => {
    for (const id of ASSURANCE_ROWS.filter((r) => r !== "installer_mfa")) {
      for (const scope of ["full", "integrity"] as const) {
        const v = healthOf(baseline(drifted(id)), scope);
        expect(v.verdict, `${id} ${scope}`).toBe("failing");
        const row = v.checks.find((c) => c.id === "assurance.drift");
        expect(row?.status).toBe("fail");
        expect(row?.value).toBe(1);
      }
    }
  });

  it("ignores the installer's MFA row: it is posture with no code", () => {
    expect(healthOf(baseline(drifted("installer_mfa")), "full").verdict).toBe("healthy");
  });

  it("refuses a malformed read as unknown, never as pass", () => {
    const bad = [
      { rows: [{ id: "keys", drift: "yes" }] },
      { rows: [{ id: "<b>guard</b>", drift: true }] },
      { rows: "all fine" },
    ] as unknown as AssuranceRead[];
    for (const read of bad) expect(statusOf(baseline(read), "full")).toBe("unknown");
  });

  it("reads a partial, empty or duplicated row list as unknown, never as pass (proof or silence)", () => {
    const all = noDrift().rows;
    const reads: AssuranceRead[] = [
      { rows: [] },
      { rows: all.filter((r) => r.id !== "guard" && r.id !== "witness") },
      { rows: all.slice(1) },
      { rows: [...all, { id: "keys", drift: false }] },
      { rows: [...all.slice(1), { id: "guard", drift: false }] },
    ];
    for (const read of reads) {
      for (const scope of ["full", "integrity"] as const) expect(statusOf(baseline(read), scope)).toBe("unknown");
    }
    // Every row once, in any order, is a full read.
    expect(statusOf(baseline({ rows: [...all].reverse() }), "full")).toBe("pass");
  });
});

describe("the properties", () => {
  const random = lcg(1017);

  it("no posture row alone changes the verdict", () => {
    // Every posture the panel can show, as long as nothing departed from what was signed: the verdict is the same as
    // with no panel at all, and the same as the baseline.
    for (let n = 0; n < 300; n++) {
      // Every row, read once each, in a drawn order (a partial read is unknown, tested above).
      const rows = [...ASSURANCE_ROWS]
        .map((id) => ({ id, drift: false, k: random() }))
        .sort((x, y) => x.k - y.k)
        .map(({ id, drift }) => ({ id, drift }));
      for (const scope of ["full", "integrity"] as const) {
        expect(healthOf(baseline({ rows }), scope).verdict).toBe(healthOf(baseline(noDrift()), scope).verdict);
      }
    }
    // Posture facts the scanner records (one keeper, a colocated Witness) are not drift either.
    for (const placement of ["own_account", "colocated"] as const) {
      const input = baseline();
      if (input.witness !== null) input.witness.placement = placement;
      expect(healthOf(input, "full").verdict).toBe("healthy");
    }
  });

  it("adding a failing condition never improves a verdict, assurance.drift included", () => {
    const STATUSES = ["pass", "attention", "fail", "unknown"] as const;
    for (let n = 0; n < 400; n++) {
      const checks = HEALTH_CHECK_IDS.map((id) => ({
        id,
        status: random() < 0.7 ? ("pass" as const) : (STATUSES[Math.floor(random() * 4)] ?? "pass"),
      }));
      for (const scope of ["full", "integrity"] as const) {
        const before = verdictFrom(checks, scope).verdict;
        const worse = checks.map((c) => (c.id === "assurance.drift" ? { ...c, status: "fail" as const } : c));
        expect(RANK[verdictFrom(worse, scope).verdict]).toBeGreaterThanOrEqual(RANK[before]);
        expect(verdictFrom(worse, scope).verdict).toBe("failing");
      }
    }
  });

  it("drifting more rows never improves healthOf", () => {
    for (let n = 0; n < 100; n++) {
      const some = ASSURANCE_ROWS.filter(() => random() < 0.3);
      const more = [...some, ASSURANCE_ROWS[Math.floor(random() * ASSURANCE_ROWS.length)] ?? "keys"];
      for (const scope of ["full", "integrity"] as const) {
        expect(RANK[healthOf(baseline(drifted(...more)), scope).verdict]).toBeGreaterThanOrEqual(
          RANK[healthOf(baseline(drifted(...some)), scope).verdict],
        );
      }
    }
  });
});
