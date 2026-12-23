import { describe, expect, it } from "vitest";
import { CLUSTER_LOG_OFF, type CollectorReceipt, IDENTITY_CENTER_ELSEWHERE, ORG_ADMIN_ONLY } from "../model/receipt.js";
import { readGaps } from "../render/layouts.js";
import { HOME_REGION, makeOfflineEstate } from "./__fixtures__/estate.js";
import { liveRun } from "./__fixtures__/live-runs.js";

// A healthy install in one account that is a plain member of an organization it does not manage, with the
// organization's Identity Center instance owned by the management account and the cluster's control-plane logs off: the
// shape most single-account installs have. Three of its reads cannot apply there. They are not reads that failed: the
// first full scan and the next hourly check end COMPLETE, nothing counts as unread that could have been read, and the
// reads that cannot apply are still listed with their reasons. The same estate with a real denial on a read that should
// work (the instance owned by the hub itself) ends PARTIAL as before.

const QUARTER_HOUR = 15 * 60 * 1000;
const DAY = 24 * 60 * 60 * 1000;
const OWN_DAY = ["AssumeRole", "GetParameter", "ListAttachedRolePolicies"] as const;
const TIMEOUT = 240_000;

const of = (receipts: readonly CollectorReceipt[], collector: string, place?: string) =>
  receipts.filter((r) => r.collector === collector && (place === undefined || (r.region ?? r.cluster) === place));

const declared = (receipts: readonly CollectorReceipt[]) =>
  receipts.flatMap((r) => (r.declared ?? []).map((d) => `${r.collector}:${d.subject}:${d.code}`)).sort();

const coverageCodes = (findings: readonly { rule_id: string; facts: Record<string, unknown> }[]) =>
  findings
    .filter((f) => f.rule_id === "V-025")
    .map((f) => `${String(f.facts.code)}:${String(f.facts.collector ?? f.facts.subject)}`)
    .sort();

describe("a single-account install's reads that cannot apply where it runs", () => {
  it(
    "the first full scan and the next hourly check end COMPLETE, and the reads that cannot apply are listed with reasons",
    async () => {
      const estate = makeOfflineEstate();
      estate.scenario.singleAccount = { idcOwner: "management" };
      // The install's own day in the event history: its read session assumes roles, reads parameters and lists IAM
      // once a minute, more than a name's page cap holds.
      estate.scenario.ownBusy = OWN_DAY;
      const full = await liveRun(estate, 1);
      const receipts = full.artifacts.receipts;

      expect(full.state).toBe("COMPLETE");
      expect(full.summary.coverage?.receipts).toMatchObject({ partial: 0, failed: 0, suspect_zero: 0 });
      expect(full.summary.coverage?.org_mode).toBe("member");
      for (const r of [
        ...of(receipts, "orgs"),
        ...of(receipts, "identity-center", HOME_REGION),
        ...of(receipts, "eks-audit"),
      ])
        expect(r.status, `${r.collector} ${r.region ?? r.cluster}`).toBe("OK");
      expect(declared(receipts)).toEqual(
        [
          `eks-audit:audit_stream:${CLUSTER_LOG_OFF}`,
          `identity-center:permission_sets:${IDENTITY_CENTER_ELSEWHERE}`,
          `orgs:org_accounts:${ORG_ADMIN_ONLY}`,
          `orgs:org_delegated_admins:${ORG_ADMIN_ONLY}`,
          `orgs:org_policies:${ORG_ADMIN_ONLY}`,
          `orgs:org_roots:${ORG_ADMIN_ONLY}`,
          `orgs:org_service_access:${ORG_ADMIN_ONLY}`,
        ].sort(),
      );
      // Nothing is unread that could have been read: no gap is a refusal, a stop or an unread scope.
      const gaps = readGaps({ receipts });
      expect(gaps.filter((g) => g.kind !== "not_applicable")).toEqual([]);
      expect(gaps.map((g) => `${g.collector}:${g.reason}`).sort()).toEqual(
        [
          `eks-audit:${CLUSTER_LOG_OFF}`,
          `identity-center:${IDENTITY_CENTER_ELSEWHERE}`,
          ...Array.from({ length: 5 }, () => `orgs:${ORG_ADMIN_ONLY}`),
        ].sort(),
      );
      // No coverage gap and no "expected read permission denied" is filed for a read that cannot apply here.
      const codes = coverageCodes(full.artifacts.findings);
      expect(codes.filter((c) => c.startsWith("COVERAGE_GAP:"))).toEqual([]);
      expect(codes.filter((c) => c.startsWith("EXPECTED_PERMISSION_MISSING:"))).toEqual([]);
      // The event history read whole: the install's own rows never filled a name's cap.
      expect(of(receipts, "cloudtrail-events", HOME_REGION)[0]).toMatchObject({ status: "OK" });
      expect(codes.filter((c) => c.startsWith("EVENT_READ_FLOODED:"))).toEqual([]);

      estate.clock.advance(QUARTER_HOUR);
      const hourly = await liveRun(estate, 2, { again: true, profile: "log" });
      expect(hourly.state).toBe("COMPLETE");
      expect(hourly.summary.coverage?.receipts).toMatchObject({ partial: 0, failed: 0 });
      expect(readGaps({ receipts: hourly.artifacts.receipts }).filter((g) => g.kind !== "not_applicable")).toEqual([]);
    },
    TIMEOUT,
  );

  it(
    "the same estate with a real denial on a read that should work ends PARTIAL, and the denial is named",
    async () => {
      const estate = makeOfflineEstate();
      estate.scenario.singleAccount = { idcOwner: "hub" };
      const full = await liveRun(estate, 1);
      expect(full.state).toBe("PARTIAL");
      const [idc] = of(full.artifacts.receipts, "identity-center", HOME_REGION);
      expect(idc).toMatchObject({
        status: "PARTIAL",
        reason: "AccessDenied",
        expected_actions_denied: ["sso:ListPermissionSets"],
      });
      expect(idc?.declared).toBeUndefined();
      expect(readGaps({ receipts: full.artifacts.receipts })).toContainEqual({
        kind: "refused",
        collector: "identity-center",
        account: idc?.account,
        place: HOME_REGION,
        reason: "AccessDenied",
        api: "sso:ListPermissionSets",
      });
    },
    TIMEOUT,
  );

  it(
    "sight of another account's instance, once lost, stays a denial on every later full scan, never 'not applicable'",
    async () => {
      const estate = makeOfflineEstate();
      // The hub is the instance's delegated administrator: the first full scan reads its permission sets.
      estate.scenario.singleAccount = { idcOwner: "management", idcDelegated: true };
      const first = await liveRun(estate, 1);
      const [read] = of(first.artifacts.receipts, "identity-center", HOME_REGION);
      expect(read).toMatchObject({ status: "OK", expected_actions_denied: [] });
      expect(read?.declared).toBeUndefined();

      // The delegation is withdrawn. The next full scan has the sets in its baseline; the ones after it have only the
      // refusal there. Every one of them names the denial.
      estate.scenario.singleAccount = { idcOwner: "management" };
      for (const n of [2, 3, 4]) {
        estate.clock.advance(DAY);
        const refused = await liveRun(estate, n, { again: true });
        expect(refused.state, `full scan ${n}`).toBe("PARTIAL");
        const [idc] = of(refused.artifacts.receipts, "identity-center", HOME_REGION);
        expect(idc, `full scan ${n}`).toMatchObject({
          status: "PARTIAL",
          reason: "AccessDenied",
          expected_actions_denied: ["sso:ListPermissionSets"],
        });
        expect(idc?.declared, `full scan ${n}`).toBeUndefined();
        expect(readGaps({ receipts: refused.artifacts.receipts })).toContainEqual(
          expect.objectContaining({ kind: "refused", collector: "identity-center", api: "sso:ListPermissionSets" }),
        );
      }
    },
    TIMEOUT,
  );

  it(
    "a full scan whose listing failed for another reason keeps the memory: the next refusals are still denials",
    async () => {
      const estate = makeOfflineEstate();
      estate.scenario.singleAccount = { idcOwner: "management", idcDelegated: true };
      expect((await liveRun(estate, 1)).state).toBe("COMPLETE");

      // Refused, failed (a server error), refused, refused, then two failures in a row and a refusal again.
      const steps = ["refused", "failed", "refused", "refused", "failed", "failed", "refused"] as const;
      for (const [i, step] of steps.entries()) {
        const n = i + 2;
        estate.clock.advance(DAY);
        estate.scenario.singleAccount = { idcOwner: "management", ...(step === "failed" ? { idcFails: true } : {}) };
        const run = await liveRun(estate, n, { again: true });
        expect(run.state, `full scan ${n}`).toBe("PARTIAL");
        const [idc] = of(run.artifacts.receipts, "identity-center", HOME_REGION);
        expect(idc?.declared, `full scan ${n}`).toBeUndefined();
        if (step === "failed") {
          expect(idc, `full scan ${n}`).toMatchObject({ status: "PARTIAL", expected_actions_denied: [] });
          continue;
        }
        expect(idc, `full scan ${n}`).toMatchObject({
          status: "PARTIAL",
          reason: "AccessDenied",
          expected_actions_denied: ["sso:ListPermissionSets"],
        });
        expect(readGaps({ receipts: run.artifacts.receipts })).toContainEqual(
          expect.objectContaining({ kind: "refused", collector: "identity-center", api: "sso:ListPermissionSets" }),
        );
      }
    },
    TIMEOUT,
  );

  it(
    "an instance this account never could read stays not applicable on every full scan, a failed scan between",
    async () => {
      const estate = makeOfflineEstate();
      const steps = ["refused", "refused", "refused", "failed", "refused"] as const;
      for (const [i, step] of steps.entries()) {
        const n = i + 1;
        if (n > 1) estate.clock.advance(DAY);
        estate.scenario.singleAccount = { idcOwner: "management", ...(step === "failed" ? { idcFails: true } : {}) };
        const run = await liveRun(estate, n, n > 1 ? { again: true } : undefined);
        const [idc] = of(run.artifacts.receipts, "identity-center", HOME_REGION);
        if (step === "failed") {
          expect(run.state, `full scan ${n}`).toBe("PARTIAL");
          continue;
        }
        expect(run.state, `full scan ${n}`).toBe("COMPLETE");
        expect(idc, `full scan ${n}`).toMatchObject({ status: "OK", expected_actions_denied: [] });
        expect(
          (idc?.declared ?? []).map((d) => d.code),
          `full scan ${n}`,
        ).toEqual([IDENTITY_CENTER_ELSEWHERE]);
      }
    },
    TIMEOUT,
  );

  it(
    "a refusal whose only history is failed scans is a denial, never 'not applicable'",
    async () => {
      const estate = makeOfflineEstate();
      estate.scenario.singleAccount = { idcOwner: "management", idcFails: true };
      expect((await liveRun(estate, 1)).state).toBe("PARTIAL");
      estate.clock.advance(DAY);
      estate.scenario.singleAccount = { idcOwner: "management" };
      const run = await liveRun(estate, 2, { again: true });
      expect(run.state).toBe("PARTIAL");
      const [idc] = of(run.artifacts.receipts, "identity-center", HOME_REGION);
      expect(idc).toMatchObject({ status: "PARTIAL", expected_actions_denied: ["sso:ListPermissionSets"] });
      expect(idc?.declared).toBeUndefined();
    },
    TIMEOUT,
  );

  it(
    "a name called more often than the read's time holds, by anyone else, still stops at its cap, and the run says so",
    async () => {
      const estate = makeOfflineEstate();
      estate.scenario.singleAccount = { idcOwner: "management" };
      estate.scenario.flooded = { names: ["AssumeRole"], everyMs: 5_000, pageCostMs: 3_000 };
      const full = await liveRun(estate, 1);
      expect(full.state).toBe("PARTIAL");
      expect(of(full.artifacts.receipts, "cloudtrail-events", HOME_REGION)[0]).toMatchObject({
        status: "PARTIAL",
        reason: "PaginationIncomplete",
      });
      expect(coverageCodes(full.artifacts.findings)).toContain("EVENT_READ_FLOODED:ember_probe");
    },
    TIMEOUT,
  );
});
