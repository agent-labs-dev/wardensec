import { describe, expect, it, vi } from "vitest";
import { QUERY_LIMIT } from "../collectors/aws/eks-audit-queries.js";
import { readSnapshot } from "../console/model/cases.js";
import { receiptGaps } from "../console/words/run-gaps.js";
import { stateKeys } from "../model/index.js";
import { TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS } from "../testing/authority-run.js";
import { makeOfflineEstate } from "./__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "./__fixtures__/live-runs.js";

// A full run whose audit-log self-admission query answers the fixed result cap: the read stays PARTIAL, and every page
// says it was cut at the query's limit, never at a budget a setting holds.

vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })),
    }),
  };
});

const insights = (ms: number): string => new Date(ms).toISOString().replace("T", " ").replace("Z", "");

describe("an audit log read cut at its query's result cap", () => {
  it("stays PARTIAL and is said as the fixed limit on the run's gaps and Now's list", async () => {
    const estate = makeOfflineEstate();
    const at = estate.clock.now() - 30 * 60_000;
    estate.scenario.eksAudit = {
      self_admission: Array.from({ length: QUERY_LIMIT }, (_, i) => ({
        "user.username": "system:serviceaccount:wardensec:wardensec",
        verb: "create",
        "objectRef.resource": "events",
        "objectRef.namespace": "wardensec",
        "objectRef.name": `wardensec-0.${i.toString(16)}`,
        "annotations.authorization.k8s.io/decision": "allow",
        "responseStatus.code": "201",
        has_credential: "1",
        bound: "1",
        pod_bound: "1",
        impersonated: "0",
        aws_auth: "0",
        controller_manager: "0",
        n: "1",
        sources: "1",
        first: insights(at),
        last: insights(at),
      })),
    };
    const full = await liveRun(estate, 1);
    const audit = full.artifacts.receipts.filter((r) => r.collector === "eks-audit");
    expect(audit.map((r) => [r.status, r.reason, r.errors.map((e) => e.code)])).toEqual([
      ["PARTIAL", "HighVolumeSkipped", ["ResultCap"]],
    ]);
    const gap = receiptGaps(audit).map((g) => g.why);
    expect(gap).toEqual([expect.stringContaining("cut at the query's fixed limit of 10,000 groups")]);
    expect(gap.join(" ")).not.toContain("Settings");
    const snap = readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
    if (!snap.ok) throw new Error(snap.path);
    const lines = snap.value.now.scope.not_visible.map((s) =>
      s.map((p) => (typeof p === "string" ? p : p.estate)).join(""),
    );
    const said = lines.filter((l) => l.startsWith("Kubernetes") || l.includes("audit"));
    expect(said.join(" ")).toContain("results cut at the query's fixed limit of 10,000 groups");
    expect(lines.join(" ")).not.toContain("volume budget");
  }, 300_000);
});
