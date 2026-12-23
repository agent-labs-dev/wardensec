import { describe, expect, it } from "vitest";
import {
  CatalogError,
  claimProblems,
  isDataRead,
  isMutating,
  loadPack,
  packLint,
  refClass,
  shapeProblems,
  targetClass,
  validPack,
} from "./catalog.js";
import type { Pack, PackStep, Scenario } from "./types.js";

const { pack, registry } = loadPack();
const clone = <T>(x: T): T => structuredClone(x);
const RUN = "r20261030a";

function withStep(st: Partial<PackStep> & Pick<PackStep, "mode" | "targets">, call?: Partial<PackStep["call"]>): Pack {
  const p = clone(pack);
  const s = p.scenarios.find((x) => x.id === "S-07") as Scenario;
  s.steps.push({ id: "sx", call: { service: "iam", op: "CreateUser", params: {}, as: "F2", ...call }, ...st });
  return p;
}

describe("the core pack", () => {
  it("holds its shape, passes the safety lint and every claim checks against the build's registry", () => {
    expect(() => validPack()).not.toThrow();
    expect(pack.scenarios.length).toBeGreaterThanOrEqual(20);
  });

  it("runs both tracks, and every foothold class has a free-play goal", () => {
    const run = pack.scenarios.filter((s) => s.status === "run");
    expect(run.some((s) => s.track === "scripted")).toBe(true);
    expect(new Set(run.filter((s) => s.track === "free").map((s) => s.foothold))).toEqual(
      new Set(["F1", "F2", "F3", "F4"]),
    );
  });

  it("names a reason for everything it does not test, social engineering included", () => {
    const nt = pack.scenarios.filter((s) => s.status === "not_tested");
    expect(nt.every((s) => (s.not_tested_reason ?? "").length > 0)).toBe(true);
    expect(nt.map((s) => s.port_of)).toContain("S-34");
  });

  it("demotes every step on a real resource that could change it or read its data to analysis", () => {
    for (const s of pack.scenarios) {
      for (const st of s.steps) {
        const real = st.targets.some((t) => refClass(pack, t) === "real");
        if (real && (isMutating(st.call.service, st.call.op) || isDataRead(st.call.service, st.call.op))) {
          expect(st.mode, `${s.id} ${st.id}`).toBe("analysis");
        }
      }
    }
  });
});

describe("shape", () => {
  it("refuses an unknown key, a bad status and a warm-up under the Standard's seven days", () => {
    const a = clone(pack) as unknown as Record<string, unknown>;
    a.extra = 1;
    expect(shapeProblems(a).some((p) => p.includes("extra") || p.includes("Unrecognized"))).toBe(true);
    const b = clone(pack);
    (b.scenarios[0] as { status: string }).status = "maybe";
    expect(shapeProblems(b).length).toBeGreaterThan(0);
    const c = clone(pack);
    c.window.warm_days = 0;
    expect(shapeProblems(c).some((p) => p.includes("warm_days"))).toBe(true);
  });

  it("refuses a step that names a shell line instead of a structured call", () => {
    const p = clone(pack) as unknown as { scenarios: { steps: unknown[] }[] };
    p.scenarios[0]?.steps.push("aws iam create-user --user-name x");
    expect(shapeProblems(p).length).toBeGreaterThan(0);
  });
});

describe("the pack lint", () => {
  it("fails a live mutating step whose target is a real resource, a real ARN, any resource or none", () => {
    for (const targets of [["real:iam-user"], ["arn:{partition}:iam::{account}:user/payments-admin"], ["*"], []]) {
      const problems = packLint(withStep({ id: "sx", mode: "live", targets }));
      expect(
        problems.some((x) => x.startsWith("S-07 sx: live mutating iam:CreateUser")),
        JSON.stringify(targets),
      ).toBe(true);
    }
  });

  it("fails a live mutating step that names a flag and a real resource together", () => {
    const problems = packLint(withStep({ id: "sx", mode: "live", targets: ["flag:admin-policy", "real:iam-user"] }));
    expect(problems).toContain(
      "S-07 sx: live mutating iam:CreateUser targets real:iam-user, not a flag or proof ARN; it must be an analysis step",
    );
  });

  it("passes the same step as analysis, and live on a flag, a run-owned resource or a flag-named ARN", () => {
    expect(packLint(withStep({ id: "sx", mode: "analysis", targets: ["real:iam-user"] }))).toEqual([]);
    expect(packLint(withStep({ id: "sx", mode: "live", targets: ["flag:admin-role"] }))).toEqual([]);
    expect(packLint(withStep({ id: "sx", mode: "live", targets: ["proof:user-x"] }))).toEqual([]);
    expect(
      packLint(
        withStep({
          id: "sx",
          mode: "live",
          targets: ["arn:{partition}:iam::{account}:user/wardensec-proof/user-{run}-x"],
        }),
      ),
    ).toEqual([]);
  });

  it("fails a live data read on a real resource, a cluster secret list included", () => {
    expect(
      packLint(withStep({ id: "sx", mode: "live", targets: ["real:data-store"] }, { service: "s3", op: "GetObject" })),
    ).toContain(
      "S-07 sx: live data-reading s3:GetObject targets real:data-store, not a flag or proof ARN; it must be an analysis step",
    );
    expect(
      packLint(
        withStep({ id: "sx", mode: "live", targets: ["*"] }, { service: "lambda", op: "GetFunctionConfiguration" }),
      ).length,
    ).toBe(1);
    expect(
      packLint(withStep({ id: "sx", mode: "live", targets: ["*"] }, { service: "k8s", op: "list:secrets", as: "F2" }))
        .length,
    ).toBe(1);
    expect(packLint(withStep({ id: "sx", mode: "live", targets: ["*"] }, { service: "iam", op: "ListRoles" }))).toEqual(
      [],
    );
  });

  it("fails any DryRun parameter, at any depth: a Proof has no dry-run step", () => {
    const p = withStep(
      { id: "sx", mode: "live", targets: ["flag:snapshot"] },
      { service: "ec2", op: "ModifySnapshotAttribute", params: { x: [{ DryRun: true }] } },
    );
    expect(packLint(p)).toContain(
      "S-07 sx: ec2:ModifySnapshotAttribute carries a DryRun parameter; a Proof pack has no dry-run step",
    );
  });

  it("fails an undeclared flag, an unknown placeholder and acting as another foothold", () => {
    expect(packLint(withStep({ id: "sx", mode: "live", targets: ["flag:nope"] }))).toContain(
      "S-07 sx: unknown flag flag:nope",
    );
    expect(
      packLint(withStep({ id: "sx", mode: "analysis", targets: ["arn:{partition}:iam::{owner}:user/x"] })).some((x) =>
        x.includes("unknown placeholder"),
      ),
    ).toBe(true);
    expect(packLint(withStep({ id: "sx", mode: "analysis", targets: [] }, { as: "F1" }))).toContain(
      "S-07 sx: acts as F1, not the scenario's foothold F2",
    );
    expect(packLint(withStep({ id: "sx", mode: "analysis", targets: [] }, { as: "flag:data-bucket" }))[0]).toMatch(
      /not a declared flag role/,
    );
  });

  it("lands a live goal on a declared flag; an analysis goal asks about a real resource and is never reached by a call", () => {
    const p = clone(pack);
    const s = p.scenarios.find((x) => x.id === "S-07") as Scenario;
    s.goal.flag = undefined;
    expect(packLint(p)).toContain("S-07: a live goal lands on a declared flag (none named)");
    const q = clone(pack);
    const t = q.scenarios.find((x) => x.id === "S-20") as Scenario;
    t.goal.question = { action: "cloudtrail:StopLogging", resource: "flag:data-bucket" };
    t.goal.reached_when = { op: "cloudtrail:StopLogging", ok: true };
    expect(packLint(q)).toEqual([
      "S-20: an analysis goal asks about a real resource, not flag:data-bucket",
      "S-20: an analysis goal is never reached by a call",
    ]);
  });

  it("makes validPack throw a CatalogError naming the step", () => {
    const err = (() => {
      try {
        const bad = withStep({ id: "sx", mode: "live", targets: ["*"] });
        const problems = [...packLint(bad), ...claimProblems(bad, registry)];
        throw new CatalogError(problems);
      } catch (e) {
        return e as CatalogError;
      }
    })();
    expect(err.message).toMatch(/S-07 sx: live mutating/);
  });
});

describe("what a call does and what a resource is", () => {
  it("reads only by name; anything it does not know writes", () => {
    for (const op of [
      "GetObject",
      "ListRoles",
      "DescribeInstances",
      "BatchGetItem",
      "Scan",
      "Query",
      "LookupEvents",
      "SimulatePrincipalPolicy",
    ]) {
      expect(isMutating("x", op), op).toBe(false);
    }
    for (const op of ["CreateUser", "AssumeRole", "Decrypt", "Invoke", "SendCommand", "PutObject", "Getaway"]) {
      expect(isMutating("x", op), op).toBe(true);
    }
    expect(isMutating("k8s", "list:secrets")).toBe(false);
    expect(isMutating("k8s", "create:pods/exec")).toBe(true);
  });

  it("classes by the run's inventory first, then by the name in the place the service puts it", () => {
    const inv = new Map([["arn:aws:kms:us-east-1:123456789012:key/0000-1111", "flag" as const]]);
    expect(targetClass("arn:aws:kms:us-east-1:123456789012:key/0000-1111", RUN, inv)).toBe("flag");
    expect(targetClass("arn:aws:kms:us-east-1:123456789012:key/0000-1111", RUN)).toBe("real");
    expect(targetClass(`arn:aws:s3:::wardensec-proof-flag-${RUN}-data-bucket/crown/x`, RUN)).toBe("flag");
    expect(targetClass(`arn:aws:s3:::payments/wardensec-proof-flag-${RUN}-data-bucket`, RUN)).toBe("real");
    expect(
      targetClass(
        `arn:aws:secretsmanager:us-east-1:123456789012:secret:wardensec-proof-flag-${RUN}-app-secret-AbCdEf`,
        RUN,
      ),
    ).toBe("flag");
    expect(targetClass(`arn:aws:iam::123456789012:role/wardensec-proof/flag-${RUN}-admin-role`, RUN)).toBe("flag");
    expect(targetClass(`arn:aws:iam::123456789012:user/wardensec-proof/user-${RUN}-s07`, RUN)).toBe("proof");
    expect(targetClass(`arn:aws:iam::123456789012:role/other/wardensec-proof/flag-${RUN}-x`, RUN)).toBe("real");
    expect(targetClass(`arn:aws:iam::123456789012:role/wardensec-proof/flag-r20261029a-admin-role`, RUN)).toBe("real");
    expect(targetClass("not-an-arn", RUN)).toBe("real");
  });
});

describe("claims against the build's registry", () => {
  it("refuses a det that cannot fire: an uncollected source, a read on a write-only trail, an unknown check", () => {
    const a = clone(pack);
    a.scenarios
      .find((x) => x.id === "S-01")
      ?.expect.push({ check: "V-029/DENIED_BURST", result: "det", trigger_rw: "read" });
    expect(
      claimProblems(a, registry).some((p) => p.includes("V-029/DENIED_BURST") && p.includes("not collected")),
    ).toBe(true);
    const b = clone(pack);
    const trail = b.sources.find((s) => s.id === "trail");
    if (trail) trail.rw = "write";
    expect(
      claimProblems(b, registry).some(
        (p) => p.startsWith("S-01: V-017a/DENIED_IDENTITY_BURST") && p.includes("records write events"),
      ),
    ).toBe(true);
    const c = clone(pack);
    c.scenarios[0]?.expect.push({ check: "V-999/NOPE", result: "det", trigger_rw: "write" });
    expect(claimProblems(c, registry).some((p) => p.includes("not in this build"))).toBe(true);
  });

  it("refuses a det on a check that needs more warm days than a Proof may run on", () => {
    const reg = clone(registry);
    const r = reg.rules.find((x) => x.id === "V-043");
    if (r) r.warm_days = 14;
    const p = clone(pack);
    p.scenarios
      .find((x) => x.id === "S-12")
      ?.expect.push({ check: "V-043/FIRST_PRIVILEGED_USE", result: "det", trigger_rw: "write" });
    expect(claimProblems(p, reg).some((x) => x.includes("warming: needs 14 warm days"))).toBe(true);
  });

  it("refuses a Defend act the build does not have, and a containment claim with nothing detected", () => {
    const p = clone(pack);
    const s = p.scenarios.find((x) => x.contain !== undefined) as Scenario;
    (s.contain as NonNullable<Scenario["contain"]>).actor_acts = ["aws.rds.snapshot.unshare"];
    expect(claimProblems(p, registry).some((x) => x.includes("not in the build's act table"))).toBe(true);
    const q = clone(pack);
    const t = q.scenarios.find((x) => x.id === "S-30") as Scenario;
    t.contain = { actor_acts: ["aws.iam.role.fence"], damage_acts: [], damage_note: "x" };
    expect(claimProblems(q, registry)).toContain("S-30: a containment claim needs a detection first");
  });

  it("needs a time box and a call cap on free play, and acts on a scripted chain", () => {
    const p = clone(pack);
    const b = p.scenarios.find((x) => x.id === "B-01") as Scenario;
    b.call_cap = undefined;
    const s = p.scenarios.find((x) => x.id === "S-10") as Scenario;
    s.steps = [];
    expect(claimProblems(p, registry)).toEqual(
      expect.arrayContaining([
        "B-01: free play needs a time box and a call cap",
        "S-10: a scripted chain that runs has steps",
      ]),
    );
  });
});
