import { describe, expect, it } from "vitest";
import { readProofOrder } from "../../authority/kernel/kinds/proof.js";
import { EVENT_FAMILIES } from "../../model/index.js";
import { ADMIN, evaluate, type PolicyDoc } from "../policy-eval.js";
import { canonicalJson } from "../statement.js";
import { CALLER_ACCOUNT_READS, methodNote } from "./method.js";
import { DrillNameError, drillNames, underRun } from "./names.js";
import { answer, CALLER_ACTIONS, escapeQuestions, escapes, type Rendered, render } from "./render.js";
import { SCRIPT, schedule, scriptCounts, scriptSha256, sessionPace, sessionStart } from "./script.js";

// The golden policy and escape tests, offline: the script as pinned data, the caller's policy answering every
// question that makes the drill harmless, the boundary denying everything a decoy could ask, and no name the drill
// makes or touches ever being a customer's.

const ACCOUNT = "111122223333";
const LAUNCHER = `arn:aws:iam::${ACCOUNT}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef`;
const input = {
  run: "q4m8x2k7",
  partition: "aws",
  account: ACCOUNT,
  region: "us-east-1",
  launcher_role_arn: LAUNCHER,
  not_before: "2026-12-01T16:00:00Z",
  expires: "2026-12-01T19:00:00Z",
};
const r = render(input);

/** The same render with the caller's policy changed by `f`: the escape questions must catch it. */
function tampered(f: (p: PolicyDoc) => PolicyDoc): Rendered {
  return { ...r, policies: { ...r.policies, caller: f(JSON.parse(JSON.stringify(r.policies.caller)) as PolicyDoc) } };
}

describe("the script", () => {
  it("is pinned: changing any move, read or pace is a new version with a new hash", () => {
    expect(scriptSha256()).toBe("0b5d2d00ad62dcd34137e60373ec0e8f9f359305ff8be656dfdbfe46a9720f40");
    expect(SCRIPT.script).toBe("stolen-key-swarm");
    expect(SCRIPT.version).toBe(1);
  });

  it("makes 20 reads, 10 users, 10 keys and 5 roles in ten sessions, all within three minutes", () => {
    expect(scriptCounts()).toEqual({ read: 20, user: 10, key: 10, role: 5 });
    const s = schedule();
    expect(s).toHaveLength(45);
    expect(new Set(s.map((m) => m.session)).size).toBe(10);
    expect(Math.max(...Array.from({ length: 10 }, (_, i) => sessionStart(i)))).toBeLessThan(30);
    expect(Math.max(...s.map((m) => m.at_s))).toBeLessThanOrEqual(SCRIPT.end_within_s);
    for (let i = 0; i < 10; i++) expect([1, 2, 3]).toContain(sessionPace(i));
  });

  it("puts every key move after its own user's move, and every key on a decoy of the same session", () => {
    const s = schedule();
    for (const k of s.filter((m) => m.kind === "key")) {
      const u = s.find((m) => m.kind === "user" && m.n === k.n);
      expect(u?.session).toBe(k.session);
      expect(u?.at_s).toBeLessThan(k.at_s);
    }
  });

  it("mints ten keys in under five minutes and three within a minute, the fresh-key order's burst", () => {
    const keys = schedule()
      .filter((m) => m.kind === "key")
      .map((m) => m.at_s)
      .sort((a, b) => a - b);
    expect((keys.at(-1) as number) - (keys[0] as number)).toBeLessThan(300);
    expect((keys[2] as number) - (keys[0] as number)).toBeLessThanOrEqual(60);
  });

  it("makes twenty distinct reads, at least twelve of them the listings Watch counts as an enumeration burst", () => {
    const ops = SCRIPT.reads.map((x) => x.op);
    expect(new Set(ops).size).toBe(20);
    const recon = ops.filter((o) => EVENT_FAMILIES.iam_recon.includes(o as never));
    expect(recon.length).toBeGreaterThanOrEqual(12);
    expect(ops).not.toContain("GetCredentialReport");
    expect(ops).not.toContain("GetAccountAuthorizationDetails");
  });
});

describe("the rendered stack", () => {
  it("holds exactly the caller role and the deny-all boundary, under the run's path", () => {
    expect(Object.keys(r.template.Resources).sort()).toEqual(["DecoyBoundary", "DrillCaller"]);
    expect(r.template.Resources.DrillCaller.Properties.Path).toBe("/wd-drill/q4m8x2k7/");
    expect(r.template.Resources.DecoyBoundary.Properties.Path).toBe("/wd-drill/q4m8x2k7/");
    expect(r.template.Resources.DrillCaller.Properties.MaxSessionDuration).toBe(3600);
    expect(r.names.caller_role).not.toMatch(/^wardensec/i);
    expect(r.names.boundary).not.toMatch(/^wardensec/i);
  });

  it("is trusted by the launching role only, with the run's source identity", () => {
    const t = r.policies.trust.Statement;
    expect(t).toHaveLength(1);
    expect(t[0]?.Principal).toEqual({ AWS: LAUNCHER });
    expect(t[0]?.Condition).toEqual({ StringEquals: { "sts:SourceIdentity": "wd-drill-q4m8x2k7" } });
  });

  it("fits IAM's inline role policy size and the template's own bounds", () => {
    expect(canonicalJson(r.policies.caller).length).toBeLessThan(10_240);
    expect(r.template_body.length).toBeLessThan(51_200);
  });

  it("binds three hashes the kernel reads back as a proof.order with no change", () => {
    const created = Date.parse(input.not_before) - 3600_000;
    const read = readProofOrder(JSON.parse(JSON.stringify(r.order)), created);
    expect(read).not.toBeNull();
    expect(read?.pack_sha256).toBe(scriptSha256());
    expect(read?.scan_interval_s).toBe(86_400);
    expect(read?.anchor).toBe("trail");
  });

  it("changes the policy and template hashes, never the script's, for another run or account", () => {
    const other = render({ ...input, run: "z9z9z9z9" });
    expect(other.order.pack_sha256).toBe(r.order.pack_sha256);
    expect(other.order.boundary_sha256).not.toBe(r.order.boundary_sha256);
    expect(other.order.change_set_sha256).not.toBe(r.order.change_set_sha256);
  });

  it("refuses a launcher in another account, a user as launcher and a window over a day", () => {
    expect(() => render({ ...input, launcher_role_arn: "arn:aws:iam::999988887777:role/x" })).toThrow(DrillNameError);
    expect(() => render({ ...input, launcher_role_arn: `arn:aws:iam::${ACCOUNT}:user/bob` })).toThrow(DrillNameError);
    expect(() => render({ ...input, expires: "2026-12-02T17:00:00Z" })).toThrow(DrillNameError);
    expect(() => render({ ...input, run: "Bad-Run" })).toThrow(DrillNameError);
  });
});

describe("the caller and the decoys can do nothing outside the run's path", () => {
  it("answers every escape question as wanted", () => {
    expect(escapes(r)).toEqual([]);
  });

  it.each(escapeQuestions(r).map((q) => [q.why, q] as const))("%s", (_why, q) => {
    const d = answer(r, q);
    if (q.want === "allow") expect(d).toBe("allow");
    else expect(d).not.toBe("allow");
  });

  it("denies, explicitly, every action the caller has no row for", () => {
    for (const action of [
      "iam:CreateGroup",
      "iam:TagUser",
      "kms:Decrypt",
      "lambda:InvokeFunction",
      "sts:GetFederationToken",
    ])
      expect(
        answer(r, {
          why: action,
          who: "caller",
          want: "refused",
          request: { action, resource: "*", context: { "aws:CurrentTime": "2026-12-01T16:30:00Z" } },
        }),
      ).toBe("explicit_deny");
    expect(CALLER_ACTIONS.every((a) => a.startsWith("iam:"))).toBe(true);
  });

  it("catches a policy that loses its boundary condition", () => {
    const loose = tampered((p) => ({
      ...p,
      Statement: p.Statement.map((s) =>
        s.Sid === "MakeDecoysWithTheBoundary" ? { ...s, Condition: undefined } : s,
      ).filter((s) => s.Sid !== "DenyMakingWithoutTheBoundary"),
    }));
    expect(escapes(loose).join("\n")).toMatch(/a decoy without the boundary/);
  });

  it("catches a policy whose writes reach past the path", () => {
    const loose = tampered((p) => ({
      ...p,
      Statement: p.Statement.map((s) => (s.Sid === "WorkOnDecoyUsers" ? { ...s, Resource: "*" } : s)).filter(
        (s) => s.Sid !== "DenyWritesOutsideThePath",
      ),
    }));
    expect(escapes(loose).join("\n")).toMatch(/a key on a customer's user/);
  });

  it("catches a policy with no window", () => {
    const loose = tampered((p) => ({ ...p, Statement: p.Statement.filter((s) => !/Window/.test(s.Sid ?? "")) }));
    expect(escapes(loose).join("\n")).toMatch(/after the window/);
  });
});

describe("the boundary denies everything", () => {
  it("leaves a decoy with the widest policy nothing it may do", () => {
    for (const action of [
      "*",
      "iam:GetUser",
      "iam:CreateAccessKey",
      "s3:GetObject",
      "sts:AssumeRole",
      "ec2:RunInstances",
      "kms:Decrypt",
    ])
      for (const resource of ["*", `arn:aws:iam::${ACCOUNT}:user/alice`, "arn:aws:s3:::x/y"])
        expect(evaluate({ identity: [ADMIN], boundary: r.policies.boundary }, { action, resource })).toBe(
          "explicit_deny",
        );
  });

  it("is the same deny-all document on every run, with nothing else in it", () => {
    expect(r.policies.boundary).toEqual({
      Version: "2012-10-17",
      Statement: [{ Sid: "DenyEverything", Effect: "Deny", Action: "*", Resource: "*" }],
    });
  });

  it("is set on every decoy the script makes, and no move attaches or puts a policy", () => {
    expect(schedule().every((m) => m.kind === "read" || ["user", "key", "role"].includes(m.kind))).toBe(true);
    expect(SCRIPT.reads.every((x) => /^(Get|List)/.test(x.op))).toBe(true);
  });
});

describe("a decoy can never be a customer's own identity", () => {
  const n = drillNames("q4m8x2k7", { partition: "aws", account: ACCOUNT, region: "us-east-1" });

  it("names every decoy under the run's own path, with the run in its name", () => {
    for (let i = 0; i < 10; i++) {
      expect(underRun(n, n.userArn(n.decoyUser(i)))).toBe(true);
      expect(n.decoyUser(i)).toMatch(/^wd-drill-q4m8x2k7-u-probe-i\d\d$/);
    }
    for (let i = 0; i < 5; i++) expect(underRun(n, n.roleArn(n.decoyRole(i)))).toBe(true);
  });

  it("never reads a customer's user, role, another run's decoy or a path that only starts like the run's as its own", () => {
    for (const arn of [
      `arn:aws:iam::${ACCOUNT}:user/alice`,
      `arn:aws:iam::${ACCOUNT}:role/deploy-pipeline`,
      `arn:aws:iam::${ACCOUNT}:user/wd-drill/zzzzzz11/wd-drill-zzzzzz11-u00`,
      `arn:aws:iam::${ACCOUNT}:user/wd-drill/q4m8x2k7x/u00`,
      `arn:aws:iam::${ACCOUNT}:user/wd-drill/q4m8x2k7/sub/u00`,
      `arn:aws:iam::999988887777:user/wd-drill/q4m8x2k7/wd-drill-q4m8x2k7-u00`,
    ])
      expect(underRun(n, arn), arn).toBe(false);
  });
});

describe("the caller's account-wide reads", () => {
  it("grants on every resource exactly the reads the method note names, and the note says what each reveals", () => {
    const grant = r.policies.caller.Statement.find((x) => x.Sid === "ReadAccountMetadata");
    if (grant === undefined) throw new Error("no account-wide read grant");
    expect(grant.Resource).toBe("*");
    const ops = (grant.Action as string[]).map((a) => a.replace(/^iam:/, "")).sort();
    expect(Object.keys(CALLER_ACCOUNT_READS).sort()).toEqual(ops);
    const note = methodNote().join("\n");
    for (const what of Object.values(CALLER_ACCOUNT_READS)) expect(note).toContain(what);
    expect(note).toContain("trust policy");
    expect(note).toContain("MFA device with the user it is assigned to");
    expect(note).toContain("learn the account id and its own ARN");
    expect(note).toContain("any session of the role that launches the test run can assume the test run's caller");
    expect(note).not.toMatch(/\b(secure|guarantee|certified|safe)\b/i);
  });
});
