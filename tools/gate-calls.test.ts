import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { NormaliseMap } from "../src/release/cfn-values.js";
import { UNGRANTED } from "./gate-calls.allow.js";
import { type GateCall, NOT_REACHED, readGateCalls, rolesFor } from "./gate-calls.js";
import { GATE_MAP, loadTemplate, placeholderDoc, ROOT, TEMPLATES } from "./policy-docs.js";
import { glob } from "./policy-eval.js";

// The class this closes: the gate's code asks AWS for something its role does not allow, and nothing says so until a
// live run is refused. Recovery of a rolled-back create ends in DeleteStack, which the gate
// role never held; the hand-kept list of what each function calls (src/gate/functions.ts GATE_FUNCTION_ACTIONS) did
// not name it, so tools/lambda-grants.test.ts, which holds the roles to that list, had nothing to say.
//
// Here the list is the code: tools/gate-calls.ts reads every AWS call in the files of the gate's zip, and each action
// is asked of the role that runs the file, read through the boundary it carries, both as the templates render. The
// question is the action's name only: the resource and condition of each grant are tools/gate-scope.test.ts's.

type Stmt = {
  Sid?: string;
  Effect: "Allow" | "Deny";
  Action: string | string[];
  Resource?: string | string[];
  Condition?: unknown;
};
type Res = { Type: string; Properties: Record<string, unknown> };

const TEMPLATE = TEMPLATES.find((t) => t.name === "gate");
if (TEMPLATE === undefined) throw new Error("the gate template is not in TEMPLATES");
const RES = (loadTemplate(TEMPLATE) as { Resources: Record<string, Res> }).Resources;
const base = TEMPLATES.find((t) => t.name === "base");
if (!base) throw new Error("Missing administrator base");
const administrator = TEMPLATES.find((t) => t.name === "boundaries");
if (!administrator) throw new Error("Missing administrator boundaries");
const ceilings = loadTemplate(administrator).Resources as unknown as Record<string, Res>;
const baseRes = loadTemplate(base).Resources as unknown as Record<string, Res>;
const resourcesFor = (role: string) => (role === "GateMeasurementRole" ? baseRes : RES);
const rolesOf = (call: GateCall) => (call.measurementSession ? ["GateMeasurementRole"] : rolesFor(call.file));
const list = (v: string | string[]): string[] => (Array.isArray(v) ? v : [v]);
const inGeneration = (map: NormaliseMap, serial: boolean): NormaliseMap => ({
  ...map,
  refs: { ...map.refs, DeployRoleSuffix: serial ? "V2" : "" },
  conditions: { ...map.conditions, SerialDeploy: serial },
});
const identity = (role: string, serial = false): Stmt[] => {
  const resources = resourcesFor(role);
  const properties = resources[role]?.Properties;
  const policy = (v: unknown) =>
    placeholderDoc(v as never, role === "GateMeasurementRole" ? base.map : inGeneration(GATE_MAP, serial)) as {
      Statement: Stmt[];
    };
  return [
    ...((properties?.Policies as { PolicyDocument: unknown }[]) ?? []).flatMap(
      (p) => policy(p.PolicyDocument).Statement,
    ),
    ...((properties?.ManagedPolicyArns as { Ref: string }[]) ?? []).flatMap(
      (p) => policy(resources[p.Ref]?.Properties.PolicyDocument).Statement,
    ),
  ];
};
const boundary = (role: string, serial = false): Stmt[] => {
  const resources = resourcesFor(role);
  const binding = resources[role]?.Properties.PermissionsBoundary as { Ref?: string; "Fn::Sub"?: string } | undefined;
  if (!binding) throw new Error(`${role} has no boundary`);
  if (binding.Ref) {
    return (
      placeholderDoc(resources[binding.Ref]?.Properties.PolicyDocument as never, base.map) as { Statement: Stmt[] }
    ).Statement;
  }
  const prefix = "arn:${AWS::Partition}:iam::${AWS::AccountId}:policy/";
  const arn = binding["Fn::Sub"];
  const owner = Object.values(ceilings).find(
    (r) => r.Type === "AWS::IAM::ManagedPolicy" && arn === prefix + r.Properties.ManagedPolicyName,
  );
  if (!owner) throw new Error(`Unresolved administrator boundary for ${role}`);
  return (
    placeholderDoc(owner.Properties.PolicyDocument as never, inGeneration(administrator.map, serial)) as {
      Statement: Stmt[];
    }
  ).Statement;
};

/**
 * Named by some Allow, and not refused outright. A Deny counts only when it binds the action everywhere: all resources,
 * no condition. A narrower deny (the base and gate stacks, another function's role) is a question of resource.
 */
const names = (stmts: readonly Stmt[], action: string): boolean =>
  stmts.some((s) => s.Effect === "Allow" && list(s.Action).some((a) => glob(a, action, true))) &&
  !stmts.some(
    (s) =>
      s.Effect === "Deny" &&
      s.Condition === undefined &&
      list(s.Resource ?? []).includes("*") &&
      list(s.Action).some((a) => glob(a, action, true)),
  );
const granted = (role: string, action: string, serial = false): boolean =>
  names(identity(role, serial), action) && names(boundary(role, serial), action);

const READ = readGateCalls();
const AT = (c: GateCall) => `${c.file}:${c.line}`;

/** Every (role, action) the code asks for, with the call sites that ask. */
function asked(): Map<string, GateCall[]> {
  const out = new Map<string, GateCall[]>();
  for (const c of READ.calls) {
    const key = `${rolesOf(c).join("|")} ${c.action}`;
    out.set(key, [...(out.get(key) ?? []), c]);
  }
  return out;
}

describe("every call the gate can make is granted by its role and its boundary", () => {
  it("reads the gate zip's own code and finds every call in it", () => {
    expect(READ.issues).toEqual([]);
    expect(READ.files).toContain("src/gate/handler.ts");
    expect(READ.files).not.toContain("src/gate/recover/aws.ts");
    expect(READ.files).not.toContain("src/applier/cfn-writer.ts");
    const actions = new Set(READ.calls.map((c) => c.action));
    // one call of each shape: a typed client, a raw .call(), a hand-signed S3 request, an S3 client method.
    for (const a of [
      "cloudformation:DescribeStacks",
      "cloudformation:DeleteStack",
      "iam:ListRoleTags",
      "s3:PutObject",
      "kms:DescribeKey",
      "kms:EnableKey",
      "kms:DisableKey",
      "s3:GetObject",
      "lambda:InvokeFunction",
    ]) {
      expect(actions.has(a), a).toBe(true);
    }
    for (const a of ["kms:ScheduleKeyDeletion", "kms:DeleteAlias", "cognito-idp:DeleteUserPool", "s3:DeleteBucket"]) {
      expect(actions.has(a), a).toBe(false);
    }
    expect(actions.size).toBeGreaterThan(50);
  });

  it("lets the Gate read its exact physical v2 role only in the admitted generation", () => {
    expect(granted("GateRole", "iam:GetRole")).toBe(false);
    expect(granted("GateRole", "iam:GetRole", true)).toBe(true);
    for (const statements of [identity("GateRole", true), boundary("GateRole", true)]) {
      expect(
        statements
          .filter((s) => list(s.Action).includes("iam:GetRole"))
          .flatMap((s) => list(s.Resource ?? []).filter((r) => r.includes(":role/"))),
      ).toEqual([expect.stringMatching(/:role\/Wardensec-DeployV2$/)]);
    }
  });

  it("holds the deployed Gate head to CloudFormation reads", () => {
    expect(
      READ.calls.filter(
        (call) =>
          rolesOf(call).includes("GateRole") &&
          call.action.startsWith("cloudformation:") &&
          !/^cloudformation:(?:Describe|Get|List)[A-Z]/.test(call.action),
      ),
    ).toEqual([]);
  });

  it("names the role that runs each file, and every such role is in the template", () => {
    for (const c of READ.calls)
      for (const r of rolesOf(c)) expect(resourcesFor(r)[r]?.Type, `${AT(c)} ${r}`).toBe("AWS::IAM::Role");
  });

  it("holds shared ECS removal calls to the retirement composition", () => {
    for (const [file, symbol] of [
      ["src/install/ecs-removal-settlement.ts", "ecsRemovalSettlement"],
      ["src/install/ecs-retry-fence.ts", "ecsRetryFence"],
    ]) {
      expect(rolesFor(file as string)).toEqual(["RetireRole"]);
      const callers = READ.files.filter(
        (path) => path !== file && readFileSync(`${ROOT}${path}`, "utf8").includes(`${symbol}(`),
      );
      expect(callers, symbol).toEqual(["src/gate/retire/wiring.ts"]);
    }
    // The signed inventory assigns the runtime stack to the administrator. The gate may observe settlement,
    // but checking cleared blockers to retry that stack belongs only to administrator removal.
    const retryCall = "ecsBlockersDeleted(";
    expect(
      READ.files.filter(
        (p) => p !== "src/install/ecs-removal-settlement.ts" && readFileSync(`${ROOT}${p}`, "utf8").includes(retryCall),
      ),
    ).toEqual([]);
    expect(readFileSync(`${ROOT}src/install/stack-removal.ts`, "utf8")).toContain(retryCall);
  });

  it("holds every action the code asks for, in the role policy and in the boundary", () => {
    const allowed = new Set(UNGRANTED.map((u) => `${u.role} ${u.action}`));
    const missing: string[] = [];
    for (const [key, sites] of asked()) {
      const [roles, action] = key.split(" ") as [string, string];
      const list_ = roles.split("|");
      if (list_.some((r) => granted(r, action) || granted(r, action, true))) continue;
      if (list_.every((r) => allowed.has(`${r} ${action}`))) continue;
      const why = list_.map(
        (r) => `${r}${names(identity(r), action) ? "" : " policy"}${names(boundary(r), action) ? "" : " boundary"}`,
      );
      missing.push(
        `${action} is not granted to ${list_.join(" or ")} (${why.join("; ")}), called at ${sites.map(AT).join(", ")}`,
      );
    }
    expect(missing).toEqual([]);
  });

  it("keeps an allowlist entry only for a call that is made and refused, with its reason and its refusal path", () => {
    for (const u of UNGRANTED) {
      expect(u.reason.length, `${u.role} ${u.action} reason`).toBeGreaterThan(20);
      expect(u.refusal.length, `${u.role} ${u.action} refusal`).toBeGreaterThan(20);
      const made = READ.calls.some((c) => c.action === u.action && rolesOf(c).includes(u.role));
      expect(made, `${u.role} ${u.action} is no longer called`).toBe(true);
      expect(granted(u.role, u.action), `${u.role} ${u.action} is granted now; drop the entry`).toBe(false);
    }
  });

  it("holds the Logs exclusion to the gate's own wiring", () => {
    for (const n of NOT_REACHED) {
      expect(n.reason.length).toBeGreaterThan(20);
      for (const f of ["src/gate/head-wiring.ts", "src/gate/retire/wiring.ts"]) {
        expect(readFileSync(`${ROOT}${f}`, "utf8"), `${f} gives the store a ledger group`).not.toMatch(
          /ledger_group|logsClient/,
        );
      }
    }
  });
});
