import { describe, expect, it } from "vitest";
import { markerKey, markerValue } from "../install/deploy-window.js";
import { ACCOUNT, OTHER_ACCOUNT } from "../model/__fixtures__/samples.js";
import type { EventRecord } from "../model/index.js";
import { keyedHasher, seededRng } from "./__fixtures__/ctx.js";
import {
  DEPLOYER_TAINT_MS,
  type EventContext,
  installContextOf,
  linkEvents,
  normaliseCloudTrailRecord,
  passesDeployerRole,
  taintDeployers,
} from "./events.js";
import { HandleTable } from "./handles.js";
import { IpClassifier } from "./ipclass.js";

// Intelligence: deployer_via iac | iac_tainted | direct, beside the unchanged I7 flag.
const keyed = keyedHasher();
const DEPLOY_ROLE = `arn:aws:iam::${ACCOUNT}:role/deploy-main`;
const OTHER_ROLE = `arn:aws:iam::${ACCOUNT}:role/app-runtime`;
let n = 0;

function ctx(): EventContext {
  return {
    keyed,
    handles: new HandleTable({ rng: seededRng(9) }),
    ipClass: IpClassifier.from(["198.51.100.0/24"], [], [], [], ["3.0.0.0/8"]),
    orgAccounts: new Set([ACCOUNT]),
    deployerPrincipals: [`arn:aws:iam::${ACCOUNT}:role/deploy-*`, `arn:aws:iam::${OTHER_ACCOUNT}:role/deploy-*`],
  };
}

interface RawOpts {
  role?: string;
  issuer?: string;
  user?: string;
  invokedBy?: string;
  source?: string;
  name?: string;
  time?: string;
  account?: string;
  params?: Record<string, unknown>;
  errorCode?: string;
}

function raw(o: RawOpts = {}): Record<string, unknown> {
  n += 1;
  const account = o.account ?? ACCOUNT;
  const identity: Record<string, unknown> =
    o.user !== undefined
      ? { type: "IAMUser", principalId: "AIDAEXAMPLE", arn: o.user, accountId: account }
      : {
          type: "AssumedRole",
          principalId: "AROAEXAMPLE:s",
          arn: `arn:aws:sts::${account}:assumed-role/${(o.role ?? DEPLOY_ROLE).split("/").pop()}/s`,
          accountId: account,
          sessionContext: {
            sessionIssuer: { type: "Role", principalId: "AROAEXAMPLE", arn: o.issuer ?? o.role ?? DEPLOY_ROLE },
            attributes: { creationDate: "2026-09-08T03:00:00Z", mfaAuthenticated: "false" },
          },
        };
  if (o.invokedBy !== undefined) identity.invokedBy = o.invokedBy;
  return {
    eventVersion: "1.08",
    userIdentity: identity,
    eventTime: o.time ?? "2026-09-08T03:10:00Z",
    eventSource: o.source ?? "iam.amazonaws.com",
    eventName: o.name ?? "CreateRole",
    awsRegion: "us-east-1",
    sourceIPAddress: o.invokedBy ?? "198.51.100.7",
    userAgent: "aws-cli/2.15.0",
    requestParameters: o.params ?? {},
    ...(o.errorCode === undefined ? {} : { errorCode: o.errorCode }),
    eventID: `4b1c9e0a-1234-4abc-8def-${n.toString(16).padStart(12, "0")}`,
    readOnly: false,
    recipientAccountId: account,
  };
}

function norm(o: RawOpts = {}): EventRecord {
  const r = normaliseCloudTrailRecord(raw(o), ctx());
  if (!r.ok) throw new Error(r.detail);
  return r.record;
}

const pass = (o: RawOpts = {}) =>
  norm({
    user: `arn:aws:iam::${ACCOUNT}:user/carol`,
    source: "cloudformation.amazonaws.com",
    name: "CreateStack",
    params: { stackName: "s", roleARN: DEPLOY_ROLE },
    ...o,
  });

describe("deployer_via", () => {
  it("is iac for a deployer role session CloudFormation invoked", () => {
    const e = norm({ invokedBy: "cloudformation.amazonaws.com" });
    expect(e.deployer_via).toBe("iac");
    expect(e.principal.is_deployer).toBe(true);
  });

  it("is direct for a deployer role session with no CloudFormation invokedBy, while I7's flag is unchanged", () => {
    const e = norm();
    expect(e.deployer_via).toBe("direct");
    // I7 (existing rules, fingerprints): the session issuer matching still makes it a deployer.
    expect(e.principal.is_deployer).toBe(true);
  });

  it("is direct for a StackSets invokedBy until the first cloud run measures it (V20)", () => {
    expect(norm({ invokedBy: "stacksets.cloudformation.amazonaws.com" }).deployer_via).toBe("direct");
  });

  it("is absent for a session of another role, a chained session, and an IAM user", () => {
    expect(norm({ role: OTHER_ROLE }).deployer_via).toBeUndefined();
    expect(norm({ role: OTHER_ROLE, issuer: DEPLOY_ROLE }).deployer_via).toBeUndefined();
    expect(norm({ user: `arn:aws:iam::${ACCOUNT}:user/deploy-bob` }).deployer_via).toBeUndefined();
  });
});

describe("passing a deployer role to CloudFormation", () => {
  it("records whether the passed role is a deployer, and the role as a keyed hash, never its ARN", () => {
    const e = pass();
    expect(e.request["roleARN.deployer"]).toBe(true);
    expect(e.request.roleARN_h).toBe(keyed(DEPLOY_ROLE));
    expect(JSON.stringify(e)).not.toContain("deploy-main");
    expect(pass({ params: { roleARN: OTHER_ROLE } }).request["roleARN.deployer"]).toBe(false);
    expect(pass({ params: { stackName: "s" } }).request["roleARN.deployer"]).toBeUndefined();
  });

  it("is a pass for every stack-starting call by a principal that is not itself iac, when it succeeded", () => {
    for (const name of [
      "CreateStack",
      "UpdateStack",
      "CreateChangeSet",
      "ExecuteChangeSet",
      "CreateStackSet",
      "UpdateStackSet",
    ]) {
      expect(passesDeployerRole(pass({ name })), name).toBe(true);
    }
    expect(passesDeployerRole(pass({ name: "DeleteStack" }))).toBe(false);
    expect(passesDeployerRole(pass({ errorCode: "AccessDenied" }))).toBe(false);
    expect(passesDeployerRole(pass({ params: { roleARN: OTHER_ROLE } }))).toBe(false);
    // The pipeline itself (an iac session) passing its role on is not a finding.
    const iac = pass({ user: undefined, role: DEPLOY_ROLE, invokedBy: "cloudformation.amazonaws.com" });
    expect(iac.deployer_via).toBe("iac");
    expect(passesDeployerRole(iac)).toBe(false);
    // A deployer role used directly to pass itself is a pass.
    expect(passesDeployerRole(pass({ user: undefined, role: DEPLOY_ROLE }))).toBe(true);
  });
});

describe("iac_tainted", () => {
  const T = "2026-09-08T03:00:00Z";
  const plus = (min: number) => new Date(Date.parse(T) + min * 60_000).toISOString();
  const iacAt = (min: number, account = ACCOUNT) =>
    norm({ invokedBy: "cloudformation.amazonaws.com", time: plus(min), account });

  it("marks iac events within 60 minutes after a pass in the same account, and nothing else", () => {
    const events = [
      iacAt(-1),
      pass({ time: T }),
      iacAt(0),
      iacAt(59),
      iacAt(61),
      iacAt(10, OTHER_ACCOUNT),
      norm({ time: plus(5) }),
    ];
    const out = taintDeployers(events);
    expect(out.map((e) => e.deployer_via)).toEqual([
      "iac",
      undefined,
      "iac_tainted",
      "iac_tainted",
      "iac",
      "iac",
      "direct",
    ]);
    expect(DEPLOYER_TAINT_MS).toBe(60 * 60_000);
    // I7 stays: the tainted event is still a deployer for existing rules.
    expect(out[2]?.principal.is_deployer).toBe(true);
    // Pure: the input is not changed.
    expect(events[2]?.deployer_via).toBe("iac");
  });

  it("is not caused by a failed pass or a pass of another role", () => {
    const events = [pass({ time: T, errorCode: "AccessDenied" }), pass({ time: T, params: { roleARN: OTHER_ROLE } })];
    expect(taintDeployers([...events, iacAt(5)]).at(-1)?.deployer_via).toBe("iac");
  });

  it("is applied by linkEvents, the normalise step's pass over the deduplicated run", () => {
    expect(linkEvents([pass({ time: T }), iacAt(5)]).at(-1)?.deployer_via).toBe("iac_tainted");
  });
});

describe("the install's own deploy session (wd_own)", () => {
  const role = (account: string, name: string) => `arn:aws:iam::${account}:role/${name}`;
  const own = (o: RawOpts, generation: Parameters<typeof installContextOf>[3] = "1"): EventRecord => {
    const c: EventContext = { ...ctx(), ...installContextOf("aws", ACCOUNT, [OTHER_ACCOUNT], generation) };
    const r = normaliseCloudTrailRecord(raw({ name: "PutMetricAlarm", source: "monitoring.amazonaws.com", ...o }), c);
    if (!r.ok) throw new Error(r.detail);
    return r.record;
  };
  const CFN = "cloudformation.amazonaws.com";

  it.each([
    ["1", "Wardensec-Deploy", "Wardensec-DeployV2"],
    ["2", "Wardensec-DeployV2", "Wardensec-Deploy"],
  ] as const)("trusts only CloudFormation sessions of the installed generation %s", (generation, installed, other) => {
    const deploy = role(ACCOUNT, installed);
    expect(own({ role: deploy, invokedBy: CFN }, generation).principal).toMatchObject({
      wd_own: true,
      is_deployer: true,
    });
    expect(own({ role: deploy }, generation).principal.wd_own).toBeUndefined();
    const untrusted = own({ role: role(ACCOUNT, other), invokedBy: CFN }, generation).principal;
    expect(untrusted.wd_own).toBeUndefined();
    expect(untrusted.is_deployer).not.toBe(true);
    expect(own({ role: deploy, invokedBy: CFN }, null).principal.wd_own).toBeUndefined();
  });

  it("leaves every other install role, a member's StackSet role and a look-alike in another account unmarked", () => {
    for (const r of [
      role(ACCOUNT, "Wardensec-Gate"),
      role(ACCOUNT, "Wardensec-Gate-Retire"),
      role(ACCOUNT, "Wardensec-Defend-Verifier"),
      role(ACCOUNT, "Wardensec-Defend-Act"),
      role(ACCOUNT, "Wardensec-Hub-ReadOnly"),
      role(OTHER_ACCOUNT, "AWSCloudFormationStackSetExecutionRole"),
      role(OTHER_ACCOUNT, "Wardensec-Deploy"),
      role(OTHER_ACCOUNT, "Wardensec-DeployV2"),
      role(ACCOUNT, "Wardensec-DeployV2-Ecs"),
    ]) {
      expect(own({ role: r, account: r.split(":")[4], invokedBy: CFN }).principal.wd_own, r).toBeUndefined();
    }
    expect(own({ role: OTHER_ROLE, issuer: role(ACCOUNT, "Wardensec-Deploy") }).principal.wd_own).toBeUndefined();
    expect(
      own({ user: `arn:aws:sts::${ACCOUNT}:assumed-role/Wardensec-Deploy/s`, invokedBy: CFN }).principal.wd_own,
    ).toBeUndefined();
  });

  it("marks nothing when the context names no install", () => {
    expect(norm({ role: role(ACCOUNT, "Wardensec-Deploy"), invokedBy: CFN }).principal.wd_own).toBeUndefined();
  });
});

it("carries only the keyed region and stack of a well-formed operation marker", () => {
  const ref = { region: "us-east-1", stack: "wardensec-cluster", token: "operation-one" };
  const key = markerKey(ref);
  const read = (value: string) => {
    const n = normaliseCloudTrailRecord(
      raw({
        name: "TagRole",
        role: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Gate`,
        params: { roleName: "Wardensec-Deploy", tags: [{ key, value }] },
      }),
      { ...ctx(), ...installContextOf("aws", ACCOUNT, [], "1", "eks") },
    );
    if (!n.ok) throw new Error(n.detail);
    return n.record.request;
  };
  const facts = read(markerValue(ref));
  expect(facts["deployWindow.stack_h.0"]).toBe(keyed("us-east-1 wardensec-cluster"));
  expect(JSON.stringify(facts)).not.toContain(ref.token);
  expect(read("us-east-1 wardensec-gate operation-one")["deployWindow.stack_h.0"]).toBeUndefined();
  expect(read("us-east-1 wardensec-cluster")["deployWindow.stack_h.0"]).toBeUndefined();
});
