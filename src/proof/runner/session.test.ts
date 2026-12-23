import { describe, expect, it } from "vitest";
import { evaluate as evaluatePolicy, type PolicyDoc } from "../policy-eval.js";
import {
  type AssumeSeam,
  assumeRunSession,
  MAX_SESSION_POLICY_CHARS,
  type PolicyDocument,
  RUN_SESSION_ROLE,
  runnerPolicy,
  runSessionAssume,
  runSessionRoleArn,
  SessionStore,
} from "./session.js";

const HUB = "111111111111";
const ORDERS = "arn:aws:s3:::wardensec-proof-111111111111-eu-west-1/orders/*";
const R1B = `arn:aws:iam::${HUB}:role/wardensec-proof/${RUN_SESSION_ROLE}`;

interface Req {
  action: string;
  resource: string;
  context?: Readonly<Record<string, string>>;
}

// The boundary unit's evaluator, the one that agrees with IAM's simulator: an explicit Deny wins, then any Allow.
function evaluate(docs: readonly PolicyDocument[], r: Req): "allow" | "deny" | "implicit" {
  const d = evaluatePolicy({ identity: docs as unknown as PolicyDoc[], boundary: null }, r);
  return d === "allow" ? "allow" : d === "explicit_deny" ? "deny" : "implicit";
}

const ADMIN: PolicyDocument = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };

describe("R1, the runner's own credentials", () => {
  const policy = runnerPolicy({ hub: HUB, orders: ORDERS });
  const si = { "sts:SourceIdentity": "wdr-abc123" };

  it("can assume R1b with a run source identity", () => {
    expect(evaluate([policy], { action: "sts:AssumeRole", resource: R1B, context: si })).toBe("allow");
    expect(evaluate([policy], { action: "sts:SetSourceIdentity", resource: R1B, context: si })).toBe("allow");
  });

  it("can read the signed order and nothing else in the bucket", () => {
    const order = "arn:aws:s3:::wardensec-proof-111111111111-eu-west-1/orders/abc123.json";
    expect(evaluate([policy], { action: "s3:GetObject", resource: order })).toBe("allow");
    expect(evaluate([policy], { action: "s3:PutObject", resource: order })).not.toBe("allow");
    expect(
      evaluate([policy], { action: "s3:GetObject", resource: "arn:aws:s3:::wardensec-state-111111111111/x" }),
    ).not.toBe("allow");
  });

  // The acceptance line: whatever else is attached to R1 later, its own credentials can only assume R1b.
  it("can only assume R1b, even with an administrator policy attached beside it", () => {
    for (const docs of [[policy], [policy, ADMIN]]) {
      expect(evaluate(docs, { action: "sts:AssumeRole", resource: R1B, context: si })).toBe("allow");
      for (const role of [
        `arn:aws:iam::${HUB}:role/OrgAdmin`,
        `arn:aws:iam::${HUB}:role/wardensec-proof/Proof-Executor`,
        `arn:aws:iam::${HUB}:role/wardensec-proof/foothold-abc123-1`,
        `arn:aws:iam::222222222222:role/wardensec-proof/${RUN_SESSION_ROLE}`,
        `arn:aws:iam::${HUB}:role/${RUN_SESSION_ROLE}`,
      ]) {
        expect(evaluate(docs, { action: "sts:AssumeRole", resource: role, context: si }), role).toBe("deny");
      }
      for (const action of [
        "sts:AssumeRoleWithWebIdentity",
        "sts:GetSessionToken",
        "sts:GetFederationToken",
        "iam:CreateRole",
        "iam:PassRole",
        "iam:CreateAccessKey",
        "s3:PutObject",
        "ecs:RunTask",
        "lambda:InvokeFunction",
        "kms:Sign",
      ]) {
        expect(evaluate(docs, { action, resource: "*", context: si }), action).toBe("deny");
      }
    }
  });

  it("cannot assume R1b without a run source identity", () => {
    expect(evaluate([policy], { action: "sts:AssumeRole", resource: R1B })).not.toBe("allow");
    expect(
      evaluate([policy], { action: "sts:AssumeRole", resource: R1B, context: { "sts:SourceIdentity": "wdp-x" } }),
    ).not.toBe("allow");
  });

  it("refuses an orders location that is not one S3 prefix", () => {
    expect(() => runnerPolicy({ hub: HUB, orders: "*" })).toThrow();
    expect(() => runnerPolicy({ hub: HUB, orders: "arn:aws:s3:::*" })).toThrow();
    expect(() => runnerPolicy({ hub: "12", orders: ORDERS })).toThrow();
  });

  it("invokes no function without the module's own; with it, Proof-Stop in the hub alone", () => {
    const stop = `arn:aws:lambda:eu-west-1:${HUB}:function:wardensec-proof-stop`;
    expect(evaluate([policy], { action: "lambda:InvokeFunction", resource: stop })).not.toBe("allow");
    const own = {
      stateTable: `arn:aws:dynamodb:eu-west-1:${HUB}:table/wardensec-proof-runs`,
      logGroup: `arn:aws:logs:eu-west-1:${HUB}:log-group:/wardensec/proof/runner`,
      stopFunction: stop,
    };
    expect(() => runnerPolicy({ hub: HUB, orders: ORDERS, own: { ...own, stopFunction: "*" } })).toThrow(/stop/);
    expect(() =>
      runnerPolicy({ hub: HUB, orders: ORDERS, own: { ...own, stopFunction: stop.replace(HUB, "222222222222") } }),
    ).toThrow(/stop/);
    const p = runnerPolicy({ hub: HUB, orders: ORDERS, own });
    expect(evaluate([p], { action: "lambda:InvokeFunction", resource: stop })).toBe("allow");
    expect(
      evaluate([p, ADMIN], { action: "lambda:InvokeFunction", resource: stop.replace("-stop", "-attestor") }),
    ).toBe("deny");
  });

  it("with the attestor named, invokes it and Proof-Stop and no other function", () => {
    const stop = `arn:aws:lambda:eu-west-1:${HUB}:function:wardensec-proof-stop`;
    const attestor = stop.replace("-stop", "-attestor");
    const own = {
      stateTable: `arn:aws:dynamodb:eu-west-1:${HUB}:table/wardensec-proof-runs`,
      logGroup: `arn:aws:logs:eu-west-1:${HUB}:log-group:/wardensec/proof/runner`,
      stopFunction: stop,
      attestorFunction: attestor,
    };
    const p = runnerPolicy({ hub: HUB, orders: ORDERS, own });
    for (const f of [stop, attestor])
      expect(evaluate([p], { action: "lambda:InvokeFunction", resource: f })).toBe("allow");
    for (const f of [stop.replace("-stop", "-runner"), `${attestor}:1`, attestor.replace(HUB, "222222222222")])
      expect(evaluate([p, ADMIN], { action: "lambda:InvokeFunction", resource: f }), f).toBe("deny");
    expect(evaluate([p, ADMIN], { action: "lambda:UpdateFunctionCode", resource: attestor })).toBe("deny");
    expect(() => runnerPolicy({ hub: HUB, orders: ORDERS, own: { ...own, attestorFunction: "*" } })).toThrow(
      /attestor/,
    );
    expect(() =>
      runnerPolicy({
        hub: HUB,
        orders: ORDERS,
        own: { ...own, attestorFunction: attestor.replace(HUB, "222222222222") },
      }),
    ).toThrow(/attestor/);
  });
});

describe("the R1 -> R1b assume", () => {
  const sessionPolicy = JSON.stringify({ Version: "2012-10-17", Statement: [] });
  const input = runSessionAssume({ run: "abc123", hub: HUB, sessionPolicy });

  it("names R1b, the run source identity and the order's session policy", () => {
    expect(input).toMatchObject({
      roleArn: R1B,
      roleSessionName: "wdr-abc123",
      sourceIdentity: "wdr-abc123",
      policy: sessionPolicy,
      durationSeconds: 3600,
    });
    expect(runSessionRoleArn(HUB)).toBe(R1B);
  });

  it("refuses a session policy over the plaintext limit", () => {
    const big = JSON.stringify({ Version: "2012-10-17", Statement: [{ Sid: "x".repeat(MAX_SESSION_POLICY_CHARS) }] });
    expect(() => runSessionAssume({ run: "abc123", hub: HUB, sessionPolicy: big })).toThrow(/2,048/);
  });

  const answer = {
    credentials: {
      accessKeyId: "ASIAEXAMPLEEXAMPLE12",
      secretAccessKey: "s",
      sessionToken: "t",
      expiration: new Date(0),
    },
    assumedRoleArn: `arn:aws:sts::${HUB}:assumed-role/${RUN_SESSION_ROLE}/wdr-abc123`,
    assumedRoleId: "AROAEXAMPLE:wdr-abc123",
    sourceIdentity: "wdr-abc123",
    packedPolicySize: 6,
    date: null,
  };

  it("sends only an assume of R1b", async () => {
    const seen: string[] = [];
    const sts: AssumeSeam = {
      assumeRole: (i) => {
        seen.push(i.roleArn);
        return Promise.resolve(answer);
      },
    };
    const s = await assumeRunSession(sts, input, "abc123", HUB);
    expect(s.arn).toBe(answer.assumedRoleArn);
    await expect(
      assumeRunSession(sts, { ...input, roleArn: `arn:aws:iam::${HUB}:role/OrgAdmin` }, "abc123", HUB),
    ).rejects.toThrow(/only R1b/);
    expect(seen).toEqual([R1B]);
  });

  it("refuses an answer for another role or without the run's source identity", async () => {
    const lying: AssumeSeam = { assumeRole: () => Promise.resolve({ ...answer, sourceIdentity: null }) };
    await expect(assumeRunSession(lying, input, "abc123", HUB)).rejects.toThrow(/source identity/);
    const other: AssumeSeam = {
      assumeRole: () => Promise.resolve({ ...answer, assumedRoleArn: `arn:aws:sts::${HUB}:assumed-role/OrgAdmin/x` }),
    };
    await expect(assumeRunSession(other, input, "abc123", HUB)).rejects.toThrow(/R1b/);
  });
});

describe("the session store", () => {
  it("holds sessions in memory only and never lists their secrets", () => {
    const store = new SessionStore();
    store.save("flag-role-1", {
      credentials: { accessKeyId: "ASIAEXAMPLEEXAMPLE12", secretAccessKey: "secret-1", sessionToken: "tok" },
      arn: "arn:aws:sts::222222222222:assumed-role/wdp-abc123-flag-role-1/x",
      account: "222222222222",
    });
    expect(store.get("flag-role-1")?.account).toBe("222222222222");
    expect(store.get("nope")).toBeNull();
    expect(JSON.stringify(store)).not.toContain("secret-1");
    expect(String(store)).not.toContain("secret-1");
    expect(store.names()).toEqual(["flag-role-1"]);
  });
});
