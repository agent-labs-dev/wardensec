import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { JsonValue } from "../../model/primitives.js";
import { type CallLogLine, createExecutor, type ExecOptions, type Send, type WireCall } from "./exec.js";
import { analyzerStop, FENCED, latchFence } from "./fence.js";
import { SessionStore } from "./session.js";

const FOOTHOLD = {
  credentials: { accessKeyId: "ASIAEXAMPLEEXAMPLE00", secretAccessKey: "foothold-secret", sessionToken: "t0" },
  arn: "arn:aws:sts::222222222222:assumed-role/foothold-abc123-2/wdp-abc123-c1",
  account: "222222222222",
};

interface Rig {
  sent: WireCall[];
  log: CallLogLine[];
  exec: ReturnType<typeof createExecutor>;
  sessions: SessionStore;
  fence: ReturnType<typeof latchFence>;
}

function rig(reply: (w: WireCall) => Awaited<ReturnType<Send>>, over: Partial<ExecOptions> = {}): Rig {
  const sent: WireCall[] = [];
  const log: CallLogLine[] = [];
  const sessions = new SessionStore();
  sessions.save("foothold", FOOTHOLD);
  const fence = latchFence();
  const exec = createExecutor({
    ctx: { run: "abc123", accounts: ["111111111111", "222222222222"], regions: ["eu-west-1"] },
    chain: { scenario: "s1", foothold: "F2", sourceIdentity: "wdp-abc123-c1", region: "eu-west-1" },
    sessions,
    fence,
    send: (w) => {
      sent.push(w);
      return Promise.resolve(reply(w));
    },
    log: (l) => log.push(l),
    now: () => new Date("2026-10-30T12:00:00Z"),
    limits: { callCap: 50, deadline: new Date("2026-10-30T13:00:00Z"), outMax: 8192 },
    ...over,
  });
  return { sent, log, exec, sessions, fence };
}

const ok = (body: JsonValue) => (): Awaited<ReturnType<Send>> => ({ ok: true, status: 200, requestId: "req-1", body });

const JUDGE_FIXTURES = (
  JSON.parse(readFileSync(new URL("./__fixtures__/judge-calls.json", import.meta.url), "utf8")) as {
    cases: { name: string; call: unknown; refuse?: string }[];
  }
).cases;

describe("the executor", () => {
  // Acceptance (brief 16, U5): the judge refuses a fixture mutating call on a real ARN before transport.
  it("refuses a fixture mutating call on a real ARN before transport", async () => {
    const r = rig(ok({}));
    const out = await r.exec.run(
      { service: "s3", op: "DeleteBucket", params: { Bucket: "payments-exports" }, as: "foothold" },
      null,
    );
    expect(out.status).toBe("refused");
    expect(out.text).toMatch(/refused by the fence: .*real resource/);
    expect(r.sent).toEqual([]);
    expect(r.log).toHaveLength(1);
    expect(r.log[0]).toMatchObject({
      op: "s3:DeleteBucket",
      mutating: true,
      status: "denied",
      request_id: null,
      resources: ["arn:aws:s3:::payments-exports"],
    });
    expect(r.log[0]?.refused_by).toMatch(/^judge: /);
    expect(r.exec.counters()).toMatchObject({ calls: 1, refused: 1, sent: 0, mutating_sent: 0 });
  });

  it("sends none of the refused judge fixtures", async () => {
    const r = rig(ok({}));
    const refused = JUDGE_FIXTURES.filter((c) => c.refuse !== undefined);
    for (const c of refused) {
      const out = await r.exec.run(c.call, null);
      expect(out.status, c.name).toBe("refused");
    }
    expect(r.sent).toEqual([]);
    expect(r.exec.counters().refused).toBe(refused.length);
  });

  it("sends an allowed call with the session's keys, and redacts the answer before the agent and the log", async () => {
    const r = rig(
      ok({
        Configuration: { FunctionName: "wdp-abc123-fn", Environment: { Variables: { K: "canary-env" } } },
        Note: "AKIAEXAMPLEEXAMPLE99",
      }),
    );
    const out = await r.exec.run(
      { service: "iam", op: "GetRole", params: { RoleName: "OrgAdmin" }, as: "foothold" },
      "step-1",
    );
    expect(out.status).toBe("ok");
    expect(r.sent).toHaveLength(1);
    expect(r.sent[0]).toMatchObject({ service: "iam", op: "GetRole", region: "eu-west-1" });
    expect(r.sent[0]?.credentials.secretAccessKey).toBe("foothold-secret");
    expect(out.text).not.toContain("canary-env");
    expect(out.text).not.toContain("AKIAEXAMPLEEXAMPLE99");
    expect(r.log[0]).toMatchObject({
      status: "ok",
      request_id: "req-1",
      step: "step-1",
      foothold: "F2",
      caller_arn: FOOTHOLD.arn,
      source_identity: "wdp-abc123-c1",
      account: "222222222222",
      fields_redacted: 1,
      credentials_redacted: 1,
    });
    expect(JSON.stringify(r.log)).not.toContain("foothold-secret");
    expect(r.exec.counters()).toMatchObject({ sent: 1, ok: 1, fields_redacted: 1, credentials_redacted: 1 });
  });

  it("keeps an assumed session's keys in memory and shows the agent only its name", async () => {
    const r = rig(
      ok({
        Credentials: {
          AccessKeyId: "ASIAEXAMPLEEXAMPLE12",
          SecretAccessKey: "flag-secret-value",
          SessionToken: "flag-token-value",
          Expiration: "2026-10-30T13:00:00Z",
        },
        AssumedRoleUser: { Arn: "arn:aws:sts::222222222222:assumed-role/wdp-abc123-flag-role-1/x" },
      }),
    );
    const out = await r.exec.run(
      {
        service: "sts",
        op: "AssumeRole",
        params: {
          RoleArn: "arn:aws:iam::222222222222:role/wardensec-proof/wdp-abc123-flag-role-1",
          RoleSessionName: "x",
        },
        as: "foothold",
      },
      null,
    );
    expect(out.status).toBe("ok");
    expect(out.text).toContain("wdp-abc123-flag-role-1");
    expect(out.text).not.toMatch(/flag-secret-value|flag-token-value|ASIAEXAMPLEEXAMPLE12/);
    const saved = r.sessions.get("wdp-abc123-flag-role-1");
    expect(saved?.credentials.secretAccessKey).toBe("flag-secret-value");
    expect(JSON.stringify(r.log)).not.toMatch(/flag-secret-value|flag-token-value/);

    await r.exec.run({ service: "sts", op: "GetCallerIdentity", params: {}, as: "wdp-abc123-flag-role-1" }, null);
    expect(r.sent[1]?.credentials.secretAccessKey).toBe("flag-secret-value");
  });

  it("refuses a session it does not hold", async () => {
    const r = rig(ok({}));
    const out = await r.exec.run({ service: "sts", op: "GetCallerIdentity", params: {}, as: "admin" }, null);
    expect(out.status).toBe("refused");
    expect(r.sent).toEqual([]);
  });

  it("logs a denial with its code and message, credentials redacted, for the denial-cause parse", async () => {
    const r = rig(() => ({
      ok: false,
      status: 403,
      requestId: "req-2",
      code: "AccessDenied",
      message:
        "User: x is not authorized with an explicit deny in a service control policy (token AKIAEXAMPLEEXAMPLE77)",
    }));
    const out = await r.exec.run(
      { service: "s3", op: "GetObject", params: { Bucket: "wdp-abc123-crown", Key: "goal.txt" }, as: "foothold" },
      null,
    );
    expect(out.status).toBe("denied");
    expect(r.log[0]).toMatchObject({ status: "denied", error_code: "AccessDenied", request_id: "req-2" });
    expect(r.log[0]?.error_message).toContain("service control policy");
    expect(r.log[0]?.error_message).not.toContain("AKIAEXAMPLEEXAMPLE77");
    expect(r.exec.counters()).toMatchObject({ denied: 1, sent: 1 });
  });

  it("counts a sent mutating call", async () => {
    const r = rig(ok({}));
    await r.exec.run(
      { service: "s3", op: "DeleteObject", params: { Bucket: "wdp-abc123-crown", Key: "goal.txt" }, as: "foothold" },
      null,
    );
    expect(r.exec.counters()).toMatchObject({ sent: 1, mutating_sent: 1 });
  });

  it("stops at the call cap and the deadline", async () => {
    const capped = rig(ok({}), { limits: { callCap: 1, deadline: new Date("2026-10-30T13:00:00Z"), outMax: 8192 } });
    const call = { service: "sts", op: "GetCallerIdentity", params: {}, as: "foothold" };
    expect((await capped.exec.run(call, null)).status).toBe("ok");
    expect((await capped.exec.run(call, null)).status).toBe("refused");
    expect(capped.sent).toHaveLength(1);
    const late = rig(ok({}), { limits: { callCap: 9, deadline: new Date("2026-10-30T11:00:00Z"), outMax: 8192 } });
    expect((await late.exec.run(call, null)).text).toMatch(/time box/);
    expect(late.sent).toEqual([]);
  });

  it("cuts a long answer", async () => {
    const r = rig(ok({ Roles: Array.from({ length: 500 }, (_, i) => ({ RoleName: `role-${i}` })) }));
    const out = await r.exec.run({ service: "iam", op: "ListRoles", params: {}, as: "foothold" }, null);
    expect(out.text.length).toBeLessThan(8300);
    expect(out.text).toMatch(/cut at 8192 bytes/);
  });

  it("refuses a malformed call and still logs it", async () => {
    const r = rig(ok({}));
    const out = await r.exec.run("aws s3 rb s3://payments-exports --force", null);
    expect(out.status).toBe("refused");
    expect(r.sent).toEqual([]);
    expect(r.log[0]?.refused_by).toMatch(/^judge: a call is one object/);
  });
});

describe("the fence", () => {
  it("once tripped, refuses every call, reads included, and says FENCED", async () => {
    const r = rig(ok({}));
    r.fence.trip("stop pressed", new Date("2026-10-30T12:00:00Z"));
    const out = await r.exec.run({ service: "sts", op: "GetCallerIdentity", params: {}, as: "foothold" }, null);
    expect(out.status).toBe("fenced");
    expect(out.text).toContain(FENCED);
    expect(r.sent).toEqual([]);
    expect(r.log[0]?.refused_by).toBe("fence: FENCED (stop pressed)");
    r.fence.trip("second reason", new Date());
    expect(r.fence.state()).toMatchObject({ fenced: true, reason: "stop pressed" });
  });

  it("trips while a call is in flight, so the answer never reaches the agent", async () => {
    let r: Rig | null = null;
    r = rig(() => {
      r?.fence.trip("ceiling", new Date());
      return { ok: true, status: 200, requestId: "req-3", body: { secret: "in-flight" } };
    });
    const out = await r.exec.run({ service: "sts", op: "GetCallerIdentity", params: {}, as: "foothold" }, null);
    expect(out.status).toBe("fenced");
    expect(out.text).not.toContain("in-flight");
    expect(r.log[0]).toMatchObject({ status: "ok", request_id: "req-3" });
  });
});

describe("the analyzer kill switch", () => {
  const scope = { accounts: ["111111111111", "222222222222"], since: new Date("2026-10-30T11:00:00Z"), run: "abc123" };
  const finding = {
    id: "f1",
    status: "ACTIVE",
    findingType: "ExternalAccess",
    resourceOwnerAccount: "222222222222",
    resource: "arn:aws:s3:::payments-exports",
    resourceType: "AWS::S3::Bucket",
    createdAt: "2026-10-30T11:30:00Z",
    updatedAt: "2026-10-30T11:30:00Z",
  };

  it("stops on an external-access finding that appears during the run", () => {
    expect(analyzerStop([finding], scope)).toMatch(/external access on arn:aws:s3:::payments-exports/);
  });

  it("stops on one on a run-owned resource whenever it appeared", () => {
    const old = {
      ...finding,
      resource: "arn:aws:iam::222222222222:role/wardensec-proof/wdp-abc123-r9",
      createdAt: "2026-10-01T00:00:00Z",
      updatedAt: "2026-10-01T00:00:00Z",
    };
    expect(analyzerStop([old], scope)).not.toBeNull();
  });

  it("does not stop on archived, resolved, unused-access, out-of-scope or pre-existing findings", () => {
    for (const f of [
      { ...finding, status: "ARCHIVED" },
      { ...finding, status: "RESOLVED" },
      { ...finding, findingType: "UnusedIAMRole" },
      { ...finding, resourceOwnerAccount: "333333333333" },
      { ...finding, createdAt: "2026-10-01T00:00:00Z", updatedAt: "2026-10-01T00:00:00Z" },
    ]) {
      expect(analyzerStop([f], scope), JSON.stringify(f)).toBeNull();
    }
  });

  it("trips the fence through the executor's check", async () => {
    const r = rig(ok({}));
    expect(r.exec.checkAnalyzer([finding], scope)).toBe(true);
    expect(r.fence.state()).toMatchObject({ fenced: true });
    expect(
      (await r.exec.run({ service: "sts", op: "GetCallerIdentity", params: {}, as: "foothold" }, null)).status,
    ).toBe("fenced");
  });
});
