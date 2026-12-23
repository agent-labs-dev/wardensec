import { describe, expect, it, vi } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import type { Json } from "../authority/kernel/strictjson.js";
import type { HttpRequest } from "../awslite/http.js";
import { cloudTrailLookupClient } from "../awslite/svc/cloudtrail-lookup.js";
import { answer } from "../testing/__fixtures__/awslite-fake.js";
import { INSTALL_ID, TARGET_ACCOUNT, VerifierWorld } from "../testing/verifier-world.js";
import { readEnv } from "./inputs.js";
import { intakePorts, intakeRun, verifierWake } from "./main.js";
import { currentPlanBytes, currentPlanKey } from "./plan/rebuild-wake.js";
import { parsePlan } from "./plan/records.js";
import { creationHistoryReader, DENY_EVERYTHING, verifierAws } from "./ports.js";
import { newFoldMemo } from "./steps.js";
import { STEP_IDS, type Step, type StepId, type Steps } from "./sweep.js";
import { actor, caseOf } from "./testing/case-input.js";
import { sessionGate } from "./testing/session-gate.js";

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// The verifier's Lambda entry builds its ports over src/awslite and a step map in which baked, fold and
// tamper are built, so on a healthy estate it writes a healthy tick. Every other step comes from `parts`: here each is
// a stand-in that asks the effect gate and says ok.

const OTHERS = STEP_IDS.filter((id) => !["baked", "fold", "tamper", "health"].includes(id));

/** Stand-ins for the other steps: each records whether the effect gate let it start an effect. */
function standIns(): { parts: Partial<Steps>; asked: Map<StepId, boolean> } {
  const asked = new Map<StepId, boolean>();
  const parts: Partial<Record<StepId, Step>> = {};
  for (const id of OTHERS)
    parts[id] = (ctx) => {
      asked.set(id, ctx.mayStartEffect());
      return Promise.resolve("ok");
    };
  return { parts, asked };
}

describe("the verifier's entry over its own AWS ports", () => {
  it("runs baked, fold, tamper and health and writes a healthy tick to the echo group", async () => {
    const w = new VerifierWorld();
    const { parts, asked } = standIns();
    const r = await verifierWake(w.wiring(parts));
    expect(r.tick).toBe("written");
    expect("outcomes" in r.result && r.result.outcomes).toMatchObject({
      baked: "ok",
      fold: "ok",
      tamper: "ok",
      health: "ok",
    });
    const [tick] = w.ticks();
    expect(tick).toMatchObject({
      kind: "tick",
      healthy: true,
      failed: [],
      first_failed: null,
      verifier_build: "v1.0.0",
    });
    expect(w.echoes.map((e) => [e.group, e.stream])).toEqual([["/wardensec/ledger-defend", "defend"]]);
    // Effects were open to every effecting step: the fold was healthy and nothing was tampered with. The hold check's
    // re-assertion and a confirmation's deviation revert ask the same gate.
    expect([...asked.entries()].filter(([, v]) => v).map(([id]) => id)).toEqual([
      "recover",
      "renewals",
      "reverts",
      "hold_check",
      "confirmations",
      "standing_orders",
      "act_requests",
    ]);
    // The probe assumed the act role in the signed scope's account, in observe mode, with a session that can do nothing.
    expect(w.assumes).toHaveLength(1);
    expect(w.assumes[0]).toMatchObject({
      roleArn: "arn:aws:iam::111122223333:role/Wardensec-Defend-Act",
      sourceIdentity: "wd-defend-health",
      policy: DENY_EVERYTHING,
    });
    expect(w.assumes[0]?.roleSessionName).toMatch(/^wd-o-health-\d{12}$/);
    expect(Object.fromEntries((w.assumes[0]?.tags ?? []).map((t) => [t.key, t.value]))).toMatchObject({
      "wd-instance": INSTALL_ID,
      "wd-mode": "observe",
    });
    // The hour's write probe went under the install's own prefix, once; beside it only the act mail's start marker
    // (the act mail, whose cursor on a fresh install stands before the ledger's first entry), and the check-in the
    // signer reads, written at the healthy sweep's end.
    expect(w.state.objects.map((o) => o.key).sort()).toEqual([
      "wardensec/a2b3c4d5/defend/heartbeat.json",
      "wardensec/a2b3c4d5/defend/notices/mail/start.json",
      expect.stringMatching(/^wardensec\/a2b3c4d5\/defend\/probe\/\d{10}\.json$/),
    ]);
  });

  it("writes a healthy tick now that every step is built", async () => {
    const w = new VerifierWorld();
    const r = await verifierWake(w.wiring());
    expect(r.tick).toBe("written");
    expect(w.ticks()[0]).toMatchObject({ healthy: true, failed: [], first_failed: null });
  });

  it("stops every new effect when a Defend prefix is tampered with; only reverts keep their gate", async () => {
    const w = new VerifierWorld();
    w.state.put("wardensec/a2b3c4d5/defend/holds/aa.json", "{}");
    w.state.put("wardensec/a2b3c4d5/defend/holds/aa.json", "{}", { deleteMarker: true });
    const { parts, asked } = standIns();
    const r = await verifierWake(w.wiring(parts));
    expect("outcomes" in r.result && r.result.outcomes.tamper).toBe("failed");
    expect([...asked.entries()].filter(([, v]) => v).map(([id]) => id)).toEqual(["reverts"]);
    expect(w.ticks()[0]).toMatchObject({ healthy: false, failed: ["steps"], first_failed: "tamper" });
    expect(w.lines.some((l) => l.includes('"defend.tamper.found"') && l.includes('"count":1'))).toBe(true);
    // The key is attacker-written text: it never reaches a line.
    expect(w.lines.join("\n")).not.toContain("aa.json");
  });

  it("reports a tampered console request without disabling independent steps", async () => {
    const w = new VerifierWorld();
    const key = "wardensec/a2b3c4d5/console/defend/acts/2026100512/aa.json";
    w.state.put(key, "{}");
    w.state.put(key, "{}", { deleteMarker: true });
    const { result } = await verifierWake(w.wiring());
    expect(result).toMatchObject({
      aborted: false,
      healthy: false,
      first_failed: "act_requests",
      outcomes: { tamper: "ok", recover: "ok", reverts: "ok", standing_orders: "ok", health: "ok" },
    });
    expect(w.lines.some((l) => l.includes('"defend.tamper.found"') && l.includes('"count":1'))).toBe(true);
    expect(w.lines.join("\n")).not.toContain("aa.json");
  });

  it("folds nothing new from a genesis other than the pinned one", async () => {
    const w = new VerifierWorld();
    const { parts, asked } = standIns();
    const wiring = w.wiring(parts);
    const env = { ...w.env, WD_GENESIS_SHA256: "0".repeat(64) };
    const r = await verifierWake({ ...wiring, env: () => env });
    expect("outcomes" in r.result && r.result.outcomes.fold).toBe("failed");
    expect([...asked.entries()].filter(([, v]) => v).map(([id]) => id)).toEqual(["recover", "renewals", "reverts"]);
    expect(w.ticks()[0]).toMatchObject({ healthy: false, first_failed: "fold" });
    // No accounts from a fold that is not the pinned genesis's, and no last known good yet: the probe cannot assume.
    expect(w.assumes).toEqual([]);
  });

  it("treats a release other than the adopted one as an unadopted kernel", async () => {
    const w = new VerifierWorld();
    const { parts } = standIns();
    const env = { ...w.env, WD_RELEASE: "v9.9.9" };
    const r = await verifierWake({ ...w.wiring(parts), env: () => env });
    expect("outcomes" in r.result && r.result.outcomes.fold).toBe("failed");
    expect(w.lines.some((l) => l.includes('"kernel_not_adopted"'))).toBe(true);
  });

  it("serves the last clean fold while the ledger cannot be read, and keeps the probe on its accounts", async () => {
    const w = new VerifierWorld();
    const memos = w.memos();
    await verifierWake(w.wiring(standIns().parts, memos));
    w.authority.override = (req) =>
      req.queryString.includes("versions") ? { status: 500, headers: {}, body: Buffer.from("") } : null;
    const { parts, asked } = standIns();
    const r = await verifierWake(w.wiring(parts, memos));
    expect("outcomes" in r.result && r.result.outcomes.fold).toBe("failed");
    expect(asked.get("act_requests")).toBe(false);
    expect(asked.get("reverts")).toBe(true);
    expect(w.assumes).toHaveLength(2);
  });

  it("writes no tick and calls nothing when the environment is refused", async () => {
    const w = new VerifierWorld();
    const env = { ...w.env, WD_INSTANCE_ID: "x" };
    const r = await verifierWake({ ...w.wiring(standIns().parts), env: () => env });
    expect(r.tick).toBe("none");
    expect(w.echoes).toEqual([]);
    expect(w.authority.requests).toEqual([]);
    expect(w.state.requests).toEqual([]);
  });

  it("writes no tick when the role's client cannot be built", async () => {
    const w = new VerifierWorld();
    const r = await verifierWake({
      ...w.wiring(standIns().parts),
      aws: () => {
        throw new Error("AWS_REGION missing");
      },
    });
    expect(r.tick).toBe("none");
    expect(w.echoes).toEqual([]);
  });
});

describe("step 11 on the entry's own composition", () => {
  it("binds plan_requests: a case page's ask gets its plan and the case's current pointer", async () => {
    const w = new VerifierWorld({ held: "account" });
    const alice = w.fake.addUser("alice");
    const target = { cloud: "aws", account: TARGET_ACCOUNT, region: "global", type: "iam.user", arn: alice.arn };
    const c = caseOf([actor("alice", "principal", { kind: "iam.user", target } as never, { role_in_case: "origin" })]);
    const root = "wardensec/a2b3c4d5/";
    const id = "01M45Z0K300000000000000001";
    const hour = new Date(w.at).toISOString().slice(0, 13).replace(/[-T]/g, "");
    w.state.put(`${root}proposals/cases/${c.case_sha256}.json`, canon(c as unknown as Json));
    w.state.put(
      `${root}console/defend/case-plans/${hour}/${id}.json`,
      canon({
        v: 1,
        kind: "defend.case_plan_request",
        instance_id: INSTALL_ID,
        created: "2026-10-23T10:00:00Z",
        actor_sub: "keeper",
        case_id: c.case_id,
        case_sha256: c.case_sha256,
        linked: [],
        remainder_of: null,
      }),
    );
    const r = await verifierWake(w.wiring({ standing_orders: () => Promise.resolve("ok") }));
    expect("outcomes" in r.result && r.result.outcomes.plan_requests).toBe("ok");
    const plan = w.state.objects.find((o) => o.key === `${root}defend/plans/${id}.json`);
    expect(plan === undefined ? null : parsePlan(plan.body.toString("utf8")).ok).toBe(true);
    const pointer = w.state.objects.find((o) => o.key === `${root}${currentPlanKey(c.case_id)}`);
    expect(pointer?.body.toString("utf8")).toBe(currentPlanBytes(c.case_id, id).toString("utf8"));
  });
});

describe("the intake's ports", () => {
  it("assumes a labelled history session restricted to one CloudTrail read in IAM's region", async () => {
    const w = new VerifierWorld();
    const parsed = readEnv(w.env);
    if (!parsed.ok) throw new Error("env");
    const query = {
      account: TARGET_ACCOUNT,
      name: "CreateRole" as const,
      start: w.at - 3_600_000,
      end: w.at - 1_800_000,
    };
    const gate = sessionGate();
    const transport = vi.fn((req: HttpRequest) => {
      const [, key, region] =
        /Credential=([^/]+)\/\d{8}\/([^/]+)\/cloudtrail\//.exec(req.headers.authorization ?? "") ?? [];
      const caller = w.fake.callerOfKey(key ?? "");
      if (caller === undefined || region === undefined) throw new Error("missing assumed caller");
      expect(req.host).toBe(`cloudtrail.${region}.amazonaws.com`);
      expect(req.headers["x-amz-security-token"]).toBe("t");
      const allowed =
        gate.authorise({
          caller,
          action: "cloudtrail:LookupEvents",
          resource: "*",
          context: { "aws:RequestedRegion": region },
        }) === "allow";
      const response = allowed ? answer(200, '{"Events":[]}') : answer(403, '{"__type":"AccessDeniedException"}');
      return Promise.resolve({ ...response, headers: { ...response.headers, date: new Date(w.at).toUTCString() } });
    });
    const clients = verifierAws(parsed.env, w.env, transport);
    const historyTrailAs = vi.fn(clients.historyTrailAs);
    const read = creationHistoryReader(parsed.env, { ...w.aws(), historyTrailAs }, () => w.at);
    expect(await read(query, null)).toEqual({ ok: true, events: [], next: null });
    expect(transport).toHaveBeenCalledOnce();
    const keys = historyTrailAs.mock.calls[0]?.[0];
    if (keys === undefined) throw new Error("no session used");
    const outside = cloudTrailLookupClient({ region: "us-east-2", credentials: () => keys, transport });
    await expect(outside.lookupEvents({}, null)).rejects.toMatchObject({ kind: "denied" });
    expect(gate.refused).toHaveLength(1);
    const assumption = w.assumes[0];
    expect(assumption).toMatchObject({
      roleArn: `arn:aws:iam::${TARGET_ACCOUNT}:role/Wardensec-Defend-Act`,
      sourceIdentity: "wd-defend-creation-history",
      tags: expect.arrayContaining([
        { key: "wd-action", value: "aws.iam.creation_history.read" },
        { key: "wd-mode", value: "confirm" },
      ]),
    });
    expect(JSON.parse(assumption?.policy ?? "{}")).toEqual({
      Version: "2012-10-17",
      Statement: [
        {
          Effect: "Allow",
          Action: "cloudtrail:LookupEvents",
          Resource: "*",
          Condition: { StringEquals: { "aws:RequestedRegion": "us-east-1" } },
        },
      ],
    });
  });

  it("runs history only after live intake drains and by the 40-second mark", async () => {
    const w = new VerifierWorld();
    const wiring = w.wiring();
    let now = w.at;
    let backlog = false;
    const aws = w.aws();
    const lookupEvents = vi.fn(() => {
      now += 1_000;
      return Promise.resolve({ items: [], next: null, date: new Date(now) });
    });
    const receiveMessage = vi.fn(() =>
      Promise.resolve(
        backlog
          ? Array.from({ length: 10 }, (_, i) => ({
              body: "{}",
              receiptHandle: String(i),
              messageId: String(i),
              md5OfBody: "",
              attributes: {},
            }))
          : [],
      ),
    );
    const run = (remaining?: number) =>
      intakeRun(
        () => w.env,
        () => ({
          ...aws,
          historyTrailAs: () => ({ lookupEvents }),
          sqs: { ...aws.sqs, receiveMessage },
        }),
        () => now,
        wiring.log,
        remaining,
      );

    await run(35_999);
    expect(lookupEvents).not.toHaveBeenCalled();
    backlog = true;
    await run();
    expect(receiveMessage).toHaveBeenCalledTimes(1_001);
    expect(lookupEvents).not.toHaveBeenCalled();
    backlog = false;
    await run();
    expect(lookupEvents).toHaveBeenCalledTimes(25);
    expect(now - w.at).toBeLessThanOrEqual(40_000);
  });

  it("scopes the intake to the signed configuration's accounts only while the pinned fold is healthy", async () => {
    const w = new VerifierWorld();
    const wiring = w.wiring();
    const ok = readEnv(w.env);
    if (!ok.ok) throw new Error("env");
    const ports = intakePorts(ok.env, w.aws(), wiring.now, wiring.log, newFoldMemo());
    expect([...((await ports.scope())?.accounts ?? [])]).toEqual(["111122223333"]);
    const off = readEnv({ ...w.env, WD_GENESIS_SHA256: "0".repeat(64) });
    if (!off.ok) throw new Error("env");
    expect(await intakePorts(off.env, w.aws(), wiring.now, wiring.log, newFoldMemo()).scope()).toBeNull();
  });
});
