import { describe, expect, it } from "vitest";
import { s3Client } from "../awslite/s3.js";
import { obsLine } from "../obs/line.js";
import { Bucket } from "../testing/__fixtures__/awslite-bucket.js";
import { HEARTBEAT_REL, heartbeatBytes } from "./heartbeat.js";
import { ECHO_GROUP, ECHO_STREAM, type EchoLogs } from "./ledger.js";
import { DefendStore, HEAD_KEY } from "./store.js";
import { STEP_IDS, type Step, type StepId, type Steps } from "./sweep.js";
import { type HealthPorts, newProbeMemo, PROBE_PREFIX, probeKey, sweepAndTick, TICK_CHECKS } from "./tick.js";

// (6 tick.test.ts): the verifier writes a `tick` line at the end of a sweep, healthy only after a versioned read of the
// head, an observe-mode assume (a different Defend account each sweep) and, in the first sweep of each hour, a probe
// written and read back. Any failure is named. The line carries `sweep_ms`, `acts_seen` and `verdicts`, goes only to
// the echo group, and nothing the verifier prints is an embedded-metric line.

const ENV: Record<string, string> = {
  WD_INSTALL_ID: "a2b3c4d5",
  WD_STATE_BUCKET: "wardensec-state-111122223333",
  WD_AUTHORITY_BUCKET: "wardensec-authority-111122223333-abcdefgh-g01",
  WD_HUB_ACCOUNT: "111122223333",
  WD_SIGNING_HOST: "sign.wardensec.example.com",
  WD_GENESIS_SHA256: "a".repeat(64),
  WD_RELEASE: "v1.0.0",
  WD_DEFEND_EIP: "203.0.113.7",
  WD_STS_VPCE_DNS: "vpce-0abc.sts.eu-central-1.vpce.amazonaws.com",
  WD_TRAIL_QUEUE: "arn:aws:sqs:eu-central-1:111122223333:wardensec-defend-trail",
  WD_INTAKE_QUEUE: "arn:aws:sqs:eu-central-1:111122223333:wardensec-defend-intake",
  WD_ORDER_QUEUE: "arn:aws:sqs:eu-central-1:111122223333:wardensec-defend-orders",
  WD_ORDER_WIDE_QUEUE: "arn:aws:sqs:eu-central-1:111122223333:wardensec-defend-orders-wide",
  WD_PAGER_TOPIC: "arn:aws:sns:eu-central-1:111122223333:wardensec-pager",
  WD_CONFIRM_MAC_ARN: "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
};
const CREDS = {
  accessKeyId: "ASIAEXAMPLEEXAMPLE01",
  secretAccessKey: "secretsecretsecretsecretsecretsecretsecr",
  sessionToken: "sessiontokensessiontoken",
};
// 2026-10-19T13:05:00Z
const T0 = Date.UTC(2026, 9, 19, 13, 5, 0);
const ACCOUNTS = ["111122223333", "444455556666", "234567890123"];

function okSteps(over: Partial<Record<StepId, Step>> = {}): Steps {
  return Object.fromEntries(STEP_IDS.map((id) => [id, over[id] ?? (() => Promise.resolve("ok"))])) as Steps;
}

function world() {
  const bucket = new Bucket("wd-state");
  const s3 = s3Client({ region: "eu-west-1", credentials: () => CREDS, transport: bucket.transport });
  const store = new DefendStore({ s3, bucket: "wd-state", instance: "prod" });
  const echoed: { group: string; stream: string; message: string }[] = [];
  const echo: EchoLogs = {
    putLogEvents: (group, stream, events) => {
      for (const e of events) echoed.push({ group, stream, message: e.message });
      return Promise.resolve({});
    },
  };
  const assumed: string[] = [];
  const health: HealthPorts = {
    store,
    accounts: () => ACCOUNTS,
    assumeObserve: (account) => {
      assumed.push(account);
      return Promise.resolve(true);
    },
    echo,
  };
  const stdout: string[] = [];
  const log = obsLine({ component: "verifier", write: (line: string) => stdout.push(line) });
  return { bucket, store, echoed, assumed, health, stdout, log, memo: newProbeMemo() };
}

type World = ReturnType<typeof world>;

function run(w: World, opts: { at?: number; steps?: Steps; health?: HealthPorts | null } = {}) {
  let t = opts.at ?? T0;
  const start = t;
  const steps =
    opts.steps ??
    okSteps({
      act_requests: (ctx) => {
        ctx.tally.actSeen();
        ctx.tally.actSeen();
        ctx.tally.verdict("accepted");
        ctx.tally.verdict("refused");
        ctx.tally.verdict("refused");
        // The held acts still waiting at the end of the step (hold.ts holdsPending).
        ctx.tally.holdsPending(1);
        t = start + 4_250;
        return Promise.resolve("ok");
      },
    });
  return sweepAndTick({
    env: () => ENV,
    steps,
    now: () => t,
    log: w.log,
    health: opts.health === undefined ? w.health : opts.health,
    memo: w.memo,
  });
}

function ticks(w: World): Record<string, unknown>[] {
  return w.echoed.map((e) => JSON.parse(e.message) as Record<string, unknown>).filter((m) => m.kind === "tick");
}

describe("the healthy tick", () => {
  it("is healthy only after a versioned head read, an observe-mode assume and the hour's probe", async () => {
    const w = world();
    const r = await run(w);
    expect(r.tick).toBe("written");
    const [tick] = ticks(w);
    expect(tick).toEqual({
      v: 1,
      kind: "tick",
      at: "2026-10-19T13:05:04Z",
      verifier_build: "v1.0.0",
      healthy: true,
      failed: [],
      first_failed: null,
      sweep_ms: 4_250,
      acts_seen: 2,
      verdicts: { accepted: 1, drill_passed: 0, refused: 2, expired: 0 },
      holds_pending: 1,
    });
    expect(w.assumed).toHaveLength(1);
    expect(w.bucket.latest(`wardensec/prod/${PROBE_PREFIX}2026101913.json`)).toBeDefined();
    expect(w.echoed).toHaveLength(1);
    expect(w.echoed[0]).toMatchObject({ group: ECHO_GROUP, stream: ECHO_STREAM });
  });

  it("reads an absent head by version as healthy (nothing acted yet), a tampered head as not", async () => {
    const w = world();
    w.bucket.put(`wardensec/prod/${HEAD_KEY}`, "{}");
    w.bucket.put(`wardensec/prod/${HEAD_KEY}`, "", { deleteMarker: true });
    await run(w);
    expect(ticks(w)[0]).toMatchObject({ healthy: false, failed: ["head_read"] });
  });

  it("names each failed check", async () => {
    const cases: [string, (w: World) => HealthPorts, string[]][] = [
      [
        "head read throws",
        (w) => ({ ...w.health, store: { ...bind(w.store), readHead: () => Promise.reject(new Error("x")) } }),
        ["head_read"],
      ],
      ["assume refused", (w) => ({ ...w.health, assumeObserve: () => Promise.resolve(false) }), ["observe_assume"]],
      [
        "assume throws",
        (w) => ({ ...w.health, assumeObserve: () => Promise.reject(new Error("x")) }),
        ["observe_assume"],
      ],
      ["no Defend account", (w) => ({ ...w.health, accounts: () => [] }), ["observe_assume"]],
      ["malformed account", (w) => ({ ...w.health, accounts: () => ["12345"] }), ["observe_assume"]],
      [
        "probe write throws",
        (w) => ({ ...w.health, store: { ...bind(w.store), putOnce: () => Promise.reject(new Error("x")) } }),
        ["probe"],
      ],
      [
        "probe reads back different bytes",
        (w) => ({
          ...w.health,
          store: {
            ...bind(w.store),
            read: () => Promise.resolve({ state: "present", text: "{}", versionId: "v", etag: "e" }),
          },
        }),
        ["probe"],
      ],
      [
        "probe absent on read back",
        (w) => ({ ...w.health, store: { ...bind(w.store), read: () => Promise.resolve({ state: "absent" }) } }),
        ["probe"],
      ],
    ];
    for (const [name, ports, failed] of cases) {
      const w = world();
      await run(w, { health: ports(w) });
      expect(ticks(w)[0], name).toMatchObject({ healthy: false, failed });
    }
  });

  it("is never healthy while a step failed, did not run or is unbuilt, and names the first", async () => {
    const w = world();
    await run(w, { steps: okSteps({ confirmations: () => Promise.resolve("unbuilt") }) });
    expect(ticks(w)[0]).toMatchObject({ healthy: false, failed: ["steps"], first_failed: null });
    const w2 = world();
    await run(w2, { steps: okSteps({ hold_check: () => Promise.reject(new Error("x")) }) });
    expect(ticks(w2)[0]).toMatchObject({ healthy: false, failed: ["steps"], first_failed: "hold_check" });
  });

  it("names every probe check when the health step never ran", async () => {
    const w = world();
    let t = T0;
    await sweepAndTick({
      env: () => ENV,
      steps: okSteps({
        fold: () => {
          t = T0 + 110_000;
          return Promise.resolve("ok");
        },
      }),
      now: () => t,
      log: w.log,
      health: w.health,
      memo: w.memo,
    });
    expect(ticks(w)[0]).toMatchObject({ healthy: false, failed: [...TICK_CHECKS], sweep_ms: 110_000 });
    expect(w.assumed).toEqual([]);
  });

  it("without its ports reports every check failed and writes no tick it cannot send", async () => {
    const w = world();
    const r = await run(w, { health: null });
    expect(r.tick).toBe("none");
    expect(w.echoed).toEqual([]);
    expect("outcomes" in r.result && r.result.healthy).toBe(false);
  });
});

describe("the probe and the round robin", () => {
  it("writes the probe in the first sweep of each hour only, under the hour's key", async () => {
    const w = world();
    await run(w);
    await run(w, { at: T0 + 60_000 });
    await run(w, { at: Date.UTC(2026, 9, 19, 14, 0, 10) });
    expect(probeKey(T0)).toBe("defend/probe/2026101913.json");
    const probes = w.bucket.objects.map((o) => o.key).filter((k) => k.includes("/probe/"));
    expect(probes.sort()).toEqual([
      "wardensec/prod/defend/probe/2026101913.json",
      "wardensec/prod/defend/probe/2026101914.json",
    ]);
    expect(ticks(w).map((t) => t.healthy)).toEqual([true, true, true]);
  });

  it("after a cold start in the same hour reads the hour's probe back instead of failing", async () => {
    const w = world();
    await run(w);
    const cold = { ...w, memo: newProbeMemo() };
    await run(cold, { at: T0 + 120_000 });
    expect(ticks(w).map((t) => t.healthy)).toEqual([true, true]);
  });

  it("assumes a different Defend account each sweep, round robin", async () => {
    const w = world();
    for (let i = 0; i < 4; i++) await run(w, { at: T0 + i * 60_000 });
    expect(new Set(w.assumed.slice(0, 3)).size).toBe(3);
    expect(w.assumed[3]).toBe(w.assumed[0]);
  });
});

describe("where the tick goes", () => {
  it("prints no embedded-metric line and no tick to the verifier's own log group", async () => {
    const w = world();
    await run(w);
    await run(w, { health: { ...w.health, assumeObserve: () => Promise.resolve(false) }, at: T0 + 60_000 });
    expect(w.stdout.length).toBeGreaterThan(0);
    for (const line of w.stdout) {
      expect(line).not.toContain("_aws");
      expect(line).not.toContain('"kind":"tick"');
    }
    for (const e of w.echoed) expect(Object.keys(JSON.parse(e.message))).not.toContain("_aws");
  });

  it("writes no tick when the environment is refused", async () => {
    const w = world();
    const r = await sweepAndTick({
      env: () => ({ ...ENV, WD_RELEASE: undefined }),
      steps: okSteps(),
      now: () => T0,
      log: w.log,
      health: w.health,
      memo: w.memo,
    });
    expect(r.tick).toBe("none");
    expect(w.echoed).toEqual([]);
  });

  it("reports a tick it could not send, and does not throw", async () => {
    const w = world();
    const r = await run(w, { health: { ...w.health, echo: { putLogEvents: () => Promise.reject(new Error("x")) } } });
    expect(r.tick).toBe("failed");
  });
});

function bind(store: DefendStore): HealthPorts["store"] {
  return {
    readHead: () => store.readHead(),
    putOnce: (rel, text) => store.putOnce(rel, text),
    read: (rel) => store.read(rel),
  };
}

describe("holds_pending (metric defend_holds_pending)", () => {
  it("is 0 when no step reports holds, the last whole count otherwise, and never a bad number", async () => {
    const quiet = world();
    await run(quiet, { steps: okSteps({}) });
    expect(ticks(quiet)[0]?.holds_pending).toBe(0);
    const w = world();
    await run(w, {
      steps: okSteps({
        act_requests: (ctx) => {
          ctx.tally.holdsPending(3);
          for (const bad of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) ctx.tally.holdsPending(bad);
          return Promise.resolve("ok");
        },
      }),
    });
    expect(ticks(w)[0]?.holds_pending).toBe(3);
  });
});

// (item 4): the heartbeat object the signer reads is rewritten after every healthy sweep, and only then: a sweep with a
// failed step leaves it to age, so the signer warns.
describe("the heartbeat", () => {
  it("is written with the fixed bytes after a healthy sweep, and not after an unhealthy one", async () => {
    const w = world();
    const puts: { rel: string; body: string }[] = [];
    const heartbeat = {
      put: (rel: string, body: Buffer) => {
        puts.push({ rel, body: body.toString("utf8") });
        return Promise.resolve();
      },
    };
    const ok = await run(w, { health: { ...w.health, heartbeat } });
    expect(ok.result).toMatchObject({ healthy: true });
    expect(puts).toEqual([{ rel: HEARTBEAT_REL, body: heartbeatBytes(String(ENV.WD_RELEASE)).toString("utf8") }]);
    await run(w, { health: { ...w.health, heartbeat }, steps: okSteps({ reverts: () => Promise.resolve("failed") }) });
    expect(puts).toHaveLength(1);
  });
});
