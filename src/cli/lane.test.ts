import { describe, expect, it, vi } from "vitest";
import { FoldClock } from "../authority/time.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { entryOf } from "../console/pages/rule-wizard.js";
import { emberHash } from "../embers/registry.js";
import { FieldPolicy } from "../fieldpolicy/policy.js";
import { expectedRows, liveOf } from "../footprint/__fixtures__/uninstall.js";
import { buildInventory } from "../footprint/inventory.js";
import { LANE, recorder, world } from "../lane/__fixtures__/worker.js";
import { parseLaneMessage } from "../lane/event.js";
import { ACCT, type Ev, event, messageBody, OTHER, ROLE, T0, USER, uuid } from "../lane/rules/__fixtures__/lane.js";
import { laneCycle } from "../lane/run.js";
import { emptyDailyAggregate } from "../model/aggregates.js";
import { EMBER_TYPE_LABELS, type EmberRegistry } from "../model/config.js";
import { CUSTOM_HITS_PREFIX } from "../model/lane-custom-hits.js";
import { GENESIS_CHAIN_HASH, stateKeys } from "../model/manifest.js";
import { role, rule } from "../rules/custom/__fixtures__/estate.js";
import { principalLookup } from "../rules/custom/caller.js";
import type { Wdc1Rule } from "../rules/custom/types.js";
import { ESTATE_CONFIG_YAML } from "../run/__fixtures__/estate.js";
import { readAndFold } from "../run/authority.js";
import { eventContextFor } from "../run/collect.js";
import { readLaneCustomHits } from "../run/lane-custom-hits.js";
import { BUCKET, fakeBucket, ledgerFor, manifestFor, RUN_A, RUN_B, silentLog } from "../state/__fixtures__/fakes.js";
import { StateStore } from "../state/s3.js";
import { HOUR, keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { ledgerSources, TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS, testLicense } from "../testing/authority-run.js";
import { signPolicy } from "../testing/policy-change.js";
import {
  INSTALLER_ROLE_NAME,
  inventoryArns,
  laneBaseline,
  laneCustomRules,
  laneEmbersOf,
  laneEventContext,
  laneRuleContext,
  laneRuleExtrasFor,
  laneScope,
  refreshSpokeSessions,
  resolveInstallHosting,
  type SpokeBroker,
} from "./lane.js";

// (wiring audit 2, A3): the lane's production custom-rules source (laneCustomRules, which productionDeps builds over
// the authority bucket the sweep folds) reads the fold before each cycle, so a customer event rule a keeper signed runs
// in a lane worker cycle; a rule nobody signed never does; a fold the lane cannot read keeps the rules it had and says
// so.

// A customer rule is a licensed feature (licstate.ts): the ledger's genesis carries a test licence under test keys.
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

const DAY = 86_400_000;
const ACCOUNT = "123456789012";
const INSTANCE = "wardensec";
const CALL = "iam.amazonaws.com|CreateAccessKey";

const MINT: Wdc1Rule = rule({ over: "event", calls: [CALL], where: { eq: ["failed", false] } } as never, {
  id: "CR-007",
  title: "Access keys minted",
  severity: "medium",
});

function ledger() {
  const L = new Ledger(ACCOUNT, INSTANCE);
  L.t = T0 - 2 * HOUR;
  const a = newKey(keeperId(1));
  L.genesis([a], undefined, {
    license: testLicense({ hub: ACCOUNT, issued: L.t - DAY, expires: L.t + 300 * DAY, features: ["watch"] }),
  });
  return { L, a };
}

function foldOf(L: Ledger) {
  return async () =>
    (
      await readAndFold({
        account: ACCOUNT,
        instance_id: INSTANCE,
        generation: 1,
        sources: ledgerSources(L),
        clock: new FoldClock({ wall: () => T0, mono: () => 0 }),
      })
    ).state;
}

const mints = (n: number): Ev[] =>
  Array.from({ length: n }, (_, i) => ({
    name: "CreateAccessKey",
    who: USER("alice", "AKIAALICE00000000001"),
    rp: { userName: "victim" },
    re: { accessKey: { accessKeyId: "AKIAVICTIM000000000", userName: "victim", status: "Active" } },
    at: T0 + i * 1000,
    id: uuid(700 + i),
  }));

describe("customer rules in the lane", () => {
  it("reads issuer evidence only for a signed principal rule and drops it after an unreadable refresh", async () => {
    const { L, a } = ledger();
    const body = rule(
      {
        over: "event",
        calls: [CALL],
        where: { eq: ["failed", false] },
        principal: { where: { lt: ["CreateDate", 7] } },
      },
      { id: "CR-007" },
    );
    const { log } = recorder();
    const principals = vi
      .fn()
      .mockResolvedValueOnce(principalLookup([role(1, { created: "2026-10-19T00:00:00Z" })]))
      .mockRejectedValueOnce(new Error("unread"));
    const custom = laneCustomRules({ fold: foldOf(L), aggregates: async () => null, principals, log, cpu_ms: () => 0 });
    await custom.refresh();
    expect(principals).not.toHaveBeenCalled();
    L.t = T0 - HOUR;
    signPolicy(L, a, {
      key: "rules.custom",
      op: "set",
      subject: body.id,
      value: entryOf(body, "live", "c".repeat(64)).entry,
    });
    const w = world({ custom: custom.source, beforeCycle: custom.refresh });
    await w.lease.tryAcquire();
    const send = () => w.queues.send(LANE, messageBody({ name: "CreateAccessKey", who: ROLE("app-1", ACCOUNT) }));
    await custom.refresh();
    send();
    expect((await laneCycle(w.d, null)).customHits).toHaveLength(1);
    await custom.refresh();
    send();
    expect((await laneCycle(w.d, null)).customHits).toHaveLength(0);
    expect(principals).toHaveBeenCalledTimes(2);
    expect(custom.source()?.principalOf).toBeUndefined();
  });

  it("runs a signed event rule in a lane worker cycle", async () => {
    const { L, a } = ledger();
    L.t = T0 - HOUR;
    signPolicy(L, a, {
      key: "rules.custom",
      op: "set",
      subject: "CR-007",
      value: entryOf(MINT, "live", "c".repeat(64)).entry,
    });
    const { log } = recorder();
    // The CPU clock is held still so the rule's share is never what decides (src/lane/run.test.ts does the same).
    const custom = laneCustomRules({ fold: foldOf(L), aggregates: () => Promise.resolve(null), log, cpu_ms: () => 0 });
    await custom.refresh();
    const src = custom.source();
    expect(src?.entries.map((e) => (e.body as Wdc1Rule).id)).toEqual(["CR-007"]);
    expect(src?.baselines).toBeDefined();
    const w = world({ custom: custom.source, beforeCycle: custom.refresh });
    await w.lease.tryAcquire();
    for (const e of mints(2)) w.queues.send(LANE, messageBody(e));
    const out = await laneCycle(w.d, null);
    expect(out.customHits.map((h) => h.rule_id)).toEqual(["CR-007", "CR-007"]);
    expect(out.customHitsWritten).toBe(true);
    const stored = [...w.store.objects.keys()].filter((key) => key.startsWith(CUSTOM_HITS_PREFIX));
    expect(stored).toHaveLength(2);
    const prefix = "wardensec/wardensec";
    const board = await readLaneCustomHits(
      {
        prefix,
        listKeys: async (dir) => ({
          complete: true,
          keys: stored.map((key) => `${prefix}/${key}`).filter((key) => key.startsWith(dir)),
        }),
        getBytes: (key) => w.store.get(key.slice(prefix.length + 1)),
      },
      T0 - HOUR,
      w.clock.read(),
      { objects: 2, bytes: 4096, hits: 2, signal: new AbortController().signal },
    );
    expect(board.unread).toBe(false);
    const { hits } = board;
    expect(hits.map((h) => [h.rule_id, h.event_id, h.enabled_by])).toEqual(
      mints(2).map((e) => ["CR-007", e.id, src?.entries[0]?.enabled_by]),
    );
  });

  it("runs nothing a keeper did not sign: no rules.custom in the fold, no source and no hit", async () => {
    const { L } = ledger();
    const { log } = recorder();
    const custom = laneCustomRules({ fold: foldOf(L), aggregates: () => Promise.resolve(null), log });
    await custom.refresh();
    expect(custom.source()).toBeUndefined();
    const w = world({ custom: custom.source });
    await w.lease.tryAcquire();
    for (const e of mints(2)) w.queues.send(LANE, messageBody(e));
    const out = await laneCycle(w.d, null);
    expect(out.customHits).toEqual([]);
    expect(out.customHitsWritten).toBe("none");
    expect([...w.store.objects.keys()].some((k) => k.startsWith("lane/custom/"))).toBe(false);
  });

  it("keeps the rules it had when the fold cannot be read, and logs lane.custom.unreadable", async () => {
    const { L, a } = ledger();
    L.t = T0 - HOUR;
    signPolicy(L, a, {
      key: "rules.custom",
      op: "set",
      subject: "CR-007",
      value: entryOf(MINT, "live", "c".repeat(64)).entry,
    });
    const { log, lines } = recorder();
    let fail = false;
    const read = foldOf(L);
    const custom = laneCustomRules({
      fold: () => (fail ? Promise.reject(new Error("AccessDenied")) : read()),
      aggregates: () => Promise.resolve(null),
      log,
    });
    await custom.refresh();
    const before = custom.source();
    expect(before?.entries).toHaveLength(1);
    fail = true;
    await custom.refresh();
    expect(custom.source()).toBe(before);
    expect(lines.map((l) => l.event)).toContain("lane.custom.unreadable");
  });
});

// (wiring audit 2, A12): the lane's production rule context. The decoys come from the fold's signed set and the mounted
// Secret (laneEmbersOf), so a lane worker cycle flags a decoy touch; the installer is the base stack's role in the hub
// account, so setup's own model-access use-case call raises no LR-13; the install's own resources come from the newest
// inventory.
describe("the lane's rule context in production", () => {
  const config = loadConfig({
    paths: makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML }),
    env: {},
    needs: NEEDS_RUN,
  });
  const SALT = "7a".repeat(32);
  const DECOY = "AKIADECOYKEY00000001";
  const REGISTRY: EmberRegistry = {
    salt: SALT,
    count: 1,
    embers: [{ kind: "access_key", h: emberHash(SALT, "access_key", DECOY), type_label: EMBER_TYPE_LABELS.access_key }],
  };
  const SECRET = JSON.stringify({ v: 1, embers: [{ kind: "access_key", id: DECOY }] });
  const ctxWith = (
    extras: Parameters<typeof laneRuleContext>[4],
    generation: Parameters<typeof laneRuleContext>[5] = "1",
  ) => laneRuleContext(config, [ACCT], { role_arn: null, account: ACCT }, () => T0, extras, generation);
  const cycle = async (e: Ev, ctx: ReturnType<typeof ctxWith>) => {
    const w = world({ ruleContext: () => ctx });
    await w.lease.tryAcquire();
    w.queues.send(LANE, messageBody(e));
    return (await laneCycle(w.d, null)).result.hits;
  };

  it("skips partial sweeps and ignores a rewritten current aggregate", async () => {
    const bucket = fakeBucket();
    const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    expect(await laneBaseline(store)).toBeNull();
    const key = FieldPolicy.fromLoaded(config).keyring;
    const baseline = { fingerprint_key_id: key.keyId, warm_days: 1, daily: { "2026-10-19": emptyDailyAggregate() } };
    const written = await store.putAggregates(baseline);
    if (written.version_id === null) throw new Error("missing version");
    bucket.putJson(
      stateKeys.manifest(INSTANCE, RUN_A),
      manifestFor(RUN_A, {
        state: "COMPLETE",
        fingerprint_key_id: key.keyId,
        trusted_state: {
          aggregates: { key: store.aggregatesKey(), version_id: written.version_id, sha256: written.sha256 },
        },
      }),
    );
    bucket.putJson(
      stateKeys.manifest(INSTANCE, RUN_B),
      manifestFor(RUN_B, { state: "PARTIAL", baseline_run_id: RUN_A, baseline_status: "OK" }),
    );
    await store.putLedgerHead(ledgerFor(RUN_B, GENESIS_CHAIN_HASH));
    await store.putAggregates({ ...baseline, warm_days: 9 });
    expect(await laneBaseline(store)).toEqual(baseline);
  });

  it("reads first network and model use from a complete sweep with the scanner's keyed identity", async () => {
    const key = FieldPolicy.fromLoaded(config).keyring;
    const who = ROLE("Builder");
    const p = key.hash(who.arn);
    const day = emptyDailyAggregate();
    day.principal_net[`${p}|${key.hash("192.0.2.0/24")}`] = 1;
    for (const family of ["compute", "write_sample"]) day.drained[`${ACCT}|us-east-1|${family}`] = 1;
    const cold = { fingerprint_key_id: key.keyId, warm_days: 1, daily: { "2026-10-19": day } };
    const baseline = {
      ...cold,
      warm_days: 7,
      daily: Object.fromEntries(Array.from({ length: 7 }, (_, i) => [`2026-10-${19 - i}`, day] as const)),
    };
    const extras = { ownResourceArns: new Set<string>(), embers: null };
    const call = { name: "CreateModelInvocationJob", source: "bedrock.amazonaws.com", who };
    const live = async (ctx: ReturnType<typeof ctxWith>) =>
      (await cycle(call, ctx)).filter((h) => h.rule === "LR-12" || h.rule === "LR-13").map((h) => h.rule);
    expect(ctxWith(extras).baselineGaps).toEqual(["first_network_write", "first_bedrock_use"]);
    expect(await live(ctxWith({ ...extras, baseline: cold }))).toEqual([]);
    expect(ctxWith({ ...extras, baseline: cold }).baselineGaps).toEqual(["first_network_write", "first_bedrock_use"]);
    expect(ctxWith({ ...extras, baseline }).baselineGaps).toEqual([]);
    expect(await live(ctxWith(extras))).toEqual([]);
    expect(await live(ctxWith({ ...extras, baseline }))).toEqual(["LR-12", "LR-13"]);
    const short = { ...baseline, daily: { ...baseline.daily, "2026-10-19": emptyDailyAggregate() } };
    expect(await live(ctxWith({ ...extras, baseline: short }))).toEqual([]);
    const foreign = {
      ...baseline,
      daily: { ...baseline.daily, "2026-10-19": { ...day, drained: { [`${ACCT}|eu-west-1|compute`]: 1 as const } } },
    };
    expect(await live(ctxWith({ ...extras, baseline: foreign }))).toEqual([]);
    const today = emptyDailyAggregate();
    today.bedrock_principals[p] = 1;
    today.principal_net[`${p}|${key.hash("198.51.100.0/24")}`] = 1;
    today.drained = { ...day.drained };
    const withToday = { ...baseline, daily: { ...baseline.daily, "2026-10-20": today } };
    expect(await live(ctxWith({ ...extras, baseline: withToday }))).toEqual([]);
    const stillCold = { ...short, daily: { ...short.daily, "2026-10-20": today } };
    for (const current of [withToday, stillCold]) {
      const ctx = ctxWith({ ...extras, baseline: current });
      expect(ctx.networkBaseline?.(who.arn, "198.51.100.0/24", event(call))).toBe("seen");
      expect(ctx.bedrockBaseline?.(who.arn, event(call))).toBe("seen");
    }
    expect(ctxWith({ ...extras, baseline: stillCold }).baselineGaps).toEqual([
      "first_network_write",
      "first_bedrock_use",
    ]);
    const fresh = ROLE("Another");
    today.first_seen[key.hash(fresh.arn)] = new Date(T0).toISOString();
    const hits = await cycle({ ...call, who: fresh }, ctxWith({ ...extras, baseline: withToday }));
    expect(hits.some((h) => h.rule === "LR-12")).toBe(true);
    day.bedrock_principals[p] = 1;
    day.principal_net[`${p}|${key.hash("198.51.100.0/24")}`] = 1;
    expect(await live(ctxWith({ ...extras, baseline }))).toEqual([]);
  });

  it("matches decoys equally by short name and full regional ARN, including role paths", async () => {
    const region = "eu-west-1";
    const key = "a".repeat(32);
    for (const [kind, id, source, name, field, value] of [
      ["role", `arn:aws:iam::${ACCT}:role/team/Canary`, "iam", "GetRole", "roleName", "Canary"],
      ["parameter", `arn:aws:ssm:${region}:${ACCT}:parameter/app/test`, "ssm", "GetParameter", "name", "/app/test"],
      ["kms_key", `arn:aws:kms:${region}:${ACCT}:key/${key}`, "kms", "DescribeKey", "keyId", key],
    ] as const) {
      const signed = {
        salt: SALT,
        count: 1,
        embers: [{ kind, h: emberHash(SALT, kind, id), type_label: EMBER_TYPE_LABELS[kind] }],
      };
      const embers = laneEmbersOf(signed, JSON.stringify({ v: 1, embers: [{ kind, id }] }));
      const ctx = ctxWith({ embers, ownResourceArns: new Set() });
      const call = { region, name, source: `${source}.amazonaws.com` };
      for (const ev of [
        { ...call, rp: { [field]: value } },
        { ...call, extra: { resources: [{ ARN: id }] } },
      ]) {
        expect(
          (await cycle(ev, ctx)).some((h) => h.rule === "LR-02"),
          kind,
        ).toBe(true);
      }
    }
  });

  it("flags a decoy touch in a lane worker cycle, from the signed set and the Secret, by hash only", async () => {
    const embers = laneEmbersOf(REGISTRY, SECRET);
    expect(embers).toEqual({ salt: SALT, watch: [{ kind: "access_key", h: emberHash(SALT, "access_key", DECOY) }] });
    expect(JSON.stringify(embers)).not.toContain(DECOY);
    const hits = await cycle(
      { name: "ListUsers", who: USER("svc", DECOY), id: uuid(810) },
      ctxWith({ embers, ownResourceArns: new Set() }),
    );
    expect(hits.find((h) => h.rule === "LR-02")).toMatchObject({ severity: "critical", reason: "ember_credential" });
    // Nothing registered: no decoys at all, and no hit.
    expect(laneEmbersOf(null, SECRET)).toBeNull();
    const none = await cycle(
      { name: "ListUsers", who: USER("svc", DECOY), id: uuid(811) },
      ctxWith({ embers: null, ownResourceArns: new Set() }),
    );
    expect(none.some((h) => h.rule === "LR-02")).toBe(false);
  });

  it("raises no LR-13 for the installer's own model-access use-case call, and does for anyone else's", async () => {
    const ctx = ctxWith({ embers: null, ownResourceArns: new Set() });
    expect([...ctx.installerArns]).toEqual([`arn:aws:iam::${ACCT}:role/${INSTALLER_ROLE_NAME}`]);
    const call = (who: Record<string, unknown>, n: number): Ev => ({
      name: "PutUseCaseForModelAccess",
      source: "bedrock.amazonaws.com",
      who,
      id: uuid(n),
    });
    expect((await cycle(call(ROLE(INSTALLER_ROLE_NAME), 820), ctx)).some((h) => h.rule === "LR-13")).toBe(false);
    expect((await cycle(call(ROLE("Builder"), 821), ctx)).find((h) => h.rule === "LR-13")).toMatchObject({
      severity: "high",
    });
  });

  it("takes the install's own resource ARNs from the newest inventory, and nothing from what is not one", () => {
    const rows = expectedRows();
    const { inventory: inv } = buildInventory({
      install_id: "q2r3s4t5",
      at: "2026-10-20T08:00:00Z",
      release: "v1.4.0",
      expected: rows,
      live: liveOf(rows),
      model_ceiling_day_usd: 5,
    });
    const arns = inventoryArns(JSON.parse(JSON.stringify(inv)));
    const want = inv.rows.filter((r) => !r.quarantined && r.id.startsWith("arn:")).map((r) => r.id);
    expect(want.length).toBeGreaterThan(0);
    expect([...arns].sort()).toEqual([...new Set(want)].sort());
    expect(
      laneRuleContext(
        config,
        [ACCT],
        { role_arn: null, account: ACCT },
        () => T0,
        {
          embers: null,
          ownResourceArns: arns,
        },
        "1",
      ).ownResourceArns,
    ).toBe(arns);
    expect(inventoryArns(null).size).toBe(0);
    expect(inventoryArns({ v: 1, rows: [{ id: "arn:aws:s3:::x" }] }).size).toBe(0);
  });

  it.each(["eks", "ecs"] as const)(
    "recognizes authorized v2 window writes and flags unauthorized ones on %s",
    async (hosting) => {
      const roleName = "Wardensec-DeployV2";
      const policyName = hosting === "ecs" ? "Wardensec-Deploy-Ecs-1" : "Wardensec-Deploy-1";
      const rp = { roleName, policyArn: `arn:aws:iam::${ACCT}:policy/${policyName}` };
      const w = world({ ruleContext: () => ctxWith({ embers: null, ownResourceArns: new Set(), hosting }, "2") });
      await w.lease.tryAcquire();
      w.queues.send(LANE, messageBody({ name: "AttachRolePolicy", who: ROLE("Wardensec-Gate"), rp, id: uuid(945) }));
      w.queues.send(LANE, messageBody({ name: "AttachRolePolicy", who: ROLE("Builder"), rp, id: uuid(946) }));
      w.queues.send(
        LANE,
        messageBody({
          name: "AttachRolePolicy",
          who: ROLE("Wardensec-Gate"),
          rp: { ...rp, roleName: "Wardensec-Deploy" },
          id: uuid(947),
        }),
      );
      const hits = (await laneCycle(w.d, null)).result.hits.filter((h) => h.rule === "LR-11");
      expect(hits.map((h) => h.severity).sort()).toEqual(["critical", "critical", "info"]);
    },
  );

  it("hands off nothing for an upgrade through the gate's window, and still the same writes without its proof", async () => {
    const ctx = ctxWith({ embers: null, ownResourceArns: new Set(), hosting: "eks" });
    const handedOff = async (evs: readonly Ev[]) => {
      const w = world({ ruleContext: () => ctx });
      await w.lease.tryAcquire();
      for (const e of evs) w.queues.send(LANE, messageBody(e));
      const hits = (await laneCycle(w.d, null)).result.hits;
      return hits.filter((h) => h.severity === "critical" || h.severity === "high").map((h) => [h.rule, h.reason]);
    };
    const gate = ROLE("Wardensec-Gate");
    const fuseClock = ROLE("Wardensec-Applier-Fuse");
    const cfn = { ...ROLE("Wardensec-Deploy"), invokedBy: "cloudformation.amazonaws.com" };
    const deploy = "Wardensec-Deploy";
    const policy = (n: string) => `arn:aws:iam::${ACCT}:policy/${n}`;
    const lease = [{ key: "wardensec:window:gate:0123456789abcdef", value: "1792483200" }];
    // Canonical bounded fuse document relative to event time T0.
    const isoAt = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
    const fuseDoc = JSON.stringify({
      Version: "2012-10-17",
      Statement: [
        {
          Sid: "FuseTime",
          Effect: "Deny",
          Action: "*",
          Resource: "*",
          Condition: { DateGreaterThan: { "aws:CurrentTime": isoAt(T0 + 6 * 3600 * 1000) } },
        },
        {
          Sid: "FuseMissing",
          Effect: "Deny",
          Action: "*",
          Resource: "*",
          Condition: { Null: { "aws:CurrentTime": "true" } },
        },
      ],
    });
    const fuse = policy("Wardensec-Deploy-Fuse");
    const upgrade: Ev[] = [
      { name: "TagRole", who: gate, rp: { roleName: deploy, tags: lease } },
      {
        name: "CreatePolicyVersion",
        who: fuseClock,
        rp: { policyArn: fuse, policyDocument: fuseDoc, setAsDefault: true },
      },
      { name: "DeletePolicyVersion", who: fuseClock, rp: { policyArn: fuse, versionId: "v2" } },
      { name: "AttachRolePolicy", who: gate, rp: { roleName: deploy, policyArn: fuse } },
      { name: "AttachRolePolicy", who: gate, rp: { roleName: deploy, policyArn: policy("Wardensec-Deploy-1") } },
      { name: "PutMetricAlarm", source: "monitoring.amazonaws.com", who: cfn, rp: { alarmName: "wardensec-deadman" } },
      { name: "PutBucketLifecycle", source: "s3.amazonaws.com", who: cfn, rp: { bucketName: "wardensec-edge-logs" } },
      { name: "DetachRolePolicy", who: gate, rp: { roleName: deploy, policyArn: policy("Wardensec-Deploy-1") } },
      { name: "DetachRolePolicy", who: gate, rp: { roleName: deploy, policyArn: fuse } },
      { name: "UntagRole", who: gate, rp: { roleName: deploy, tagKeys: [lease[0]?.key] } },
    ].map((e, i) => ({ ...e, id: uuid(900 + i), at: T0 + i * 1000 }));
    expect(await handedOff(upgrade)).toEqual([]);
    // ECS hosting: normal ECS fuse writes by Wardensec-Applier-Fuse and ECS attaches by gate are informational,
    // while cross-hosting EKS writes on an ECS install page critically (even if ownResourceArns carries stale EKS ARNs).
    const ecsCtx = ctxWith({
      embers: null,
      ownResourceArns: new Set([policy("Wardensec-Deploy-Fuse"), policy("Wardensec-Deploy-Ecs-Fuse")]),
      hosting: "ecs",
    });
    const handedOffEcs = async (evs: readonly Ev[]) => {
      const w = world({ ruleContext: () => ecsCtx });
      await w.lease.tryAcquire();
      for (const e of evs) w.queues.send(LANE, messageBody(e));
      const hits = (await laneCycle(w.d, null)).result.hits;
      return hits.filter((h) => h.severity === "critical" || h.severity === "high").map((h) => [h.rule, h.reason]);
    };
    const ecsFuse = policy("Wardensec-Deploy-Ecs-Fuse");
    expect(
      await handedOffEcs([
        {
          name: "CreatePolicyVersion",
          who: fuseClock,
          rp: { policyArn: ecsFuse, policyDocument: fuseDoc, setAsDefault: true },
          id: uuid(930),
          at: T0,
        },
        {
          name: "AttachRolePolicy",
          who: gate,
          rp: { roleName: deploy, policyArn: ecsFuse },
          id: uuid(931),
          at: T0 + 1000,
        },
        {
          name: "AttachRolePolicy",
          who: gate,
          rp: { roleName: deploy, policyArn: policy("Wardensec-Deploy-Ecs-1") },
          id: uuid(932),
          at: T0 + 2000,
        },
      ]),
    ).toEqual([]);
    const own: [string, string] = ["LR-11", "own_resource_write"];
    expect(
      await handedOffEcs([
        {
          name: "CreatePolicyVersion",
          who: fuseClock,
          rp: { policyArn: fuse, policyDocument: fuseDoc, setAsDefault: true },
          id: uuid(933),
          at: T0,
        },
      ]),
    ).toContainEqual(own);
    // The deploy role's session used directly, with no CloudFormation behind it.
    const borrowed = { ...ROLE("Wardensec-Deploy") };
    expect(
      await handedOff([
        {
          name: "PutMetricAlarm",
          source: "monitoring.amazonaws.com",
          who: borrowed,
          rp: { alarmName: "wardensec-deadman" },
          id: uuid(910),
        },
      ]),
    ).toEqual([own]);
    // The gate granting the deploy role a policy that is not one of the install's window policies, or another account's.
    for (const policyArn of [
      policy("Other"),
      "arn:aws:iam::aws:policy/AdministratorAccess",
      `arn:aws:iam::${OTHER}:policy/Wardensec-Deploy-1`,
    ]) {
      const got = await handedOff([
        { name: "AttachRolePolicy", who: gate, rp: { roleName: deploy, policyArn }, id: uuid(911) },
      ]);
      expect(got).toContainEqual(own);
    }
    // A mark that is not the lease's own, the same window calls by anyone else, or the gate's write on another role.
    expect(
      await handedOff([
        {
          name: "TagRole",
          who: gate,
          rp: { roleName: deploy, tags: [{ key: "wardensec:owner", value: "x" }] },
          id: uuid(912),
        },
      ]),
    ).toEqual([own]);
    expect(await handedOff([{ ...(upgrade[4] as Ev), who: ROLE("Admin"), id: uuid(913) }])).toEqual([own]);
    // Fuse version writes are info ONLY for Wardensec-Applier-Fuse with a canonical bounded fuse document:
    // openers (GateRole), Admin, Allow docs, non-canonical Deny-only docs, unbounded deadlines, and wrong policies page critically.
    const allowDoc = JSON.stringify({
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Action: "s3:GetObject", Resource: "*" }],
    });
    const invalidDenyDoc = JSON.stringify({
      Version: "2012-10-17",
      Statement: [{ Effect: "Deny", Action: "s3:GetObject", Resource: "*" }],
    });
    const unboundedFuseDoc = JSON.stringify({
      Version: "2012-10-17",
      Statement: [
        {
          Sid: "FuseTime",
          Effect: "Deny",
          Action: "*",
          Resource: "*",
          Condition: { DateGreaterThan: { "aws:CurrentTime": isoAt(T0 + 48 * 3600 * 1000) } },
        },
        {
          Sid: "FuseMissing",
          Effect: "Deny",
          Action: "*",
          Resource: "*",
          Condition: { Null: { "aws:CurrentTime": "true" } },
        },
      ],
    });
    for (const [who, policyArn, policyDocument] of [
      [gate, fuse, fuseDoc],
      [fuseClock, fuse, allowDoc],
      [fuseClock, fuse, invalidDenyDoc],
      [fuseClock, fuse, unboundedFuseDoc],
      [fuseClock, fuse, undefined],
      [fuseClock, policy("Wardensec-Deploy-1"), fuseDoc],
      [ROLE("Admin"), fuse, fuseDoc],
      [fuseClock, `arn:aws:iam::${OTHER}:policy/Wardensec-Deploy-Fuse`, fuseDoc],
    ] as const)
      expect(
        await handedOff([
          {
            name: "CreatePolicyVersion",
            who,
            rp: { policyArn, ...(policyDocument === undefined ? {} : { policyDocument }), setAsDefault: true },
            id: uuid(915),
            at: T0,
          },
        ]),
      ).toContainEqual(own);
    expect(
      await handedOff([
        {
          name: "AttachRolePolicy",
          who: gate,
          rp: { roleName: "Wardensec-Hub-ReadOnly", policyArn: policy("Wardensec-Deploy-1") },
          id: uuid(914),
        },
      ]),
    ).toContainEqual(own);

    // R2-M3: missing or unresolved hosting fails closed critically on BOTH EKS and ECS fuse/grant writes
    // (never inferring hosting from inventory ARNs or defaulting to EKS).
    const unknownCtx = ctxWith({
      embers: null,
      ownResourceArns: new Set([policy("Wardensec-Deploy-Fuse"), policy("Wardensec-Deploy-Ecs-Fuse")]),
    });
    const handedOffUnknown = async (evs: readonly Ev[]) => {
      const w = world({ ruleContext: () => unknownCtx });
      await w.lease.tryAcquire();
      for (const e of evs) w.queues.send(LANE, messageBody(e));
      const hits = (await laneCycle(w.d, null)).result.hits;
      return hits.filter((h) => h.severity === "critical" || h.severity === "high").map((h) => [h.rule, h.reason]);
    };
    for (const ev of [
      {
        name: "CreatePolicyVersion",
        who: fuseClock,
        rp: { policyArn: fuse, policyDocument: fuseDoc, setAsDefault: true },
        id: uuid(940),
        at: T0,
      },
      {
        name: "CreatePolicyVersion",
        who: fuseClock,
        rp: { policyArn: ecsFuse, policyDocument: fuseDoc, setAsDefault: true },
        id: uuid(941),
        at: T0,
      },
      {
        name: "AttachRolePolicy",
        who: gate,
        rp: { roleName: deploy, policyArn: policy("Wardensec-Deploy-1") },
        id: uuid(942),
        at: T0,
      },
      {
        name: "AttachRolePolicy",
        who: gate,
        rp: { roleName: deploy, policyArn: policy("Wardensec-Deploy-Ecs-1") },
        id: uuid(943),
        at: T0,
      },
    ]) {
      expect(await handedOffUnknown([ev])).toContainEqual(own);
    }
    expect(resolveInstallHosting({}, {})).toBeUndefined();
    expect(resolveInstallHosting({ hosting: "eks" }, {})).toBe("eks");
    expect(resolveInstallHosting({}, { ECS_CONTAINER_METADATA_URI_V4: "http://169.254.170.2/v4/x" })).toBe("ecs");
    expect(resolveInstallHosting({}, { KUBERNETES_SERVICE_HOST: "10.96.0.1" })).toBe("eks");
    // Conflicting runtime + config evidence must fail closed (undefined).
    expect(
      resolveInstallHosting({ hosting: "eks" }, { ECS_CONTAINER_METADATA_URI_V4: "http://169.254.170.2/v4/x" }),
    ).toBeUndefined();
    expect(
      resolveInstallHosting(
        {},
        { KUBERNETES_SERVICE_HOST: "10.96.0.1", ECS_CONTAINER_METADATA_URI_V4: "http://169.254.170.2/v4/x" },
      ),
    ).toBeUndefined();

    // R3-M2: production startup/refresh extras preserve hosting conflict (ECS config + K8s env -> undefined) through
    // laneRuleContext so LR-11 never recovers ECS and stays at critical severity.
    const ecsConfig = { ...config, hosting: "ecs" as const };
    const conflictExtras = laneRuleExtrasFor(ecsConfig, { KUBERNETES_SERVICE_HOST: "10.96.0.1" }, null, new Set());
    expect(conflictExtras.hostingResolved).toBe(true);
    expect(conflictExtras.hosting).toBeUndefined();
    const conflictCtx = laneRuleContext(
      ecsConfig,
      [ACCT],
      { role_arn: null, account: ACCT },
      () => T0,
      conflictExtras,
      "1",
    );
    expect(conflictCtx.installDeploy?.hosting).toBeUndefined();
    const ecsFuseEv: Ev = {
      name: "CreatePolicyVersion",
      who: fuseClock,
      rp: { policyArn: ecsFuse, policyDocument: fuseDoc, setAsDefault: true },
      id: uuid(944),
      at: T0,
    };
    const conflictW = world({ ruleContext: () => conflictCtx });
    await conflictW.lease.tryAcquire();
    conflictW.queues.send(LANE, messageBody(ecsFuseEv));
    const conflictHits = (await laneCycle(conflictW.d, null)).result.hits.map((h) => ({
      rule: h.rule,
      severity: h.severity,
    }));
    expect(conflictHits).toContainEqual({ rule: "LR-11", severity: "critical" });
  });
});

// The lane is long-lived, so its member sessions are refreshed before every cycle: a member whose AssumeRole failed
// once is assumed again, and one member whose credentials throw costs only its own session.
describe("the lane's member sessions", () => {
  const A = "222222222222";
  const B = "333333333333";
  const creds = (k: string) => ({ accessKeyId: k, secretAccessKey: "s", sessionToken: "t" });
  const ok = (account: string, get: () => Promise<ReturnType<typeof creds>>) =>
    ({ kind: "spoke", status: "OK", account, credentials: get }) as never;
  const failed = (account: string) => ({ kind: "spoke", status: "FAILED", account, reason: "Throttled" }) as never;

  it("forgets cached failures each cycle, so a member that failed at start is reached once its role works", async () => {
    let cycle = 0;
    let forgotten = 0;
    const broker: SpokeBroker = {
      forgetFailedSpokes: () => {
        forgotten++;
        return 1;
      },
      spokes: async () =>
        new Map([
          [A, cycle === 0 ? failed(A) : ok(A, async () => creds("A1"))],
          [B, ok(B, async () => creds("B1"))],
        ]) as never,
    };
    const held = new Map();
    await refreshSpokeSessions(broker, [A, B], held);
    expect([...held.keys()]).toEqual([B]);
    cycle = 1;
    await refreshSpokeSessions(broker, [A, B], held);
    expect(forgotten).toBe(2);
    expect(held.get(A)?.accessKeyId).toBe("A1");
  });

  it("keeps refreshing the other members when one member's credentials throw", async () => {
    const broker: SpokeBroker = {
      forgetFailedSpokes: () => 0,
      spokes: async () =>
        new Map([
          [A, ok(A, () => Promise.reject(new Error("expired")))],
          [B, ok(B, async () => creds("B2"))],
        ]) as never,
    };
    const held = new Map([[A, creds("A-old")]]);
    await refreshSpokeSessions(broker, [A, B], held);
    expect(held.has(A)).toBe(false);
    expect(held.get(B)?.accessKeyId).toBe("B2");
  });
});

// the hourly and triggered checks, the lane and the full run know the install's own deploy session alike.
describe("laneEventContext and the full run's event context", () => {
  it("name the same install deployers and deploy role for the same hub and org accounts", () => {
    const config = loadConfig({
      paths: makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML }),
      env: {},
      needs: NEEDS_RUN,
    });
    const hub = "123456789012";
    const member = "210987654321";
    const lane = laneEventContext(config, hub, [hub, member], "1");
    const run = eventContextFor(
      { run: { config } } as never,
      { keyed: (v: string) => v, handles: null, ipClass: null, asn: null, deployRoleGeneration: "1" } as never,
      {
        hub_account: hub,
        accounts: [
          { account: hub, in_org: true },
          { account: member, in_org: true },
        ],
        org: { mode: "delegated" },
      } as never,
    );
    expect(lane.installDeploy).toBe(`arn:${config.config.partition}:iam::${hub}:role/Wardensec-Deploy`);
    expect({ d: lane.installDeployers, s: lane.installDeploy }).toEqual({
      d: run.installDeployers,
      s: run.installDeploy,
    });
  });
});

it("accepts commercial opt-in events and confirmation regions only within configured scope", () => {
  const all = laneScope([ACCT], "all");
  const only = laneScope([ACCT], ["eu-central-2"]);
  for (const region of [
    "af-south-1",
    "ap-east-1",
    "ap-east-2",
    "ap-south-2",
    "ap-southeast-3",
    "ap-southeast-4",
    "ap-southeast-5",
    "ap-southeast-6",
    "ap-southeast-7",
    "ca-west-1",
    "eu-central-2",
    "eu-south-1",
    "eu-south-2",
    "il-central-1",
    "me-central-1",
    "me-south-1",
    "mx-central-1",
  ]) {
    const body = messageBody({ name: "CreateRole", region });
    expect(parseLaneMessage(body, all).ok, region).toBe(true);
    expect(all.regions.has(region)).toBe(true);
    expect(parseLaneMessage(body, only).ok).toBe(region === "eu-central-2");
  }
  for (const region of ["global", "cn-north-1", "us-gov-west-1", "zz-test-1"])
    expect(parseLaneMessage(messageBody({ name: "CreateRole", region }), all).ok).toBe(false);
  expect(parseLaneMessage(messageBody({ name: "CreateRole", region: "me-central-1", account: OTHER }), all).ok).toBe(
    false,
  );
});
