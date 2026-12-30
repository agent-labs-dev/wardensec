import { describe, expect, it, vi } from "vitest";
import { createObsLogger } from "../log.js";
import type { LoadedConfig } from "../model/config.js";
import type { AccountId, EvidenceRecord, Region, RunId } from "../model/index.js";
import { Allowlists, eidFor, GENESIS_CHAIN_HASH, PolicyFile, RunLedgerRecord, stateKeys } from "../model/index.js";
import { keyedHasher, seededRng } from "../normalise/__fixtures__/ctx.js";
import { AssetClassifier } from "../normalise/assets.js";
import { ahashFor } from "../normalise/canonical.js";
import { normaliseEvidence } from "../normalise/evidence.js";
import { HandleTable } from "../normalise/handles.js";
import { receipt } from "../rules/__fixtures__/estate.js";
import { EXTERNAL_ACCOUNT, orgAccountRecord, orgOrganizationRecord } from "../rules/__fixtures__/V-009.js";
import { isChangeRecord } from "../rules/change-records.js";
import { parseRuleCtxInput, ZERO_HASH } from "../rules/ctx.js";
import { runDetection } from "../rules/index.js";
import { BUCKET, fakeBucket, INSTANCE, ledgerFor, manifestFor, RUN_B, silentLog } from "../state/__fixtures__/fakes.js";
import { objectsListBytes, sealRun } from "../state/rc.js";
import { type ListedObject, type Snapshot, StateStore } from "../state/s3.js";
import { type Composition, compositionOf, setComposition } from "./composition.js";
import type { RunArtifacts, StepContext } from "./lifecycle.js";
import { readHeld } from "./steps/rules.js";
import {
  composedOf,
  overlayEvidence,
  readTickRecords,
  serialiseTickRecords,
  type TickRecords,
  tickRecordsKey,
} from "./tick-records.js";

// the run after the ticks reads the objects they wrote, lays their records over the full run it holds and files the
// findings that cite them. These run the production readers and the production detection over a state bucket (the same
// fake the held-state tests use), with the objects written by the store's own write-once put.

const A = "111122223333" as AccountId;
const REGION = "eu-west-1" as Region;
const SG = "sg-0123456789abcdef0";
const FINISHED = "2026-10-20T08:00:00Z";
const AFTER = "2026-10-20T08:20:00.000Z";
const NOW = Date.parse("2026-10-20T08:45:00Z");
const keyed = keyedHasher();
const log = createObsLogger({ level: "silent" });

const made = (
  kind: "ec2.instance" | "ec2.security_group" | "s3.bucket",
  raw: object,
  observed_at: string,
  run: RunId,
): EvidenceRecord => {
  const r = normaliseEvidence(kind, raw, {
    run_id: run,
    account: A,
    region: REGION,
    observed_at: observed_at as never,
    source: { api: "ec2:Describe" as never, page: 1, response_sha256: "a".repeat(64) as never, request: {} },
    keyed,
    handles: new HandleTable({ rng: seededRng(5) }),
    assets: new AssetClassifier(),
  });
  if (!r.ok) throw new Error(`fixture rejected: ${r.detail}`);
  return r.record;
};
const sgRaw = (open: boolean) => ({
  GroupId: SG,
  GroupName: "web",
  VpcId: "vpc-0123456789abcdef0",
  OwnerId: A,
  IpPermissions: [
    { IpProtocol: "tcp", FromPort: open ? 22 : 443, ToPort: open ? 22 : 443, IpRanges: [{ CidrIp: "0.0.0.0/0" }] },
  ],
});
const instanceRaw = {
  InstanceId: "i-0123456789abcdef0",
  State: { Name: "running" },
  PublicIpAddress: "203.0.113.10",
  SecurityGroups: [{ GroupId: SG }],
};

/** A sealed full run that saw a public instance in a group admitting only 443, in a bucket the ticks then write to. */
async function sealedFullRun(withObservations = false) {
  const bucket = fakeBucket();
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  const listed: ListedObject[] = [];
  const sink = (o: ListedObject) => listed.push(o);
  const snapshot: Snapshot = {
    schema_version: "1.0",
    run_id: RUN_B,
    instance_id: INSTANCE,
    evidence: [
      made("ec2.instance", instanceRaw, FINISHED, RUN_B),
      made("ec2.security_group", sgRaw(false), FINISHED, RUN_B),
    ],
    events: [],
  };
  await store.putSnapshot(snapshot, sink);
  const base = manifestFor(RUN_B);
  await store.putManifest(
    manifestFor(RUN_B, {
      coverage: {
        ...base.coverage,
        accounts: [A],
        regions_by_account: { [A]: [REGION] },
        clusters: [],
        receipts: [
          {
            ...receipt("ec2", { account: A, region: REGION }),
            ...(withObservations
              ? { read_observations: [{ subject: "fixture_read", status: "absent" as const }] }
              : {}),
          },
        ],
      },
    }),
    sink,
  );
  const list = objectsListBytes(listed);
  bucket.objects.set(stateKeys.objects(INSTANCE, RUN_B), list);
  const { rc: _rc, schema: _schema, ...plain } = ledgerFor(RUN_B, GENESIS_CHAIN_HASH, { finished: FINISHED });
  const head = RunLedgerRecord.parse(sealRun(plain, list, null));
  return { bucket, store, head };
}

/** What a tick's publish does (tick-build.ts): the write-once put of the cycle's object under the instance prefix. */
async function tickWrites(store: StateStore, rec: TickRecords): Promise<void> {
  await store.putBytesOnce(
    `${store.prefix}/${tickRecordsKey(rec.cycle)}`,
    Buffer.from(serialiseTickRecords(rec), "utf8"),
    "application/json",
  );
}

const cycle = (at: string, records: EvidenceRecord[], gone: TickRecords["gone"] = []): TickRecords => ({
  v: 1,
  cycle: `${at.replace(/[-:]/gu, "").replace(/\.\d{3}Z$/u, "Z")}-0a0b0c0d`,
  records,
  gone,
});

const config = {
  config: { instance_id: "wardensec", cloudtrail: { source: "auto" }, scan: { profile: "log" } },
  policy: PolicyFile.parse({}),
  allowlists: Allowlists.parse({}),
  hashes: { config_hash: ZERO_HASH, suppressions_hash: ZERO_HASH, allowlists_hash: ZERO_HASH },
} as unknown as LoadedConfig;

function stepOver(store: StateStore, head: RunLedgerRecord): { ctx: StepContext; a: RunArtifacts } {
  const a = { receipts: [], plan: { hub_account: A, home_region: REGION } } as unknown as RunArtifacts;
  setComposition(a, { store, fullHead: head, state: "COMPLETE", notes: [] } as unknown as Composition);
  const ctx = {
    run: { config, clock: { now: () => NOW } },
    signal: new AbortController().signal,
    deadline: { remaining: () => 0 },
    log,
  } as unknown as StepContext;
  return { ctx, a };
}

describe("the run after the ticks", () => {
  it("keeps sealed evidence and reports an unread sidecar under the stage signal", async () => {
    const { store, bucket, head } = await sealedFullRun(true);
    const key = stateKeys.readObservations(INSTANCE, RUN_B);
    bucket.failGet = (object) => (object === key ? Object.assign(new Error("denied"), { name: "AccessDenied" }) : null);
    const read = vi.spyOn(StateStore.prototype, "getBytes");
    const { ctx, a } = stepOver(store, head);
    expect(await readHeld(ctx, a)).toBe(true);
    expect(read).toHaveBeenCalledWith(key, undefined, ctx.signal);
    expect(compositionOf(a).held).toMatchObject({ status: "read", observations_unread: "AccessDenied" });
    expect(a.receipts).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          status: "FAILED",
          errors: [expect.objectContaining({ api: "s3:GetObject", code: "AccessDenied" })],
        }),
      ]),
    );
  });

  it("reads the objects written since the full run, in cycle order, and nothing of another prefix", async () => {
    const { store } = await sealedFullRun();
    const open = made("ec2.security_group", sgRaw(true), AFTER, RUN_B);
    await tickWrites(store, cycle(AFTER, [open]));
    const read = await readTickRecords(store, Date.parse(FINISHED), NOW);
    expect(read.unread).toBe(false);
    expect(read.objects).toBe(1);
    expect(read.cycles[0]?.records.map((r) => r.eid)).toEqual([eidFor("ec2.security_group", A, REGION, SG)]);
    expect(await readTickRecords(store, NOW + 1, NOW)).toMatchObject({ objects: 0, unread: false });
  });

  it("reads as unread, and lays nothing over the held state, when an object is not in the closed shape", async () => {
    const { store, bucket, head } = await sealedFullRun();
    const prior = stepOver(store, head);
    await readHeld(prior.ctx, prior.a);
    expect(compositionOf(prior.a).held?.status).toBe("read");
    bucket.objects.set(`${store.prefix}/${tickRecordsKey(cycle(AFTER, []).cycle)}`, Buffer.from('{"v":1,"cycle":"x"}'));
    expect(await readTickRecords(store, Date.parse(FINISHED), NOW)).toMatchObject({ unread: true });
    const { ctx, a } = stepOver(store, head);
    await readHeld(ctx, a);
    expect(a.receipts).toMatchObject([
      {
        status: "FAILED",
        read_observations: [
          { subject: "tick_overlay", status: "stale", observed_at: FINISHED, previous_run_id: RUN_B },
        ],
      },
    ]);
    expect(compositionOf(a).held).toEqual(compositionOf(prior.a).held);
    expect(compositionOf(a).tick).toBeUndefined();
    expect(compositionOf(a).state).toBe("PARTIAL");
  });

  it("ignores removals from earlier in the same hour while keeping newer observations", async () => {
    const { store } = await sealedFullRun();
    const since = "2026-10-20T08:15:00.500Z";
    const inst = made("ec2.instance", instanceRaw, since, RUN_B);
    const open = made("ec2.security_group", sgRaw(true), AFTER, RUN_B);
    await tickWrites(store, cycle("2026-10-20T08:05:00.000Z", [], [inst.eid]));
    await tickWrites(store, cycle("2026-10-20T08:15:00.000Z", [open], [inst.eid]));
    const read = await readTickRecords(store, Date.parse(since), NOW);
    expect(read.objects).toBe(2);
    const over = overlayEvidence([inst], read.cycles, since);
    expect(over).toEqual({ evidence: [inst, open], eids: new Set([open.eid]), records: 1, gone: 0 });
    expect(overlayEvidence([inst], [cycle(AFTER, [], [inst.eid])], AFTER).gone).toBe(1);
  });

  it("lays a record over the held one of the same identity, drops a removed identity and ignores what the full run superseded", () => {
    const old = made("ec2.security_group", sgRaw(false), "2026-10-20T07:00:00.000Z", RUN_B);
    const open = made("ec2.security_group", sgRaw(true), AFTER, RUN_B);
    const inst = made("ec2.instance", instanceRaw, FINISHED, RUN_B);
    const over = overlayEvidence([inst, old], [cycle(AFTER, [open])], FINISHED);
    expect(over.evidence.map((r) => r.eid).sort()).toEqual([inst.eid, open.eid].sort());
    expect(over.evidence.find((r) => r.eid === open.eid)).toBe(open);
    expect([...over.eids]).toEqual([open.eid]);
    // Gone after the record: the identity leaves.
    const gone = overlayEvidence(
      [inst, old],
      [cycle(AFTER, [open]), cycle("2026-10-20T08:30:00.000Z", [], [open.eid])],
      FINISHED,
    );
    expect(gone.evidence.map((r) => r.eid)).toEqual([inst.eid]);
    // An answer from before the full run finished is the full run's to have superseded.
    const stale = made("ec2.security_group", sgRaw(true), "2026-10-20T07:30:00.000Z", RUN_B);
    expect(overlayEvidence([inst, old], [cycle(AFTER, [stale])], FINISHED).eids.size).toBe(0);
  });

  it("keeps the Region the full run read of a bucket, which no tick asks for", () => {
    const raw = { Name: "alb-logs", Arn: "arn:aws:s3:::alb-logs" };
    const old = made("s3.bucket", { ...raw, Location: "eu-west-1" }, FINISHED, RUN_B);
    const changed = made("s3.bucket", { ...raw, Reads: { policy: true } }, AFTER, RUN_B);
    const over = (base: (typeof old)[]) => overlayEvidence(base, [cycle(AFTER, [changed])], FINISHED).evidence;
    expect(over([old])).toMatchObject([{ material: { Location: "eu-west-1", Reads: { policy: true } } }]);
    expect(over([])).toEqual([changed]);
    for (const r of [old, changed, ...over([old])]) expect(ahashFor(r.material, r.fingerprints)).toBe(r.ahash);
    expect(over([old])[0]?.ahash).not.toBe(changed.ahash);
  });

  it("the log run reads the ticks' records into its composition, with the state rules' kinds read from the held run", async () => {
    const { store, head } = await sealedFullRun();
    await tickWrites(store, cycle(AFTER, [made("ec2.security_group", sgRaw(true), AFTER, RUN_B)]));
    const { ctx, a } = stepOver(store, head);
    await readHeld(ctx, a);
    const c = compositionOf(a);
    expect(c.held?.status).toBe("read");
    expect(c.tick).toMatchObject({ objects: 1, records: 1, gone: 0 });
    expect(c.held?.evidence.map((r) => r.kind).sort()).toEqual(["ec2.instance", "ec2.security_group"]);
    expect([...(c.tick?.eids ?? [])]).toEqual([eidFor("ec2.security_group", A, REGION, SG)]);
  });

  it("holds no overlay when no tick wrote since the full run", async () => {
    const { store, head } = await sealedFullRun();
    const { ctx, a } = stepOver(store, head);
    await readHeld(ctx, a);
    expect(compositionOf(a).tick).toBeUndefined();
    expect(compositionOf(a).held?.status).toBe("read");
  });

  describe("filing", () => {
    const detect = async (open: boolean, withTick: boolean) => {
      const { store, head } = await sealedFullRun();
      await tickWrites(store, cycle(AFTER, [made("ec2.security_group", sgRaw(open), AFTER, RUN_B)]));
      const { ctx, a } = stepOver(store, head);
      await readHeld(ctx, a);
      const c = compositionOf(a);
      const packs = config.policy.rules.packs;
      const parsed = parseRuleCtxInput({
        clock: { now: new Date(NOW).toISOString() },
        run: {
          run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN",
          instance_id: "wardensec",
          hub_account: A,
          profile: "log",
          packs,
          cloudtrail_source: "auto",
        },
        evidence: [],
        changes: [],
        events: [],
        receipts: [receipt("trail-stream" as never, { account: A, region: REGION })],
        regions_by_account: { [A]: [REGION] },
        clusters: [],
        ...(c.held === undefined ? {} : { held: c.held }),
        policy: { policy: config.policy, allowlists: config.allowlists, hashes: config.hashes },
      });
      return runDetection({
        ctx: parsed.data,
        ...(!withTick || c.tick === undefined || c.held === undefined ? {} : { tick: { eids: c.tick.eids } }),
      });
    };

    it("a log run files the state finding a tick's record shows, in the effective policy's pipeline, citing the record", async () => {
      const out = await detect(true, true);
      const sg = eidFor("ec2.security_group", A, REGION, SG);
      const filed = out.findings.filter((f) => f.mode === "state");
      expect(filed.length).toBeGreaterThan(0);
      expect(filed.every((f) => f.evidence.some((e) => e.ref === sg))).toBe(true);
      expect(filed[0]?.rule_id).toBe("V-014b");
    });

    it("files nothing when the tick's record shows no change, and nothing without a tick: a log board holds no posture", async () => {
      expect((await detect(false, true)).findings.filter((f) => f.mode === "state")).toEqual([]);
      expect((await detect(true, false)).findings.filter((f) => f.mode === "state")).toEqual([]);
    });
  });

  describe("a tick's change records of a principal (lane unit B)", () => {
    const normalise = (p: {
      account: string;
      region: string;
      api: string;
      response_sha256: string;
      observed_at: string;
    }) => ({
      run_id: RUN_B,
      account: p.account as AccountId,
      region: p.region as Region,
      observed_at: p.observed_at as never,
      source: { api: p.api as never, page: 1, response_sha256: p.response_sha256 as never, request: {} },
      keyed,
      handles: new HandleTable({ rng: seededRng(9) }),
      assets: new AssetClassifier(),
    });
    const at = (api: "iam:GetUser" | "iam:GetRole", id: string) => ({
      account: A,
      region: "global",
      collector: "iam" as const,
      api,
      id,
    });
    const created = new Date("2026-10-20T08:10:00Z");
    const userRecord = composedOf(
      at("iam:GetUser", "bench-user"),
      {
        kind: "iam.user",
        user: {
          UserName: "bench-user",
          UserId: "AIDAEXAMPLEUSER00001",
          Arn: `arn:aws:iam::${A}:user/bench-user`,
          Path: "/",
          CreateDate: created,
        },
        attached: [{ PolicyName: "AdministratorAccess", PolicyArn: "arn:aws:iam::aws:policy/AdministratorAccess" }],
        inline: [],
        groups: [],
        mfa: [],
        login: null,
      },
      normalise,
      AFTER as never,
      REGION,
    ).record as EvidenceRecord;
    const trust = encodeURIComponent(
      JSON.stringify({
        Version: "2012-10-17",
        Statement: [
          { Effect: "Allow", Principal: { AWS: `arn:aws:iam::${EXTERNAL_ACCOUNT}:root` }, Action: "sts:AssumeRole" },
        ],
      }),
    );
    const roleRecord = composedOf(
      at("iam:GetRole", "bench-role"),
      {
        kind: "iam.role",
        role: {
          RoleName: "bench-role",
          RoleId: "AROAEXAMPLEROLE00001",
          Arn: `arn:aws:iam::${A}:role/bench-role`,
          Path: "/",
          CreateDate: created,
          AssumeRolePolicyDocument: trust,
          MaxSessionDuration: 3600,
          RoleLastUsed: {},
        },
        attached: [],
        inline: [],
      },
      normalise,
      AFTER as never,
      REGION,
    ).record as EvidenceRecord;

    const bucketRecord = composedOf(
      { account: A, region: REGION, collector: "s3", api: "s3:GetBucketPolicy", id: "bench-bucket" },
      {
        kind: "s3.bucket",
        bucket: "bench-bucket",
        pab: null,
        policy_status: { PolicyStatus: { IsPublic: true } },
        policy: JSON.stringify({
          Version: "2012-10-17",
          Statement: [
            { Effect: "Allow", Principal: "*", Action: "s3:GetObject", Resource: "arn:aws:s3:::bench-bucket/*" },
          ],
        }),
        ownership: { OwnershipControls: { Rules: [{ ObjectOwnership: "BucketOwnerEnforced" }] } },
        acl: { Grants: [] },
      },
      normalise,
      AFTER as never,
      REGION,
    ).record as EvidenceRecord;
    const blockRecord = composedOf(
      { account: A, region: "global", collector: "s3", api: "s3:GetAccountPublicAccessBlock", id: A },
      { kind: "s3.account_pab", pab: null },
      normalise,
      AFTER as never,
      REGION,
    ).record as EvidenceRecord;

    it("are written by the tick, read back by readHeld and judged by V-009, V-010 and V-015 alone", async () => {
      const { store, head } = await sealedFullRun();
      await tickWrites(store, cycle(AFTER, [userRecord, roleRecord, bucketRecord, blockRecord]));
      const { ctx, a } = stepOver(store, head);
      await readHeld(ctx, a);
      const c = compositionOf(a);
      expect(c.tick).toMatchObject({ objects: 1, records: 4, gone: 0 });
      const held = c.held?.evidence.filter((r) => r.kind === "iam.user" || r.kind === "iam.role") ?? [];
      expect(held.map((r) => r.eid).sort()).toEqual([roleRecord.eid, userRecord.eid].sort());
      expect(held.every(isChangeRecord)).toBe(true);
      const parsed = parseRuleCtxInput({
        clock: { now: new Date(NOW).toISOString() },
        run: {
          run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN",
          instance_id: "wardensec",
          hub_account: A,
          profile: "log",
          packs: config.policy.rules.packs,
          cloudtrail_source: "auto",
        },
        evidence: [],
        changes: [],
        events: [],
        receipts: [receipt("trail-stream" as never, { account: A, region: REGION })],
        regions_by_account: { [A]: [REGION] },
        clusters: [],
        // The held run read IAM, EKS and the organization too (the shared fixture seals only its ec2 records).
        ...(c.held === undefined
          ? {}
          : {
              held: {
                ...c.held,
                evidence: [...c.held.evidence, orgOrganizationRecord(A), orgAccountRecord(A)],
                receipts: [
                  ...c.held.receipts,
                  receipt("iam", { account: A, region: "global" }),
                  receipt("eks", { account: A, region: REGION }),
                  receipt("orgs", { account: A, region: "global" }),
                  receipt("s3", { account: A, region: REGION }),
                ],
              },
            }),
        policy: { policy: config.policy, allowlists: config.allowlists, hashes: config.hashes },
      });
      const out = runDetection({ ctx: parsed.data, ...(c.tick === undefined ? {} : { tick: { eids: c.tick.eids } }) });
      const filed = out.findings.filter((f) => f.mode === "state");
      const citing = (eid: string) => filed.filter((f) => f.evidence.some((e) => e.ref === eid));
      expect(citing(userRecord.eid).some((f) => f.rule_id === "V-010" && f.facts.code === "ADMIN_MANAGED")).toBe(true);
      expect(
        citing(roleRecord.eid).some((f) => f.rule_id === "V-009" && f.facts.check === "third_party_no_external_id"),
      ).toBe(true);
      expect(citing(bucketRecord.eid).filter((f) => f.rule_id === "V-015" && f.state !== "UNOBSERVED")).not.toEqual([]);
      expect(filed.every((f) => ["V-009", "V-010", "V-015"].includes(f.rule_id))).toBe(true);
    });
  });
});
