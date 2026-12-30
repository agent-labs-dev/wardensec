import { once } from "node:events";
import { type AddressInfo, connect, createServer } from "node:net";
import { describe, expect, it, vi } from "vitest";
import { type FoldState, fold } from "../authority/kernel/fold.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { parseEgressConfig } from "../egress/config.js";
import { createEgressProxy } from "../egress/proxy.js";
import { endpoints, REGION, VPCE_GW, VPCE_IF, vpceEni, vpceEnis } from "../install/__fixtures__/value-env.js";
import { egressHosts } from "../install/gate-docs.js";
import { readAppliedChart } from "../install/kube/chart-records.js";
import { attestVpceIps } from "../install/values-sources.js";
import { doorKey } from "../notary/door-address.js";
import { openingBytes } from "../notary/opening.js";
import { ecsWebhookReader } from "../runtime/ecs-boot.js";
import { ECS_WEBHOOK_PREFIX } from "../runtime/ecs-paths.js";
import { silentLog } from "../state/__fixtures__/fakes.js";
import { DAY, keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { adoption, CLUSTER, facts, imagesPolicyRefs, stageAccess, world } from "./__fixtures__/adopt-world.js";
import { ADOPTION_SHA, foldWith } from "./__fixtures__/fold.js";
import { MemoryGateStore } from "./__fixtures__/gate-store.js";
import { driveRelease, egressTarget, narrowRelease } from "./adopt.js";
import { GateResponse, type ReconcileNotice } from "./api.js";
import type { ApplyResult, GatePlan, StackPlanResult } from "./apply/apply.js";
import { CLUSTER_ACCESS } from "./derived/clusters.js";
import { EGRESS, PROXIED_REGIONS } from "./derived/egress.js";
import { FLOWLOGS } from "./derived/flowlogs.js";
import { type Deriver, type GateStack, paramSha256 } from "./effective.js";
import { type AdoptionStepDeps, adoptionStep } from "./health-rollback.js";
import { readJournalDrift } from "./journal.js";
import { type KubePlan, kubePlanSha256 } from "./kube/plan.js";
import { egressConfigPin, type RolloutProof } from "./kube/rollout.js";
import { JOURNAL_PREFIX, journalKey, LEASE_PREFIX, leaseKey, queuedKey, sequenceKey, takeLease } from "./lease.js";
import {
  baseAdminPendingOf,
  type ReconcileDeps,
  type ReconcileJournal,
  RUN_BUDGET_MS,
  readEffective,
  reconcile,
} from "./reconcile.js";
import { gateDecision, refuseRecord } from "./record-refusal.js";

// (6): the bell drives every live stack to the effective state through plan and apply, one run at a time, reports and
// overwrites drift, journals every run, and runs once more for a ring.

const T0 = Date.parse("2027-04-04T00:00:00Z");
const C1 = "c".repeat(64);
const C2 = "d".repeat(64);
const ONLY = { mode: "only", regions: ["eu-west-1", "us-east-1"] };

// A stand-in deriver: the hub's ProxiedRegions from scope.regions (builds the real one).
const REGIONS: Deriver = {
  rows: ["scope.regions"],
  derive: (rows) => {
    const v = rows.get("scope.regions")?.value as { mode: string; regions: string[] };
    return [
      {
        stack: "hub",
        name: "ProxiedRegions",
        value: v.mode === "all" ? "all" : v.regions.join(","),
        rows: ["scope.regions"],
      },
    ];
  },
};

// The other gate rows, read and deriving nothing here, so a record shared by every default can be applied.
const QUIET_REST: Deriver = { rows: ["scope.accounts", "scope.clusters", "sensors.flowlogs"], derive: () => [] };

interface Harness {
  deps: ReconcileDeps;
  store: MemoryGateStore;
  live: Map<GateStack, Record<string, string>>;
  plans: { stack: GateStack; keeper_params: Record<string, string>; signed: Record<string, string> }[];
  applied: string[];
  advance(ms: number): void;
}

function harness(fold: () => Promise<FoldState>, over: Partial<ReconcileDeps> = {}): Harness {
  let t = T0;
  const now = () => t;
  const store = new MemoryGateStore(now);
  const live = new Map<GateStack, Record<string, string>>([["hub", { ProxiedRegions: "all", Other: "x" }]]);
  const plans: Harness["plans"] = [];
  const applied: string[] = [];
  let n = 0;
  const deps: ReconcileDeps = {
    store,
    now,
    fold,
    homeRegion: "eu-west-1",
    stacks: ["hub", "org"],
    live: async (s) => live.get(s) ?? null,
    plan: (r) => {
      plans.push({ stack: r.stack, keeper_params: { ...r.keeper_params }, signed: { ...r.signed } });
      n += 1;
      const plan = { plan_sha256: String(n).padStart(64, "0"), refusals: [] } as unknown as GatePlan;
      return Promise.resolve({ ok: true, plan } satisfies StackPlanResult);
    },
    apply: (sha) => {
      applied.push(sha);
      // The change set lands: the live stack now holds what was planned.
      const p = plans[plans.length - 1];
      if (p !== undefined) live.set(p.stack, { ...live.get(p.stack), ...p.keeper_params });
      return Promise.resolve({
        ok: true,
        plan_sha256: sha,
        executed: true,
        change_set_arn: "arn",
      } satisfies ApplyResult);
    },
    derivers: [REGIONS],
    ...over,
  };
  return { deps, store, live, plans, applied, advance: (ms) => (t += ms) };
}

const journal = (h: Harness, k: number) => h.store.json(journalKey(k)) as ReconcileJournal;
const signedRegions = (by = C1) => foldWith([{ key: "scope.regions", value: ONLY, by }]);

describe("reconcile", () => {
  it("holds hub and member Defend on the first signature's terminal refusal", async () => {
    const account = "111122223333";
    const state = foldWith([], {
      install: { hub_account_id: account, genesis_hash: C1 },
      defend: {
        on: {
          source: "genesis",
          by: null,
          classes: ["identity"],
          scope: { accounts: [account], clusters: [] },
          signed_scope: { accounts: [account], clusters: [] },
          breakglass: [],
          protected: [],
          settings: {},
          settings_by: [],
        },
        off_by: null,
        pending: [],
      },
    } as unknown as Partial<FoldState>);
    const held: string[] = [];
    let members = 0;
    const h = harness(async () => state, {
      onEcs: true,
      stackStatus: async () => "CREATE_COMPLETE",
      holdRefusedParam: (_state, param) => {
        held.push(param.name);
      },
      memberDefend: {
        live: () => {
          members++;
          return Promise.resolve(new Map());
        },
        update: async () => true,
      },
    });
    h.live.set("hub", { ConsoleEnabled: "true", DefendEnabled: "no" });
    const prior = await refuseRecord(h.store, C1, "GATE_PARAM_TRANSITION", false, gateDecision);
    await reconcile(h.deps);
    expect(held).toContain("DefendEnabled");
    expect(members).toBe(0);
    expect(journal(h, 1).records).toContainEqual(prior);
    expect(h.live.get("hub")?.DefendEnabled).toBe("no");
  });

  function stagedWebhook(url: string) {
    const ledger = new Ledger();
    const keeper = keeperId(1);
    const key = newKey(keeper);
    const channels: Json[] = [
      { channel_id: "C-0000000a", role: "alarm", kind: "email", fp: C1 },
      { channel_id: "C-0000000b", role: "notice", kind: "email", fp: C2, keeper_id: keeper },
    ];
    ledger.genesis([key], undefined, { channels });
    const fp = paramSha256(url);
    const files = new Map<string, Uint8Array>();
    for (const [i, value] of [url, "https://unused.example.test/other"].entries()) {
      const stage = ledger.put(
        "secret.stage",
        keeper,
        { secret: "notify_address", value_id: `v_${i}`, fingerprint: paramSha256(value) },
        { key },
      );
      files.set(doorKey(stage.body_sha256), openingBytes({ v: 1, value }));
    }
    ledger.wait(25 * 3_600_000);
    const state = () => fold(ledger.input(), ledger.now());
    const h = harness(() => Promise.resolve(state()), {
      derivers: [EGRESS],
      stacks: ["hub"],
      pushStaged: { get: (k) => Promise.resolve(files.get(k) ?? null), put: () => Promise.resolve(true) },
    });
    h.live.set("hub", { WebhookHosts: "", WorkloadEgressHosts: "" });
    const setChannel = (on: boolean) => {
      const webhook = { channel_id: "C-0000000c", kind: "webhook", role: "report", format: "json", fp };
      ledger.put("witness.channels", keeper, { channels: on ? [...channels, webhook] : channels }, { key });
      ledger.wait(4 * 86_400_000);
      h.advance(4 * 86_400_000);
      expect(state().witness_records.channels?.some((c) => c.fp === fp)).toBe(on);
    };
    const addUnused = (n: number) => {
      for (let i = 0; i < n; i++) {
        ledger.wait(2 * 3_600_000);
        const value = `https://unused.example.test/other/${i}`;
        const p = ledger.put(
          "secret.stage",
          keeper,
          { secret: "notify_address", value_id: `v_late_${i}`, fingerprint: paramSha256(value) },
          { key },
        );
        files.set(doorKey(p.body_sha256), openingBytes({ v: 1, value }));
      }
      ledger.wait(25 * 3_600_000);
    };
    return { h, state, files, setChannel, addUnused };
  }

  it.each(["channel first", "stage still locked", "carried at genesis"] as const)(
    "does not open egress for an address that applied after its webhook (%s)",
    async (order) => {
      const ledger = new Ledger();
      const keeper = keeperId(1);
      const key = newKey(keeper);
      const url = "https://late.example.test/notify";
      const fp = paramSha256(url);
      const base: Json[] = [
        { channel_id: "C-0000000a", role: "alarm", kind: "email", fp: C1 },
        { channel_id: "C-0000000b", role: "notice", kind: "email", keeper_id: keeper, fp: C2 },
      ];
      const channels = [...base, { channel_id: "C-0000000c", role: "report", kind: "webhook", fp }];
      const carried = order === "carried at genesis";
      ledger.genesis(
        [key],
        undefined,
        carried ? { channels, egress: { hosts: ["original.example.test"] } } : { channels: base },
      );
      const stageAddress = () =>
        ledger.put("secret.stage", keeper, { secret: "notify_address", value_id: "v_late", fingerprint: fp }, { key });
      const early = order === "stage still locked" ? stageAddress() : null;
      const proposal = carried ? null : ledger.put("witness.channels", keeper, { channels }, { key, refused: true });
      ledger.wait(2 * DAY);
      const stage = early ?? stageAddress();
      ledger.wait(2 * DAY);
      const state = fold(ledger.input(), ledger.now());
      if (proposal)
        expect(state.refused).toContainEqual(
          expect.objectContaining({ body_sha256: proposal.body_sha256, reason: "bad_body" }),
        );
      expect(state.secret_records.stages).toContainEqual(expect.objectContaining({ by: stage.body_sha256 }));
      const get = (k: string) =>
        Promise.resolve(k === doorKey(stage.body_sha256) ? openingBytes({ v: 1, value: url }) : null);
      const h = harness(() => Promise.resolve(state), {
        derivers: [EGRESS],
        stacks: ["hub"],
        pushStaged: { get, put: () => Promise.resolve(true) },
      });
      const expected = { WebhookHosts: carried ? "original.example.test" : "", WorkloadEgressHosts: "" };
      h.live.set("hub", { ...expected });
      await reconcile(h.deps);
      expect(h.plans).toEqual([]);
      expect(h.live.get("hub")).toEqual(expected);
      const effective = await readEffective(h.deps, state, T0);
      expect(effective.params.find((p) => p.name === "WebhookHosts")?.value).toBe(expected.WebhookHosts);
    },
  );

  it("admits only the proved host of an effective webhook and drops it on removal", async () => {
    const url = "https://Send.Example.test/delivery";
    const { h, setChannel, addUnused, state } = stagedWebhook(url);
    await reconcile(h.deps);
    expect(h.plans).toEqual([]);
    setChannel(true);
    await reconcile(h.deps);
    expect(h.live.get("hub")).toMatchObject({ WebhookHosts: "send.example.test", WorkloadEgressHosts: "" });
    const hosts = egressHosts({
      region: h.deps.homeRegion,
      hosting: "eks",
      proxiedRegions: [],
      endpointServices: [],
      workloadHosts: [],
      webhookHosts: h.live.get("hub")?.WebhookHosts?.split(","),
      console: false,
      s3ControlAccounts: [],
    });
    expect(hosts).toContain("send.example.test");
    expect(hosts).not.toContain("unused.example.test");
    expect(JSON.stringify(journal(h, 2))).not.toContain(url);
    addUnused(63);
    expect(state().secret_records.stages).toHaveLength(65);
    expect((await readEffective(h.deps, state(), T0)).params).toContainEqual(
      expect.objectContaining({ name: "WebhookHosts", value: "send.example.test" }),
    );
    setChannel(false);
    await reconcile(h.deps);
    expect(h.live.get("hub")?.WebhookHosts).toBe("");
  });

  it("publishes only the effective ECS hosts after matching hub readback, including removal", async () => {
    const url = "https://send.example.test/delivery";
    const { h, setChannel, files } = stagedWebhook(url);
    let match = true;
    const deps: ReconcileDeps = {
      ...h.deps,
      onEcs: true,
      ecsEgressHub: async () => (match ? { params: h.live.get("hub") ?? {}, outputs: h.live.get("hub") ?? {} } : null),
    };
    const latest = () => h.store.json(h.store.keys(ECS_WEBHOOK_PREFIX)[0] ?? "");
    await reconcile(deps);
    expect(latest()).toBe("");
    setChannel(true);
    match = false;
    await reconcile(deps);
    expect(latest()).toBe("");
    match = true;
    await reconcile(deps);
    expect(latest()).toBe("send.example.test");
    const n = h.store.keys(ECS_WEBHOOK_PREFIX).length;
    await reconcile(deps);
    expect(h.store.keys(ECS_WEBHOOK_PREFIX)).toHaveLength(n);
    setChannel(false);
    await reconcile(deps);
    expect(latest()).toBe("");
    setChannel(true);
    await reconcile(deps);
    expect(latest()).toBe("send.example.test");
    files.clear();
    await reconcile(deps);
    expect(latest()).toBe("");
  });

  /** A hub whose ledger rows name the release before, and whose live stack runs the one a signed update brought. */
  function movedHub(over: Partial<ReconcileDeps> = {}) {
    const rows = (release: string) =>
      Object.entries({ FlowLogBucket: "flow-logs", Release: release }).map(([name, shown]) => ({
        stack: "hub" as const,
        name,
        shown,
        value_sha256: paramSha256(shown),
        by: null,
        until_ms: null,
      }));
    const state = foldWith([{ key: "sensors.flowlogs", value: { on: true }, by: C1 }]);
    const folded = { ...state, install_records: { ...state.install_records, params: rows("v1") } };
    const regions = "eu-west-1,us-east-1";
    const h = harness(() => Promise.resolve(folded), {
      onEcs: true,
      stacks: ["hub"],
      derivers: [
        FLOWLOGS,
        { rows: ["scope.regions"], derive: () => [{ stack: "hub", name: "ProxiedRegions", value: regions, rows: [] }] },
      ],
      plan: async () => ({ ok: false, refusals: [{ code: "GATE_EXECUTE_PENDING", detail: "waits" }] }),
      ecsEgressHub: () => {
        const params = h.live.get("hub") ?? {};
        return Promise.resolve({ params, outputs: { ...params, FlowLogsEnabled: "on" } });
      },
      ...over,
    });
    h.live.set("hub", { FlowLogBucket: "flow-logs", FlowLogsSensor: "on", ProxiedRegions: regions, Release: "v2" });
    return { h, rows, projection: () => h.store.keys(ECS_WEBHOOK_PREFIX).length };
  }

  it("opens the ECS proxy's destinations when the hub holds what a signed release update brought", async () => {
    const { h, rows, projection } = movedHub({
      signedBaseline: async () => ({ params: rows("v2"), settling: null }),
    });
    await reconcile(h.deps);
    expect(journal(h, 1)).toMatchObject({ drift: [], plans: [] });
    expect(projection()).toBe(1);

    h.live.set("hub", { ...h.live.get("hub"), Release: "v1" });
    await reconcile(h.deps);
    expect(journal(h, 2)).toMatchObject({ drift: ["hub.Release"], plans: [{ stack: "hub" }] });
  });

  it("takes either value of an update that is not confirmed, and no third one", async () => {
    const { h, rows } = movedHub({
      signedBaseline: async () => ({ params: rows("v1"), settling: { Release: "v2" } }),
    });
    for (const [i, release] of ["v1", "v2", "v3"].entries()) {
      h.live.set("hub", { ...h.live.get("hub"), Release: release });
      await reconcile(h.deps);
      expect(journal(h, i + 1).drift).toEqual(release === "v3" ? ["hub.Release"] : []);
    }
  });

  it("judges nothing on a stack whose signed release update cannot be read", async () => {
    const { h, projection } = movedHub({ signedBaseline: () => Promise.reject(new Error("not read")) });
    await reconcile(h.deps);
    expect(journal(h, 1)).toMatchObject({ drift: [], plans: [] });
    expect(journal(h, 1).refusals).toContainEqual(expect.objectContaining({ code: "GATE_PARAM_NOT_READ" }));
    expect(projection()).toBe(0);
  });

  it("refreshes and revokes Athena on a running ECS proxy without a webhook or a new deployment", async () => {
    let on = false;
    const bucket = "flow-logs";
    const flowState = () => {
      const state = foldWith([{ key: "sensors.flowlogs", value: { on }, by: C1 }]);
      return {
        ...state,
        install_records: {
          ...state.install_records,
          params: [
            {
              stack: "hub" as const,
              name: "FlowLogBucket",
              shown: bucket,
              value_sha256: paramSha256(bucket),
              by: C2,
              until_ms: null,
            },
          ],
        },
      };
    };
    const h = harness(() => Promise.resolve(flowState()), {
      onEcs: true,
      stacks: ["hub"],
      derivers: [EGRESS, PROXIED_REGIONS, FLOWLOGS],
      enabledRegions: async () => ["eu-west-1", "us-east-1"],
    });
    h.live.set("hub", {
      FlowLogBucket: bucket,
      FlowLogsSensor: "off",
      WebhookHosts: "",
      WorkloadEgressHosts: "",
      ProxiedRegions: "eu-west-1,us-east-1",
    });
    const allowed = ecsWebhookReader(
      {
        async listObjects(_bucket, opts) {
          const keys = await h.store.list(opts?.prefix ?? "", opts?.maxKeys ?? 1);
          return {
            entries: keys.map(({ key }) => ({
              key,
              lastModified: new Date(T0),
              etag: "v1",
              size: 1,
              storageClass: "STANDARD",
            })),
            truncated: false,
            nextContinuationToken: null,
            date: null,
          };
        },
        async getObject(_bucket, key) {
          const bytes = await h.store.get(key);
          if (!bytes) throw new Error("missing projection");
          return {
            body: Buffer.from(bytes),
            versionId: null,
            etag: null,
            lastModified: null,
            storageClass: "STANDARD",
            contentType: null,
            checksumSha256: null,
            objectLockMode: null,
            objectLockRetainUntil: null,
            date: null,
          };
        },
      },
      "release-bucket",
      h.deps.homeRegion,
    );
    const ring = (over: Record<string, string> = {}) =>
      reconcile({
        ...h.deps,
        ecsEgressHub: () => {
          const params = h.live.get("hub") ?? {};
          return Promise.resolve({
            params,
            outputs: { ...params, FlowLogsEnabled: params.FlowLogsSensor ?? "off", ...over },
          });
        },
      });
    const host = "athena.us-east-1.amazonaws.com";
    const initial = '{"v":1,"hosts":[{"host":"iam.amazonaws.com","class":"global_api"}]}';
    await withProxy(
      initial,
      async (reply) => {
        await ring();
        expect(await reply(host)).toContain("403");
        on = true;
        await ring();
        expect(await reply(host)).toContain("200");
        expect(await reply("athena.eu-west-1.amazonaws.com")).toContain("200");
        expect(await reply("athena.us-west-1.amazonaws.com")).toContain("403");
        const count = h.store.keys(ECS_WEBHOOK_PREFIX).length;
        await ring();
        expect(h.store.keys(ECS_WEBHOOK_PREFIX)).toHaveLength(count);
        await ring({ ProxiedRegions: "eu-west-1,us-east-1,us-west-1" });
        expect(await reply(host)).toContain("403");
        await ring({ FlowLogsEnabled: "off" });
        expect(await reply(host)).toContain("403");
        await ring();
        expect(await reply(host)).toContain("200");
        on = false;
        await ring();
        expect(await reply(host)).toContain("403");
        const publish = (seq: number, athena: string) =>
          h.store.putIfAbsent(
            sequenceKey(ECS_WEBHOOK_PREFIX, seq),
            Buffer.from(JSON.stringify({ v: 1, webhooks: "send.example.test", athena })),
          );
        await publish(20, "eu-west-1,us-east-1");
        expect(await reply("send.example.test")).toContain("200");
        expect(await reply(host)).toContain("200");
        await publish(21, "eu-west-1,us-east-1.invalid");
        expect(await reply(host)).toContain("403");
        expect(await reply("send.example.test")).toContain("403");
      },
      allowed,
    );
    expect(h.plans.every((p) => p.stack === "hub")).toBe(true);
  });

  const proxyReply = (document: string) => withProxy(document, (reply) => reply("send.example.test"));

  async function withProxy<T>(
    document: string,
    run: (reply: (host: string) => Promise<string>) => Promise<T>,
    webhookAllowed?: (host: string) => Promise<boolean>,
  ) {
    const read = parseEgressConfig(document);
    if (!read.ok) throw new Error(read.reason);
    const upstream = createServer((s) => s.resume());
    upstream.listen(0, "127.0.0.1");
    await once(upstream, "listening");
    const proxy = createEgressProxy({
      config: read.config,
      ...(webhookAllowed && { webhookAllowed }),
      log: silentLog,
      resolve: () => Promise.resolve(["93.184.216.34"]),
      dial: () => connect((upstream.address() as AddressInfo).port, "127.0.0.1"),
    });
    proxy.server.listen(0, "127.0.0.1");
    await once(proxy.server, "listening");
    try {
      return await run(async (host) => {
        const socket = connect((proxy.server.address() as AddressInfo).port, "127.0.0.1");
        try {
          socket.write(`CONNECT ${host}:443 HTTP/1.1\r\nHost: ${host}:443\r\n\r\n`);
          const [reply] = await once(socket, "data");
          return String(reply);
        } finally {
          socket.destroy();
        }
      });
    } finally {
      await proxy.close(0);
      upstream.close();
    }
  }

  const endpoint = "vpce-0123456789abcdef3";
  const modelIp = "10.0.1.45";

  async function settledProxy(h: Harness, scenario: "normal" | "other deployment" | "proxy image" = "normal") {
    const w = await world();
    const release = w.releases.old;
    const sha = release.sha;
    const nic = "eni-0eeeeeeeeeeeeeee3";
    const pins = () => {
      const signed = h.live.get("hub")?.SignedModelEndpointId === endpoint;
      const rows = signed
        ? [
            ...endpoints,
            {
              VpcEndpointId: endpoint,
              VpcEndpointType: "Interface",
              ServiceName: `com.amazonaws.${REGION}.bedrock-runtime`,
              NetworkInterfaceIds: [nic],
            },
          ]
        : endpoints;
      const result = attestVpceIps(
        REGION,
        signed ? [VPCE_IF, VPCE_GW, endpoint] : [VPCE_IF, VPCE_GW],
        rows,
        new Map([...vpceEnis, [nic, vpceEni(nic, modelIp, { Description: `VPC Endpoint Interface ${endpoint}` })]]),
      );
      if (!result.ok) throw new Error(result.notRead);
      return result.value;
    };
    w.env = (env) => {
      const live = h.live.get("hub");
      if (live?.FlowLogBucket !== undefined) {
        env.params = [
          ...(env.params ?? []),
          {
            stack: "hub",
            name: "FlowLogBucket",
            class: "keeper",
            value_sha256: paramSha256(live.FlowLogBucket),
            shown: live.FlowLogBucket,
          },
        ];
      }
      env.outputs.hub = {
        ...env.outputs.hub,
        WebhookHosts: live?.WebhookHosts ?? "",
        ...(live?.ProxiedRegions !== undefined && { ProxiedRegions: live.ProxiedRegions }),
        FlowLogsEnabled: live?.FlowLogBucket && live.FlowLogsSensor === "on" ? "on" : "off",
      };
      env.estate["network.vpceIps"] = { ok: true, value: pins().ips };
      env.estate["network.endpointServices"] = { ok: true, value: pins().services };
    };
    await stageAccess(w, sha, "setup");
    const first = await driveRelease(w.deps, sha, "setup");
    if (!first.ok) throw new Error(first.detail);
    expect((await narrowRelease(w.deps, first.kube_plan_sha256)).ok).toBe(true);
    const images = imagesPolicyRefs(w);
    const census = async () => {
      const response = JSON.parse(await w.deps.head.invoke(JSON.stringify({ op: "rollout", release_sha256: sha })));
      if (!response.ok) throw new Error("Unverified rollout");
      return response.proof as RolloutProof;
    };
    const document = async () => {
      const proof = await census();
      expect(proof.egress).toBe("settled");
      expect(proof.egressConfigSha16).toMatch(/^[a-f0-9]{16}$/);
      const config = w.cluster.live.get(`ConfigMap/wardensec/wardensec-egress-config-${proof.egressConfigSha16}`);
      expect(config?.immutable).toBe(true);
      if (!config) throw new Error("No egress map");
      return (config.data as Record<string, string>)["egress.json"] ?? "";
    };
    const step: AdoptionStepDeps = {
      ...w.deps,
      head: {
        ...w.deps.head,
        async invoke(payload) {
          const raw = await w.deps.head.invoke(payload);
          if ((scenario !== "other deployment" && scenario !== "proxy image") || JSON.parse(payload).op !== "dryrun")
            return raw;
          const answer = JSON.parse(raw) as { plan: KubePlan };
          const name = scenario === "proxy image" ? "wardensec-egress" : "wardensec-console";
          const row = answer.plan.objects.find((o) => o.kind === "Deployment" && o.name === name);
          if (!row) throw new Error("Missing deployment");
          row.action = "modify";
          row.changed_paths.push('spec.template.spec.containers[name="container"].image');
          return JSON.stringify({ ...answer, kube_plan_sha256: kubePlanSha256(answer.plan) });
        },
      },
      vouched: (s) => s === sha,
      deliverable: (s) => (s === sha ? { ok: true } : { ok: false, unread: true }),
      facts: () => facts(release),
      hasDigestEvidence: () => true,
      running: () => Promise.reject(new Error("Unexpected adoption")),
      indexMinimum: () => 0,
      tellOwner: () => Promise.resolve(false),
      health: async () => {
        const proof = await census();
        return proof.egress === "settled" && !proof.mismatch && proof.scheduled
          ? { kind: "proven", egressConfigSha16: proof.egressConfigSha16 }
          : "failed";
      },
      egressConfig: async (hosts) => {
        if (h.live.get("hub")?.WebhookHosts !== hosts) return null;
        const r = await w.deps.render(sha, "setup");
        if (!r.ok) return null;
        const deployment = r.render.objects.find(
          (o) => o.kind === "Deployment" && (o.metadata as { name: string }).name === "wardensec-egress",
        );
        if (!deployment) return null;
        const pin = egressConfigPin((deployment.spec as { template: { spec: unknown } }).template.spec);
        const applied = await readAppliedChart(async (key) => {
          const bytes = await w.bucket.get(key);
          if (!bytes) throw new Error("missing applied render");
          return bytes;
        }, CLUSTER);
        return pin ? egressTarget(applied, sha, pin, pins().ips) : null;
      },
    };
    const ring = () =>
      reconcile({
        ...h.deps,
        adopt: (input) => adoptionStep(step, { ...input, adoptions: [adoption(release, 0, null)] }),
      });
    const initial = await document();
    expect(await proxyReply(initial)).toContain("403");
    await ring();
    expect(journal(h, 1).adoption).toMatchObject({ release_sha256: sha, phase: "settled", record_sha256: null });
    return { w, images, initial, document, ring };
  }

  it("refreshes Athena on a settled EKS install without any webhook", async () => {
    let flow = false;
    const h = harness(() => Promise.resolve(foldWith([{ key: "sensors.flowlogs", value: { on: flow }, by: C1 }])), {
      stacks: ["hub"],
      derivers: [EGRESS, FLOWLOGS],
    });
    h.live.set("hub", { WebhookHosts: "", WorkloadEgressHosts: "", FlowLogsSensor: "off", FlowLogBucket: "" });
    const { w, initial, ring, document } = await settledProxy(h);
    const consoleBefore = structuredClone(w.cluster.live.get("Deployment/wardensec/wardensec-console"));
    h.live.set("hub", { ...h.live.get("hub"), FlowLogBucket: "flow-logs" });
    const query = `athena.${REGION}.amazonaws.com`;
    expect(initial).not.toContain(query);
    flow = true;
    await ring();
    expect(journal(h, 2).plans).toContainEqual(
      expect.objectContaining({ stack: "chart", executed: true, refusals: [] }),
    );
    expect(await document()).toContain(query);
    const extra = "athena.ap-south-1.amazonaws.com";
    expect(await document()).not.toContain(extra);
    h.live.set("hub", { ...h.live.get("hub"), ProxiedRegions: `ap-south-1,${REGION},us-east-1` });
    await ring();
    expect(await document()).toContain(extra);
    expect(w.cluster.live.get("Deployment/wardensec/wardensec-console")).toEqual(consoleBefore);
    h.live.set("hub", { ...h.live.get("hub"), ProxiedRegions: `${REGION},us-east-1` });
    flow = false;
    await ring();
    expect(await document()).toEqual(initial);
  });

  it.each(["signed endpoint", "foreign peer", "changed port"] as const)(
    "limits a settled EKS policy refresh to the verified endpoint peers (%s)",
    async (scenario) => {
      const { h, setChannel } = stagedWebhook("https://send.example.test/delivery");
      const { w, initial, images, document, ring } = await settledProxy(h);
      const rules = (name: string) => {
        const policy = w.cluster.live.get(`NetworkPolicy/wardensec/wardensec-${name}`);
        if (!policy) throw new Error("missing network policy");
        return (policy.spec as { egress: { to: { ipBlock: { cidr: string } }[]; ports: { port: number }[] }[] }).egress;
      };
      const names = ["scanner", "lane", "preview", "console"];
      const before = names.map((name) => structuredClone(rules(name)));
      const scanner = rules("scanner");
      if (scenario === "foreign peer") scanner[3]?.to.push({ ipBlock: { cidr: "10.0.1.99/32" } });
      if (scenario === "changed port") scanner[1]?.ports.push({ port: 443 });
      h.live.set("hub", { ...h.live.get("hub"), SignedModelEndpointId: endpoint });
      w.invokes.length = 0;
      await ring();
      const applied = scenario === "signed endpoint";
      expect(journal(h, 2).plans).toContainEqual(
        expect.objectContaining({
          stack: "chart",
          executed: applied,
          refusals: applied ? [] : ["GATE_KUBE_DRIFT"],
        }),
      );
      if (!applied) {
        expect(w.invokes.map((v) => JSON.parse(v).op)).not.toContain("apply");
        return;
      }
      for (const name of names) expect(JSON.stringify(rules(name))).toContain(`${modelIp}/32`);
      expect(await document()).toEqual(initial);
      setChannel(true);
      await ring();
      expect(journal(h, 3).plans).toContainEqual(
        expect.objectContaining({ stack: "chart", executed: true, refusals: [] }),
      );
      expect(await proxyReply(await document())).toContain("200");
      h.live.set("hub", { ...h.live.get("hub"), SignedModelEndpointId: "" });
      setChannel(false);
      await ring();
      expect(journal(h, 4).plans).toContainEqual(
        expect.objectContaining({ stack: "chart", executed: true, refusals: [] }),
      );
      expect(names.map(rules)).toEqual(before);
      expect(await document()).toEqual(initial);
      expect(imagesPolicyRefs(w)).toEqual(images);
    },
  );

  it.each(["normal", "other deployment", "proxy image"] as const)(
    "reconciles a webhook on an unchanged settled EKS release (%s)",
    async (scenario) => {
      const { h, setChannel } = stagedWebhook("https://send.example.test/delivery");
      const { w, images, initial, document, ring } = await settledProxy(h, scenario);
      setChannel(true);
      w.invokes.length = 0;
      const result = await ring();
      const invoked = () => w.invokes.map((v) => JSON.parse(v).op);
      if (scenario !== "normal") {
        expect(invoked()).toContain("dryrun");
        expect(invoked()).not.toContain("apply");
        expect(journal(h, 2).plans).toContainEqual(
          expect.objectContaining({ stack: "chart", executed: false, refusals: ["GATE_KUBE_DRIFT"] }),
        );
        return;
      }
      expect(h.live.get("hub")?.WebhookHosts).toBe("send.example.test");
      expect(invoked(), JSON.stringify(result)).toContain("apply");
      expect(
        w.invokes
          .map((v) => JSON.parse(v))
          .filter((v) => v.op === "apply")
          .map((v) => v.phase),
      ).toEqual(["union", "narrow"]);
      expect(journal(h, 2).plans).toContainEqual(
        expect.objectContaining({ stack: "chart", executed: true, refusals: [] }),
      );
      expect(await proxyReply(await document())).toContain("200");
      expect(imagesPolicyRefs(w)).toEqual(images);
      h.advance(60_000);
      w.invokes.length = 0;
      await ring();
      expect(invoked()).toEqual(["rollout"]);

      // The Deployment moved before the last old pod exited. Both dry runs see unchanged pins.
      const invoke = w.deps.head.invoke;
      vi.spyOn(w.deps.head, "invoke").mockImplementationOnce(async (payload) => {
        const observed = JSON.parse(await invoke(payload));
        expect(observed.op).toBe("rollout");
        observed.proof.egressConfigSha16 = "a".repeat(16);
        return JSON.stringify(observed);
      });
      w.invokes.length = 0;
      await ring();
      expect(journal(h, 4).plans).toContainEqual(
        expect.objectContaining({ stack: "chart", executed: true, refusals: [] }),
      );
      expect(invoked().filter((op) => op === "dryrun")).toHaveLength(2);
      setChannel(false);
      await ring();
      expect(h.live.get("hub")?.WebhookHosts).toBe("");
      const removed = await document();
      expect(removed).toBe(initial);
      expect(await proxyReply(removed)).toContain("403");
      expect(imagesPolicyRefs(w)).toEqual(images);
    },
  );

  it.each([
    "unread",
    "mismatch",
    "http://send.example.test/path",
    "https://127.0.0.1/path",
    "https://[::1]/path",
    "https://bad_host.example.test/path",
    "https://send.example.test:8443/path",
  ])("holds an effective webhook without a safe proved opening (%s)", async (fault) => {
    const { h, state, files, setChannel } = stagedWebhook(
      fault.includes("://") ? fault : "https://send.example.test/path",
    );
    setChannel(true);
    if (fault === "unread") files.clear();
    if (fault === "mismatch")
      for (const k of files.keys()) files.set(k, openingBytes({ v: 1, value: "https://other.example.test/path" }));
    const eff = await readEffective(h.deps, state(), T0);
    expect(eff.params.some((p) => p.name === "WebhookHosts")).toBe(false);
    expect(eff.refused).toMatchObject([{ code: fault === "unread" ? "GATE_PARAM_NOT_READ" : "GATE_STAGE_UNPROVED" }]);
  });
  it.each(["settled", "delivered"] as const)(
    "persists prior %s adoption as time-bound history through a degraded or inconclusive run",
    async (phase) => {
      let down = false;
      let at = 1;
      const adoption = {
        record_sha256: C1,
        release_sha256: "a".repeat(64),
        previous_sha256: null,
        rolled_back_from: null,
        kube_plan_sha256: null,
        phase,
        since_ms: 1,
        code: null,
      };
      const h = harness(
        () => (down ? Promise.reject(new Error("ledger unavailable")) : Promise.resolve(signedRegions())),
        {
          adopt: () => Promise.resolve({ adoption, plans: [], record: null, ...(at === 1 ? { verified: true } : {}) }),
        },
      );
      await reconcile(h.deps);
      expect(journal(h, 1).adoption).toEqual(adoption);
      at++;
      down = true;
      await reconcile(h.deps);
      const check = (seq: number) => {
        const persisted = journal(h, seq);
        expect(persisted.adoption).toBeUndefined();
        expect(persisted.last_verified_adoption).toEqual({ at_ms: journal(h, 1).at_ms, adoption });
        expect(persisted.records.every(({ outcome }) => outcome !== "applied")).toBe(true);
      };
      check(2);
      down = false;
      await reconcile(h.deps);
      check(3);
    },
  );

  it("drives a signed change and releases the lease without claiming unverified application", async () => {
    const h = harness(async () => signedRegions());
    const answer = await reconcile(h.deps);
    expect(GateResponse.parse(answer)).toEqual({ ok: true, op: "reconcile", seq: 1, notices: [] });
    expect(h.plans).toEqual([
      {
        stack: "hub",
        keeper_params: { ProxiedRegions: "eu-west-1,us-east-1" },
        signed: { ProxiedRegions: paramSha256("eu-west-1,us-east-1") },
      },
    ]);
    expect(h.applied).toEqual([`${"0".repeat(63)}1`]);
    const j = journal(h, 1);
    expect(j).toMatchObject({ v: 1, seq: 1, outcome: "ran", drift: [], refusals: [] });
    expect(j.records).not.toContainEqual({ record_sha256: C1, outcome: "applied" });
    expect(j.plans).toEqual([{ stack: "hub", plan_sha256: h.applied[0], executed: true, refusals: [] }]);
    expect(j.written).toEqual({ hub: { ProxiedRegions: paramSha256("eu-west-1,us-east-1") } });
    // The journal released the lease: the next caller holds run 2.
    expect(await takeLease(h.store, h.deps.now)).toEqual({ held: true, k: 2 });
  });

  it("plans nothing when every live value is already the effective one", async () => {
    const h = harness(async () => foldWith(), { derivers: [REGIONS, QUIET_REST] });
    await reconcile(h.deps);
    expect(h.plans).toEqual([]);
    // Matching values alone do not prove application of a release.
    expect(journal(h, 1).records).not.toContainEqual({ record_sha256: ADOPTION_SHA, outcome: "applied" });
  });

  it("records a refusal with the install service's word, applies nothing, and keeps the last baseline", async () => {
    const h = harness(async () => signedRegions(), {
      plan: async () => ({ ok: false, refusals: [{ code: "GATE_PARAM_UNSIGNED", detail: "x" }] }),
    });
    await reconcile(h.deps);
    const j = journal(h, 1);
    expect(j.records).toContainEqual({
      record_sha256: C1,
      authority: "gate",
      outcome: "refused",
      refusal: "GATE_PARAM_UNSIGNED",
    });
    expect(j.plans).toEqual([{ stack: "hub", plan_sha256: null, executed: false, refusals: ["GATE_PARAM_UNSIGNED"] }]);
    expect(j.written).toEqual({});
  });

  it("never executes a plan that holds refusals", async () => {
    const h = harness(async () => signedRegions(), {
      plan: async () => ({
        ok: true,
        plan: { plan_sha256: "e".repeat(64), refusals: [{ code: "GATE_NEEDS_ADOPTION", detail: "x" }] } as never,
      }),
    });
    await reconcile(h.deps);
    expect(h.applied).toEqual([]);
    expect(journal(h, 1).records).toContainEqual({
      record_sha256: C1,
      authority: "gate",
      outcome: "refused",
      refusal: "GATE_NEEDS_ADOPTION",
    });
  });

  it("reports drift naming the parameter, never its value, and overwrites it with the effective state", async () => {
    const h = harness(async () => signedRegions());
    await reconcile(h.deps);
    h.live.set("hub", { ProxiedRegions: "ap-south-1" });
    const answer = await reconcile(h.deps);
    expect(answer).toEqual({
      ok: true,
      op: "reconcile",
      seq: 2,
      notices: [
        {
          code: "GATE_DRIFT",
          detail: "hub.ProxiedRegions was neither the signed value nor the last one applied; reset",
        },
      ],
    });
    expect(JSON.stringify(answer)).not.toContain("ap-south-1");
    expect(JSON.stringify(h.store.json(journalKey(2)))).not.toContain("ap-south-1");
    expect(h.live.get("hub")?.ProxiedRegions).toBe("eu-west-1,us-east-1");
  });

  it("re-applies a lapsed quieting like any other change, and that is not drift", async () => {
    let fold = signedRegions();
    const h = harness(async () => fold, { derivers: [REGIONS, QUIET_REST] });
    await reconcile(h.deps);
    fold = foldWith([{ key: "scope.regions", value: ONLY, by: C2, expires_ms: T0 }]);
    const answer = await reconcile(h.deps);
    expect(answer).toMatchObject({ ok: true, seq: 2, notices: [] });
    expect(h.live.get("hub")?.ProxiedRegions).toBe("all");
    expect(journal(h, 2).records).not.toContainEqual({ record_sha256: ADOPTION_SHA, outcome: "applied" });
  });

  it("queues a ring behind the holder without planning, and the holder runs once more under the next lease", async () => {
    const h = harness(async () => signedRegions());
    let rung: GateResponse | null = null;
    const plan = h.deps.plan;
    const deps: ReconcileDeps = {
      ...h.deps,
      plan: async (r) => {
        rung ??= await reconcile(h.deps);
        return plan(r);
      },
    };
    const answer = await reconcile(deps);
    expect(rung).toEqual({
      ok: true,
      op: "reconcile",
      seq: null,
      notices: [{ code: "GATE_BELL_QUEUED", detail: "run 1 holds the lease; it runs once more for this ring" }],
    });
    expect(h.store.keys(LEASE_PREFIX)).toEqual([leaseKey(2), leaseKey(1)]);
    expect(h.store.keys(JOURNAL_PREFIX)).toEqual([journalKey(2), journalKey(1)]);
    expect(answer).toMatchObject({ ok: true, seq: 2 });
    // Once more, not forever: a ring during the second run is left for the next caller or the schedule.
    expect(h.store.objects.has(queuedKey(1))).toBe(true);
  });

  it("rechecks signed decommission on queued reentry without cancelling the earlier run", async () => {
    const normal = signedRegions();
    const held = {
      ...normal,
      trust: { ...normal.trust, adopted: { release_sha256: ADOPTION_SHA } } as FoldState["trust"],
      install_records: {
        ...normal.install_records,
        decommissions: [
          {
            body_sha256: C2,
            release_sha256: ADOPTION_SHA,
            status: "in_force",
            seq: 1,
            reason: "retire",
            from_ms: T0,
            until_ms: T0 + 60_000,
            effective_at_ms: T0,
          },
        ],
      },
    } as FoldState;
    let state = normal;
    let folds = 0;
    const h = harness(() => {
      folds++;
      return Promise.resolve(state);
    });
    const plan = h.deps.plan;
    let queued: GateResponse | null = null;
    const answer = await reconcile({
      ...h.deps,
      plan: async (r) => {
        // The first run already passed its fold. A queued ring must use the later fold.
        state = held;
        queued = await reconcile(h.deps);
        return plan(r);
      },
    });
    expect(queued).toMatchObject({ ok: true, notices: [{ code: "GATE_BELL_QUEUED" }] });
    expect(folds).toBe(2);
    expect(h.plans).toHaveLength(1);
    expect(h.applied).toHaveLength(1);
    expect(journal(h, 1).outcome).toBe("ran");
    expect(journal(h, 2)).toMatchObject({
      outcome: "degraded",
      plans: [],
      refusals: [{ code: "GATE_DECOMMISSION_IN_FORCE" }],
    });
    expect(answer).toMatchObject({ ok: false, refusals: [{ code: "GATE_DECOMMISSION_IN_FORCE" }] });
  });

  it("does not start a second run without the time for one", async () => {
    const h = harness(async () => signedRegions(), { timeLeftMs: () => 60_000 });
    await h.store.putIfAbsent(queuedKey(1), new Uint8Array());
    await reconcile(h.deps);
    expect(h.store.keys(JOURNAL_PREFIX)).toEqual([journalKey(1)]);
  });

  describe("a deploy window the run left sealed", () => {
    const WAIT = 66_000;
    /** One stack window: sealed by the first run, closed by the next. */
    function sealed(left: number, waits: readonly (number | null | Error)[] = [WAIT, null]) {
      const slept: number[] = [];
      const runs = () => h.store.keys(JOURNAL_PREFIX).length;
      let asked = 0;
      const h = harness(async () => signedRegions(), {
        timeLeftMs: () => left - slept.reduce((a, b) => a + b, 0),
        sealedWait: () => {
          const wait = waits[asked++] ?? null;
          return wait instanceof Error ? Promise.reject(wait) : Promise.resolve(wait);
        },
        sleep: (ms) => {
          // The first run's journal is written before the wait: a crash here loses nothing.
          expect(runs()).toBe(1);
          slept.push(ms);
          return Promise.resolve();
        },
      });
      return { h, slept, runs };
    }

    it("is finished by one more run in the same invocation, after the gap", async () => {
      const { h, slept, runs } = sealed(900_000);
      expect(await reconcile(h.deps)).toMatchObject({ ok: true, seq: 2 });
      expect(slept).toEqual([WAIT]);
      expect(runs()).toBe(2);
    });

    it("waits out the gap even when a ring is already queued", async () => {
      const { h, slept, runs } = sealed(900_000);
      await h.store.putIfAbsent(queuedKey(1), new Uint8Array());
      await reconcile(h.deps);
      expect(slept).toEqual([WAIT]);
      expect(runs()).toBe(2);
    });

    it("is left to the schedule when the gap would eat the next run's time", async () => {
      const { h, slept, runs } = sealed(RUN_BUDGET_MS + WAIT - 1);
      await reconcile(h.deps);
      expect(slept).toEqual([]);
      expect(runs()).toBe(1);
    });

    it("is waited for once, not forever", async () => {
      const { h, slept, runs } = sealed(900_000, [WAIT, WAIT, WAIT]);
      await reconcile(h.deps);
      expect(slept).toEqual([WAIT]);
      expect(runs()).toBe(2);
    });

    it.each([null, new Error("the journal is unread")])("adds no run when none is seen (%s)", async (wait) => {
      const { h, slept, runs } = sealed(900_000, [wait]);
      expect(await reconcile(h.deps)).toMatchObject({ ok: true, seq: 1 });
      expect(slept).toEqual([]);
      expect(runs()).toBe(1);
    });
  });

  it("applies nothing from a degraded fold, journals why, and releases the lease", async () => {
    for (const fold of [
      async () => foldWith([], { degraded: "unreadable" } as never),
      (): Promise<FoldState> => Promise.reject(new Error("unreadable")),
    ]) {
      const h = harness(fold);
      const answer = await reconcile(h.deps);
      expect(GateResponse.parse(answer)).toEqual({
        ok: false,
        op: "reconcile",
        refusals: [
          {
            code: "GATE_FOLD_DEGRADED",
            detail: "the install service could not fold the ledger, so it applied nothing",
          },
        ],
      });
      expect(h.plans).toEqual([]);
      expect(journal(h, 1)).toMatchObject({ outcome: "degraded", records: [] });
    }
  });

  it("says a row no deriver reads could not be applied, and drives no stack that does not exist", async () => {
    const h = harness(async () => signedRegions(), { derivers: [] });
    await reconcile(h.deps);
    expect(journal(h, 1).records).toContainEqual({
      record_sha256: C1,
      authority: "gate",
      outcome: "refused",
      refusal: "GATE_OP_UNAVAILABLE",
    });
    const absent = harness(async () => signedRegions());
    absent.live.clear();
    await reconcile(absent.deps);
    expect(absent.plans).toEqual([]);
    expect(journal(absent, 1).records).not.toContainEqual({ record_sha256: C1, outcome: "applied" });
  });

  it("drives only what the fold marks effective: a change still waiting is not rung into effect", async () => {
    // The notary wrote a record that is not effective yet: the fold's policy does not hold it.
    const h = harness(async () => foldWith());
    await reconcile(h.deps);
    expect(h.plans).toEqual([]);
    expect(h.live.get("hub")?.ProxiedRegions).toBe("all");
  });

  it("keeps an unread stack pending and still journals the run", async () => {
    const h = harness(async () => signedRegions(), {
      live: () => Promise.reject(new Error("DescribeStacks failed")),
    });
    await reconcile(h.deps);
    expect(journal(h, 1).records.some((r) => r.record_sha256 === C1)).toBe(false);
    expect(journal(h, 1).refusals).toContainEqual(expect.objectContaining({ code: "GATE_PARAM_NOT_READ" }));
    expect(h.plans).toEqual([]);
  });

  it("keeps an unanswered plan pending and applies the same signed request after recovery", async () => {
    const h = harness(async () => signedRegions());
    await reconcile({ ...h.deps, plan: () => Promise.reject(new Error("unavailable")) });
    expect(journal(h, 1).records.map((r) => r.record_sha256)).not.toContain(C1);
    expect(journal(h, 1).plans[0]?.refusals).toEqual(["GATE_EXECUTE_PENDING"]);
    await reconcile(h.deps);
    expect(journal(h, 2).records).not.toContainEqual({ record_sha256: C1, outcome: "applied" });
  });
});

// the bell reads the clusters and each member stack instance itself, runs the real cluster deriver, and journals a
// cluster that refuses access entries as a guided step; the run is not failed by it. The member StackSet's driver is
// not this gate's yet, so the cluster record says GATE_OP_UNAVAILABLE rather than claim entries it has not written.
describe("reconcile: reader access entries", () => {
  const HUB_ACCT = "111122223333";
  const OWN = `arn:aws:eks:eu-west-1:${HUB_ACCT}:cluster/home`;
  const LEGACY = "arn:aws:eks:eu-west-1:444455556666:cluster/legacy";
  const ALPHA = "arn:aws:eks:eu-west-1:444455556666:cluster/alpha";
  const withOwn = () =>
    foldWith([{ key: "scope.clusters", value: { mode: "all", clusters: [] }, by: C2 }], {
      genesis: { hub: { cluster_arn: OWN } } as unknown as FoldState["genesis"],
    });

  it("journals the guided step, reads each member instance once, and never claims an entry it did not write", async () => {
    const reads: string[] = [];
    const h = harness(() => Promise.resolve(withOwn()), {
      derivers: [REGIONS, CLUSTER_ACCESS],
      clusters: async () => [
        { arn: OWN, auth_mode: "API" },
        { arn: ALPHA, auth_mode: "API" },
        { arn: LEGACY, auth_mode: "CONFIG_MAP" },
      ],
      memberLive: (account, region) => {
        reads.push(`${account}/${region}`);
        return Promise.resolve({});
      },
    });
    const res = GateResponse.parse(await reconcile(h.deps));
    expect(res.ok).toBe(true);
    expect(reads.sort()).toEqual([`${HUB_ACCT}/eu-west-1`, "444455556666/eu-west-1"]);
    const j = journal(h, 1);
    expect(j.outcome).toBe("ran");
    expect(j.steps).toEqual([{ check: "eks_access_entries", subject: LEGACY, reason: "mode_config_map" }]);
    expect(j.records.find((r) => r.record_sha256 === C2)).toEqual({
      record_sha256: C2,
      authority: "gate",
      outcome: "refused",
      refusal: "GATE_OP_UNAVAILABLE",
    });
    // The bell drives only the hub's stacks: no plan names a member instance.
    expect(h.plans.every((p) => p.stack === "hub" || p.stack === "org")).toBe(true);
  });

  it("keeps the cluster row pending when the cluster list cannot be read, and writes no step", async () => {
    const h = harness(() => Promise.resolve(withOwn()), {
      derivers: [REGIONS, CLUSTER_ACCESS],
      clusters: () => Promise.reject(new Error("denied")),
      memberLive: async () => ({}),
    });
    await reconcile(h.deps);
    const j = journal(h, 1);
    expect(j.steps).toBeUndefined();
    expect(j.records.some((r) => r.record_sha256 === C2)).toBe(false);
    expect(j.refusals).toContainEqual(expect.objectContaining({ code: "GATE_PARAM_NOT_READ" }));
  });
});

// The wardensec-base stack is the AWS administrator's and no gate role changes it, so a signed base value is applied by
// the administrator's own update. Until the live base holds the signed value its record is refused GATE_BASE_ADMIN_ACT,
// never planned and never journalled as applied.
describe("a signed wardensec-base value", () => {
  const R = "e".repeat(64);
  const signedBase = () =>
    foldWith([], {
      install_records: {
        params: [
          {
            stack: "base",
            name: "InstallerPrincipals",
            value_sha256: paramSha256("arn:aws:iam::111122223333:role/Ops"),
            by: R,
            until_ms: null,
            shown: "arn:aws:iam::111122223333:role/Ops",
          },
        ],
        adoptions: [],
        decommissions: [],
      },
    } as unknown as Partial<FoldState>);

  it("is refused GATE_BASE_ADMIN_ACT while the live base differs, and the install service plans nothing for the base", async () => {
    const h = harness(async () => signedBase());
    h.live.set("base", { InstallerPrincipals: "arn:aws:iam::111122223333:role/Admin", InstallerTrust: "role" });
    await reconcile(h.deps);
    const j = journal(h, 1);
    expect(j.records).toContainEqual({
      record_sha256: R,
      authority: "gate",
      outcome: "refused",
      refusal: "GATE_BASE_ADMIN_ACT",
    });
    expect(h.plans.some((p) => p.stack === "base")).toBe(false);
    expect(h.applied).toEqual([]);
  });

  it("records the administrator update without calling it an applier deployment", async () => {
    const h = harness(async () => signedBase());
    h.live.set("base", { InstallerPrincipals: "arn:aws:iam::111122223333:role/Ops", InstallerTrust: "role" });
    await reconcile(h.deps);
    expect(journal(h, 1).records).toContainEqual({ record_sha256: R, outcome: "recorded" });
  });

  // Silencing raises an alarm: a change that waits on the administrator must not wait silently. Each run that still finds the
  // base unapplied says so in one GATE_BASE_ADMIN_ACT notice with the count; the head counts it and an alarm pages on a
  // whole day of it. Once the live base holds the value, the notice is gone.
  it("answers one GATE_BASE_ADMIN_ACT notice with the count while unapplied, and none once applied", async () => {
    const h = harness(async () => signedBase());
    h.live.set("base", { InstallerPrincipals: "arn:aws:iam::111122223333:role/Admin", InstallerTrust: "role" });
    const waiting = await reconcile(h.deps);
    if (!waiting.ok || waiting.op !== "reconcile") throw new Error(JSON.stringify(waiting));
    const notes = waiting.notices.filter((n) => n.code === "GATE_BASE_ADMIN_ACT");
    expect(notes).toHaveLength(1);
    expect(GateResponse.parse(waiting)).toEqual(waiting);
    expect(baseAdminPendingOf(notes[0] as ReconcileNotice)).toBe(1);
    h.live.set("base", { InstallerPrincipals: "arn:aws:iam::111122223333:role/Ops", InstallerTrust: "role" });
    const done = await reconcile(h.deps);
    if (!done.ok || done.op !== "reconcile") throw new Error(JSON.stringify(done));
    expect(done.notices.filter((n) => n.code === "GATE_BASE_ADMIN_ACT")).toEqual([]);
  });

  it("does not count a base it could not read as the administrator's step", async () => {
    const h = harness(async () => signedBase());
    const r = await reconcile(h.deps);
    if (!r.ok || r.op !== "reconcile") throw new Error(JSON.stringify(r));
    expect(r.notices.filter((n) => n.code === "GATE_BASE_ADMIN_ACT")).toEqual([]);
  });

  it("is refused GATE_PARAM_NOT_READ, never applied, when the live base cannot be read", async () => {
    const h = harness(async () => signedBase());
    await reconcile(h.deps);
    expect(journal(h, 1).records).toContainEqual({
      record_sha256: R,
      authority: "gate",
      outcome: "refused",
      refusal: "GATE_PARAM_NOT_READ",
    });
  });
});

// The install service's own value is never someone's change. A sensor nobody signed on an install with no flow-log
// bucket is derived off, while the first signature's snapshot of the hub may hold the template's "on": once the bell has
// set it off, a run whose read of the hub for the effective state failed (so the sensor derives nothing that run) must
// not compare the bell's own "off" with the snapshot and call it a change made outside Warden.
describe("drift on the first day", () => {
  const snapshotOn = () =>
    foldWith([], {
      install_records: {
        params: [
          {
            stack: "hub",
            name: "FlowLogsSensor",
            value_sha256: paramSha256("on"),
            by: null,
            until_ms: null,
            shown: "on",
          },
        ],
        adoptions: [
          { body_sha256: null, lane: "effective", below_floor: false },
          { body_sha256: ADOPTION_SHA, lane: "effective", below_floor: false },
        ],
        decommissions: [],
      },
    } as unknown as Partial<FoldState>);

  // The hub read the effective state takes fails once on the run named; every other read answers.
  function sensorHarness(failOnRun: number | null) {
    let run = 0;
    let readsThisRun = 0;
    const h = harness(
      () => {
        run += 1;
        readsThisRun = 0;
        return Promise.resolve(snapshotOn());
      },
      { derivers: [FLOWLOGS], stacks: ["hub"] },
    );
    h.live.set("hub", { FlowLogsSensor: "on", FlowLogBucket: "" });
    const live = h.deps.live;
    h.deps = {
      ...h.deps,
      live: (s) => {
        if (s === "hub") readsThisRun += 1;
        if (s === "hub" && run === failOnRun && readsThisRun === 1) return Promise.reject(new Error("throttled"));
        return live(s);
      },
    } as ReconcileDeps;
    return h;
  }

  const notices = async (h: Harness) => {
    const r = await reconcile(h.deps);
    if (!r.ok || r.op !== "reconcile") throw new Error(JSON.stringify(r));
    return r.notices.filter((n) => n.code === "GATE_DRIFT");
  };

  it("sets the unsigned sensor off once, and does not call its own value drift when a later read of the hub fails", async () => {
    const h = sensorHarness(2);
    expect(await notices(h)).toEqual([]);
    expect(h.live.get("hub")?.FlowLogsSensor).toBe("off");
    expect(await notices(h)).toEqual([]);
    expect(journal(h, 2).drift).toEqual([]);
    // Nor does it set the snapshot's "on" back over its own value.
    expect(h.live.get("hub")?.FlowLogsSensor).toBe("off");
  });

  it("still reports a change made outside Warden to the sensor it set", async () => {
    const h = sensorHarness(null);
    await notices(h);
    h.live.set("hub", { FlowLogsSensor: "on", FlowLogBucket: "" });
    expect((await notices(h)).map((n) => n.detail)).toEqual([
      "hub.FlowLogsSensor was neither the signed value nor the last one applied; reset",
    ]);
    expect(h.live.get("hub")?.FlowLogsSensor).toBe("off");
  });

  it("still reports a carried value changed outside Warden while the sensor derives nothing", async () => {
    const h = sensorHarness(null);
    await notices(h);
    // A flow-log bucket named later: the unsigned sensor then derives nothing and is carried from the snapshot.
    h.live.set("hub", { FlowLogsSensor: "sideways", FlowLogBucket: "flow-logs" });
    expect((await notices(h)).length).toBe(1);
  });

  // The day-one case: setup builds the hub with the sensor on and the first signature's snapshot reads it on. The
  // sensor's only use is a grant that needs a flow-log bucket, so setting it off on a hub with no bucket changes no
  // resource: CloudFormation finds nothing to change and the change set is not executed, and the hub keeps "on".
  it("does not count a value CloudFormation left unchanged as its own, so the unchanged hub is not drift", async () => {
    const h = sensorHarness(null);
    h.deps = {
      ...h.deps,
      apply: (sha) => Promise.resolve({ ok: true, plan_sha256: sha, executed: false, change_set_arn: "arn" }),
    } as ReconcileDeps;
    expect(await notices(h)).toEqual([]);
    expect(h.live.get("hub")?.FlowLogsSensor).toBe("on");
    expect(journal(h, 1).written).toEqual({ hub: { FlowLogsSensor: paramSha256("on") } });
    expect(await notices(h)).toEqual([]);
    expect(journal(h, 2).drift).toEqual([]);
    // A change made outside Warden after that is still drift.
    h.live.set("hub", { FlowLogsSensor: "sideways", FlowLogBucket: "" });
    expect((await notices(h)).map((n) => n.detail)).toEqual([
      "hub.FlowLogsSensor was neither the signed value nor the last one applied; reset",
    ]);
  });

  it("judges and plans nothing on a hub it could not read for the effective state, on the first run after genesis", async () => {
    const h = sensorHarness(1);
    h.live.set("hub", { FlowLogsSensor: "off", FlowLogBucket: "" });
    expect(await notices(h)).toEqual([]);
    expect(h.plans).toEqual([]);
    expect(journal(h, 1).written).toEqual({});
    expect(journal(h, 1).refusals.map((r) => r.code)).toContain("GATE_PARAM_NOT_READ");
    // The next run reads the hub: the sensor derives off, which the hub already holds.
    expect(await notices(h)).toEqual([]);
    expect(h.plans).toEqual([]);
    expect(journal(h, 2).written).toEqual({ hub: { FlowLogsSensor: paramSha256("off") } });
  });

  it("sets no snapshot value back on an unread hub while another carried value differs, and reports that one once read", async () => {
    let run = 0;
    const fold = () => {
      const s = snapshotOn();
      const params = [
        ...s.install_records.params,
        { stack: "hub", name: "Other", value_sha256: paramSha256("x"), by: null, until_ms: null, shown: "x" },
      ];
      return { ...s, install_records: { ...s.install_records, params } } as unknown as FoldState;
    };
    const h = harness(
      () => {
        run += 1;
        return Promise.resolve(fold());
      },
      { derivers: [FLOWLOGS], stacks: ["hub"] },
    );
    let first = true;
    const live = h.deps.live;
    h.deps = {
      ...h.deps,
      live: (s) => {
        if (s === "hub" && run === 1 && first) {
          first = false;
          return Promise.reject(new Error("throttled"));
        }
        return live(s);
      },
    } as ReconcileDeps;
    h.live.set("hub", { FlowLogsSensor: "off", FlowLogBucket: "", Other: "y" });
    expect(await notices(h)).toEqual([]);
    expect(h.plans).toEqual([]);
    expect((await notices(h)).map((n) => n.detail)).toEqual([
      "hub.Other was neither the signed value nor the last one applied; reset",
    ]);
    expect(h.plans.map((p) => p.keeper_params)).toEqual([{ FlowLogsSensor: "off" }]);
  });

  // The snapshot as the first signature carried it: the sensor on, and one keeper value.
  const SNAPSHOT = { FlowLogsSensor: "on", Other: "x" } as const;
  const withOther = () => {
    const s = snapshotOn();
    const params = [
      ...s.install_records.params,
      { stack: "hub", name: "Other", value_sha256: paramSha256(SNAPSHOT.Other), by: null, until_ms: null, shown: "x" },
    ];
    return { ...s, install_records: { ...s.install_records, params } } as unknown as FoldState;
  };

  // An approver signed Other from "x" to "z". On a hub that still holds "x", the applier may not have got to it yet.
  const OTHER_DRIFT = ["hub.Other was neither the signed value nor the last one applied; reset"];
  it.each([
    ["still waits for the applier", "x", async () => true, []],
    ["was applied, and somebody set the earlier value back", "x", async () => false, OTHER_DRIFT],
    ["waits, but the hub holds a value nobody signed", "y", async () => true, OTHER_DRIFT],
    ["has evidence that could not be read", "x", () => Promise.reject(new Error("throttled")), OTHER_DRIFT],
    ["is on a hub whose reader is not wired", "x", undefined, OTHER_DRIFT],
  ])("judges a signed change that %s", async (_name, live, waiting, told) => {
    const s = snapshotOn();
    const change = {
      stack: "hub",
      name: "Other",
      value_sha256: paramSha256("z"),
      by: C1,
      until_ms: null,
      shown: "z",
    };
    const params = [...s.install_records.params, change];
    const state = { ...s, install_records: { ...s.install_records, params } } as unknown as FoldState;
    const h = harness(() => Promise.resolve(state), {
      derivers: [FLOWLOGS],
      stacks: ["hub"],
      parameterStartingHash: (_state, stack, name, sha) =>
        `${sha}:${stack}.${name}` === `${C1}:hub.Other` ? paramSha256("x") : undefined,
      ...(waiting === undefined ? {} : { parameterWaiting: waiting }),
    });
    h.live.set("hub", { FlowLogsSensor: "off", FlowLogBucket: "", Other: live });
    expect((await notices(h)).map((n) => n.detail)).toEqual(told);
    // The words change, never the work: every run still plans the signed value.
    expect(h.plans).toHaveLength(1);
  });

  // A hub whose plans carry what the real plan carries: every snapshot value a run does not derive, at the snapshot's
  // clear form, under the values the run derives.
  function carryingHarness() {
    const h = harness(() => Promise.resolve(withOther()), { derivers: [FLOWLOGS], stacks: ["hub"] });
    h.deps = {
      ...h.deps,
      apply: (sha) => {
        const p = h.plans[h.plans.length - 1];
        if (p !== undefined) h.live.set(p.stack, { ...h.live.get(p.stack), ...SNAPSHOT, ...p.keeper_params });
        return Promise.resolve({ ok: true, plan_sha256: sha, executed: true, change_set_arn: "arn" });
      },
    } as ReconcileDeps;
    h.live.set("hub", { FlowLogsSensor: "on", FlowLogBucket: "", Other: "x" });
    return h;
  }

  const hub = (h: Harness) => h.live.get("hub") as Record<string, string>;
  // The journal as Settings reads it.
  const journalOf = (h: Harness) => ({
    list: (prefix: string, max: number) => Promise.resolve(h.store.keys(prefix).slice(0, max)),
    get: (key: string) => h.store.get(key),
  });

  it("tells and sets back a sensor withdrawn outside Warden after its own plan carried the snapshot's value over the one it derived", async () => {
    const h = carryingHarness();
    expect(await notices(h)).toEqual([]);
    expect(hub(h).FlowLogsSensor).toBe("off");
    // A flow-log bucket is named, so the unsigned sensor derives nothing, and a keeper value is changed outside Warden:
    // the bell sets that one back, and its plan carries the snapshot's "on" onto the sensor.
    h.live.set("hub", { ...hub(h), FlowLogBucket: "flow-logs", Other: "y" });
    expect((await notices(h)).map((n) => n.detail)).toEqual([
      "hub.Other was neither the signed value nor the last one applied; reset",
    ]);
    expect(hub(h)).toMatchObject({ FlowLogsSensor: "on", Other: "x" });
    expect(journal(h, 2).written).toEqual({});
    // An administrator then withdraws the sensor, to the value the bell once derived.
    h.live.set("hub", { ...hub(h), FlowLogsSensor: "off" });
    const before = h.plans.length;
    expect((await notices(h)).map((n) => n.detail)).toEqual([
      "hub.FlowLogsSensor was neither the signed value nor the last one applied; reset",
    ]);
    expect(h.plans.length).toBe(before + 1);
    expect(hub(h).FlowLogsSensor).toBe("on");
  });

  it("tells a sensor withdrawn outside Warden after another plan moved it off the value the bell last wrote", async () => {
    const h = carryingHarness();
    await notices(h);
    // Another of the install service's plans names the bucket and carries the snapshot's "on" onto the sensor.
    h.live.set("hub", { ...hub(h), FlowLogBucket: "flow-logs", FlowLogsSensor: "on" });
    expect(await notices(h)).toEqual([]);
    h.live.set("hub", { ...hub(h), FlowLogsSensor: "off" });
    expect((await notices(h)).map((n) => n.detail)).toEqual([
      "hub.FlowLogsSensor was neither the signed value nor the last one applied; reset",
    ]);
    expect(hub(h).FlowLogsSensor).toBe("on");
  });

  it("excuses no keeper value, even one a journal records as the install service's own", async () => {
    const h = carryingHarness();
    await notices(h);
    const key = journalKey(1);
    const j = h.store.json(key) as ReconcileJournal;
    const forged = { ...j, written: { hub: { ...(j.written.hub ?? {}), Other: paramSha256("evil") } } };
    h.store.objects.set(key, { bytes: new TextEncoder().encode(JSON.stringify(forged)), modified_ms: 0 });
    h.live.set("hub", { ...hub(h), Other: "evil" });
    expect((await notices(h)).map((n) => n.detail)).toEqual([
      "hub.Other was neither the signed value nor the last one applied; reset",
    ]);
    expect(hub(h).Other).toBe("x");
  });

  it("reads each stack once a run, so the derivation and the judgement see the same hub", async () => {
    const h = carryingHarness();
    let reads = 0;
    const live = h.deps.live;
    // Every second read of the hub in a run fails: only a run that reads it twice can see a failure.
    h.deps = {
      ...h.deps,
      fold: () => {
        reads = 0;
        return Promise.resolve(withOther());
      },
      live: (s) => {
        if (s === "hub") reads += 1;
        return s === "hub" && reads === 2 ? Promise.reject(new Error("throttled")) : live(s);
      },
    } as ReconcileDeps;
    await notices(h);
    expect(reads).toBe(1);
    h.live.set("hub", { ...hub(h), Other: "y" });
    expect((await notices(h)).map((n) => n.detail)).toEqual([
      "hub.Other was neither the signed value nor the last one applied; reset",
    ]);
    expect(reads).toBe(1);
    expect(hub(h).Other).toBe("x");
  });

  it("tells a hub it could not read as not read, never as no drift", async () => {
    const h = carryingHarness();
    h.deps = { ...h.deps, live: () => Promise.reject(new Error("throttled")) } as ReconcileDeps;
    h.live.set("hub", { ...hub(h), Other: "y" });
    const r = await reconcile(h.deps);
    if (!r.ok || r.op !== "reconcile") throw new Error(JSON.stringify(r));
    expect(r.notices.map((n) => [n.code, n.detail.split(":")[0]])).toEqual([["GATE_PARAM_NOT_READ", "hub"]]);
    expect(h.plans).toEqual([]);
    expect(journal(h, 1).written).toEqual({});
  });

  it("tells Settings which changes it set back and which a change set that moved nothing left standing", async () => {
    const h = sensorHarness(null);
    await notices(h);
    h.live.set("hub", { FlowLogsSensor: "on", FlowLogBucket: "" });
    h.deps = {
      ...h.deps,
      apply: (sha) => Promise.resolve({ ok: true, plan_sha256: sha, executed: false, change_set_arn: "arn" }),
    } as ReconcileDeps;
    expect((await notices(h)).length).toBe(1);
    expect(await readJournalDrift(journalOf(h))).toEqual({
      at_ms: T0,
      params: ["hub.FlowLogsSensor"],
      held: ["hub.FlowLogsSensor"],
    });
  });

  it("tells Settings a change it set back as set back", async () => {
    const h = sensorHarness(null);
    await notices(h);
    h.live.set("hub", { FlowLogsSensor: "on", FlowLogBucket: "" });
    expect((await notices(h)).length).toBe(1);
    expect(await readJournalDrift(journalOf(h))).toEqual({ at_ms: T0, params: ["hub.FlowLogsSensor"], held: [] });
  });

  // The hub's sensor parameter signed on by approvers: a value the console's own plan applies, not the bell's.
  function signingHarness() {
    const signed = { on: false };
    const h = carryingHarness();
    h.deps = {
      ...h.deps,
      fold: () => {
        const s = withOther();
        if (!signed.on) return Promise.resolve(s);
        const params = s.install_records.params.map((p) => (p.name === "FlowLogsSensor" ? { ...p, by: C1 } : p));
        return Promise.resolve({ ...s, install_records: { ...s.install_records, params } } as unknown as FoldState);
      },
    } as ReconcileDeps;
    return { h, signed };
  }

  const SENSOR_DRIFT = "hub.FlowLogsSensor was neither the signed value nor the last one applied; reset";

  // Naming a bucket ends the unsigned sensor's derivation, so the plan carries the snapshot's "on" over the "off" the
  // bell set. That is the install service finishing its own setting: the journal holds the executed plan and no drift,
  // no GATE_DRIFT notice raises the drift alarm, and Settings shows no banner.
  it("sets the snapshot's sensor back once a bucket is named, as its own step and not a change made outside Warden", async () => {
    const h = carryingHarness();
    expect(await notices(h)).toEqual([]);
    expect(hub(h).FlowLogsSensor).toBe("off");
    h.live.set("hub", { ...hub(h), FlowLogBucket: "flow-logs" });
    const before = h.plans.length;
    expect(await notices(h)).toEqual([]);
    expect(h.plans.length).toBe(before + 1);
    expect(hub(h).FlowLogsSensor).toBe("on");
    expect(journal(h, 2)).toMatchObject({ drift: [], plans: [{ stack: "hub", executed: true }], written: {} });
    expect(await readJournalDrift(journalOf(h))).toBeNull();
  });

  it("sets a signed sensor back on after an administrator's off that matches its own old record, and tells the next off", async () => {
    const { h, signed } = signingHarness();
    await notices(h);
    expect(hub(h).FlowLogsSensor).toBe("off");
    // Approvers sign the sensor on and the console's plan names a bucket and lands it; an administrator sets the
    // sensor off before the bell runs again.
    signed.on = true;
    h.live.set("hub", { ...hub(h), FlowLogBucket: "flow-logs", FlowLogsSensor: "on" });
    h.live.set("hub", { ...hub(h), FlowLogsSensor: "off" });
    const before = h.plans.length;
    // The off equals the bell's own last write, so this one set-back is not told as a change outside Warden; it still
    // happens, and the executed apply ends the record.
    expect(await notices(h)).toEqual([]);
    expect(h.plans.length).toBe(before + 1);
    expect(hub(h).FlowLogsSensor).toBe("on");
    expect(journal(h, 2).written).toEqual({});
    h.live.set("hub", { ...hub(h), FlowLogsSensor: "off" });
    expect((await notices(h)).map((n) => n.detail)).toEqual([SENSOR_DRIFT]);
    expect(hub(h).FlowLogsSensor).toBe("on");
  });

  it("plans and lands a sensor approvers signed on while the hub holds the service's own off", async () => {
    const { h, signed } = signingHarness();
    await notices(h);
    signed.on = true;
    h.live.set("hub", { ...hub(h), FlowLogBucket: "flow-logs" });
    const before = h.plans.length;
    expect(await notices(h)).toEqual([]);
    expect(h.plans.length).toBe(before + 1);
    expect(hub(h).FlowLogsSensor).toBe("on");
  });

  it("sets the sensor back on every run whatever record a newest journal replays", async () => {
    const h = carryingHarness();
    await notices(h);
    const old = h.store.json(journalKey(1)) as ReconcileJournal;
    expect(old.written.hub?.FlowLogsSensor).toBe(paramSha256("off"));
    h.live.set("hub", { ...hub(h), FlowLogBucket: "flow-logs", Other: "y" });
    expect((await notices(h)).map((n) => n.detail)).toEqual([
      "hub.Other was neither the signed value nor the last one applied; reset",
    ]);
    expect(hub(h).FlowLogsSensor).toBe("on");
    const put = (key: string, body: unknown) =>
      h.store.objects.set(key, { bytes: new TextEncoder().encode(JSON.stringify(body)), modified_ms: 0 });
    for (const seq of [3, 5]) {
      // A holder of the gate's role writes a newest lease and journal replaying the first run's record, then sets the
      // sensor off: the replay silences the telling, never the set-back.
      put(leaseKey(seq), { v: 1, k: seq, taken_ms: T0 });
      put(journalKey(seq), { ...journal(h, seq - 1), seq, written: old.written });
      h.live.set("hub", { ...hub(h), FlowLogsSensor: "off" });
      const before = h.plans.length;
      expect(await notices(h)).toEqual([]);
      expect(h.plans.length).toBe(before + 1);
      expect(hub(h).FlowLogsSensor).toBe("on");
    }
  });
});
