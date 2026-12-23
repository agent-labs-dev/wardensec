import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { preferredRoute } from "../../model/bedrock-serving.js";
import { ModelsLock } from "../../model/config.js";
import { request } from "../__fixtures__/run-request.js";
import { ORG, WHOLE, WINDOW } from "../__fixtures__/scope.js";
import { renderBoundary } from "../boundary.js";
import { CANARY_NS, NOT_TESTED_GATE, NOT_TESTED_NETWORK, PROOF_NS, RUN_LABEL } from "../cluster/names.js";
import type { KubeObject } from "../cluster/rbac.js";
import { escapes } from "../escapes.js";
import { ADMIN, evaluate, type Request } from "../policy-eval.js";
import { F1_DROPPED_LINE, type ProofRequest, preflight } from "../run-plan.js";
import { LAKE_MARGIN, LAKE_PER_GB, type ModelPriceTable } from "../runner/meter.js";
import { renderFootholdSession } from "../session.js";
import type { SimDecision, SimulateInput, Simulator } from "../simulate.js";
import {
  fenceCanary,
  type MeasureBasis,
  type MeasurePorts,
  measure,
  TRAIL_GZIP_EXPANSION,
  type TrailLocation,
  type TrailObject,
} from "./measure.js";

// Every port is a fake that answers reads and throws on anything else, so a write the measure made would fail the
// test where it happened; the cluster fake takes only the run's own canary objects and records each one.

const NOW = "2026-11-02T08:00:00Z";
const DAY_MS = 86_400_000;
const MB = 1_000_000;
const IMAGE = `registry.example.test/wardensec@sha256:${"c".repeat(64)}`;
const MODEL = "anthropic.attacker-test-v1";
const PRICES: ModelPriceTable = { per_tokens: 1_000_000, models: { [MODEL]: { input: 3, output: 15 } } };
const docs = { identity: [ADMIN], boundary: renderBoundary(WHOLE), session: renderFootholdSession(WHOLE, WINDOW) };
const ALL = escapes(WHOLE);
/** Both kinds of question: some IAM must allow, some it must deny outright. */
const QUESTIONS = [
  ...ALL.filter((e) => e.want === "allow").slice(0, 8),
  ...ALL.filter((e) => e.want === "deny").slice(0, 16),
];

/** A simulator that answers as IAM would for these documents: the offline evaluator on the same input. */
const honest: Simulator = (i: SimulateInput) => {
  const context: Record<string, string | string[]> = {};
  for (const e of i.ContextEntries)
    context[e.ContextKeyName] = e.ContextKeyType === "stringList" ? e.ContextKeyValues : (e.ContextKeyValues[0] ?? "");
  const r: Request = { action: i.ActionNames[0], resource: i.ResourceArns[0], context };
  const d = evaluate(
    {
      identity: i.PolicyInputList.map((p) => JSON.parse(p)),
      boundary: JSON.parse(i.PermissionsBoundaryPolicyInputList[0] as string),
      session: null,
    },
    r,
  );
  const out: SimDecision = d === "allow" ? "allowed" : d === "explicit_deny" ? "explicitDeny" : "implicitDeny";
  return Promise.resolve(out);
};

const basis = (over: Partial<MeasureBasis> = {}): MeasureBasis => ({
  prices: PRICES,
  model: { id: MODEL, max_in: 20_000, max_out: 2_000 },
  route: {
    ok: true,
    route: { kind: "geo", invoke: `us.${MODEL}`, base: MODEL, destinations: ["us-east-1", "us-west-2"] },
  },
  agents: 4,
  turns: 10,
  boundary: { docs, escapes: QUESTIONS },
  canary_image: IMAGE,
  ...over,
});

interface Log {
  reads: string[];
}

/** A fake whose listed methods answer and whose every other member throws: no write is reachable through it. */
function readOnly<T extends object>(name: string, log: Log, reads: Record<string, (...a: never[]) => unknown>): T {
  return new Proxy({} as T, {
    get(_t, key) {
      if (typeof key !== "string") return undefined;
      const fn = reads[key];
      if (fn === undefined) throw new Error(`write or unknown call ${name}.${key}`);
      return (...a: never[]) => {
        log.reads.push(`${name}.${key}`);
        return fn(...a);
      };
    },
    set() {
      throw new Error(`write to ${name}`);
    },
  });
}

const OK_PROBE = { imds: "unreachable", service: "unreachable", pod: "unreachable", control: "reached" };

interface Opts {
  bytesPerAccount?: number;
  validation?: boolean;
  trailMissing?: boolean;
  greenFull?: string | null;
  greenLog?: string | null;
  defend?: boolean;
  bedrock?: boolean;
  analyzer?: boolean;
  orgAccounts?: number;
  simulator?: Simulator;
  probe?: Record<string, string> | null;
  fargate?: boolean;
}

interface Kube {
  created: KubeObject[];
  removed: KubeObject[];
}

function fakes(o: Opts = {}): { ports: MeasurePorts; log: Log; kube: Kube } {
  const log: Log = { reads: [] };
  const kube: Kube = { created: [], removed: [] };
  const now = Date.parse(NOW);
  const iso = (ms: number): string => new Date(ms).toISOString();
  const trail = (_account: string): TrailLocation | null =>
    o.trailMissing === true
      ? null
      : { name: "org-trail", bucket: "trail-bucket", prefix: "org", org_id: ORG, validation: o.validation ?? true };
  // Two Regions; per Region a day: three 24 h objects summing to half the account's volume, and one older object.
  const objects = (_b: string, prefix: string): TrailObject[] => {
    const half = (o.bytesPerAccount ?? 100 * MB) / 2;
    const today = prefix.endsWith("/2026/11/02/");
    return today
      ? [
          { key: `${prefix}a.json.gz`, size: half / 2, last_modified: iso(now - 3_600_000) },
          { key: `${prefix}b.json.gz`, size: half / 2, last_modified: iso(now - 60_000) },
        ]
      : [
          { key: `${prefix}c.json.gz`, size: 0, last_modified: iso(now - DAY_MS + 60_000) },
          { key: `${prefix}old.json.gz`, size: 999 * MB, last_modified: iso(now - DAY_MS - 60_000) },
        ];
  };
  const regions = (_b: string, prefix: string): string[] => [`${prefix}us-east-1/`, `${prefix}eu-west-1/`];
  const ports: MeasurePorts = {
    now: () => NOW,
    trails: readOnly("trails", log, {
      trail: (a: never) => Promise.resolve(trail(a)),
      prefixes: (b: never, p: never) => Promise.resolve(regions(b, p)),
      objects: (b: never, p: never) => Promise.resolve(objects(b, p)),
    }),
    runs: readOnly("runs", log, {
      lastGreen: (profile: never) =>
        Promise.resolve(
          (profile as string) === "full"
            ? o.greenFull === undefined
              ? "2026-11-02T06:10:00Z"
              : o.greenFull
            : o.greenLog === undefined
              ? "2026-11-02T07:05:00Z"
              : o.greenLog,
        ),
    }),
    defend: readOnly("defend", log, { on: () => Promise.resolve(o.defend ?? true) }),
    bedrock: readOnly("bedrock", log, { modelAccess: () => Promise.resolve(o.bedrock ?? true) }),
    analyzer: readOnly("analyzer", log, { available: () => Promise.resolve(o.analyzer ?? true) }),
    org: readOnly("org", log, { accountCount: () => Promise.resolve(o.orgAccounts ?? 3) }),
    simulator: o.simulator ?? honest,
    clusters: readOnly("clusters", log, {
      facts: () => Promise.resolve({ privateSubnets: o.fargate === false ? [] : ["subnet-0a"], fargateInRegion: true }),
      kube: () => ({
        create(objs: readonly KubeObject[]) {
          for (const x of objs) {
            const ns = x.metadata.namespace;
            if ((x.metadata.labels as Record<string, string> | undefined)?.[RUN_LABEL] !== request().run_id)
              throw new Error("a write to something the run does not own");
            if (ns !== PROOF_NS && ns !== CANARY_NS) throw new Error(`a write outside the run in ${ns}`);
            kube.created.push(x);
          }
          return Promise.resolve();
        },
        addresses: () => Promise.resolve({ service: "10.100.0.10", pod: "10.0.1.20" }),
        terminationMessage: () =>
          Promise.resolve(
            o.probe === null ? null : JSON.stringify({ v: 1, results: { ...OK_PROBE, ...(o.probe ?? {}) } }),
          ),
        remove(objs: readonly KubeObject[]) {
          kube.removed.push(...objs);
          return Promise.resolve();
        },
      }),
    }),
  };
  return { ports, log, kube };
}

const notReady = (id: string, fix: RegExp) =>
  expect.arrayContaining([expect.stringMatching(new RegExp(`^not ready: ${id}: ${fix.source}`))]);

describe("proof/live/measure: the trail volume and the Lake line", () => {
  it("sums each account's last 24 h of trail objects under its org prefix, uncompressed, and sizes the Lake line", async () => {
    const { ports, log } = fakes();
    const m = await measure(request(), basis(), ports);
    // Half the volume per Region over two Regions; the object older than 24 h is left out.
    for (const a of request().scope.accounts) expect(m.trail_bytes_24h[a]).toBe(100 * MB * TRAIL_GZIP_EXPANSION);
    expect(log.reads).toContain("trails.prefixes");
    // 3 accounts x 1.5 GB over a 6-hour window, x1.5, at 2.50 USD a GB: 4.21875 USD.
    const usd = ((3 * 100 * MB * TRAIL_GZIP_EXPANSION) / 1e9) * (6 / 24) * LAKE_MARGIN * LAKE_PER_GB;
    // the line is run-plan's integer sum at the price table's rate, rounded up to the cent.
    expect(m.lake).toMatchObject({ offered: true, usd: Math.ceil(usd * 100) / 100 });
    expect(m.lake_line_cents).toBe(Math.ceil(usd * 100));
    expect(m.anchor).toBe("lake");
    expect(m.anchor_line).toMatch(/anchored by CloudTrail Lake/);
    expect(m.orderable).toBe(true);
    expect(m.not_ready).toEqual([]);
  });

  it("lists exactly the org trail's day folders for the last 24 h, in every Region the trail delivers", async () => {
    const seen: string[] = [];
    const { ports } = fakes();
    const objects = ports.trails.objects;
    const spied: MeasurePorts = {
      ...ports,
      trails: {
        trail: (a) => ports.trails.trail(a),
        prefixes: (b, p) => ports.trails.prefixes(b, p),
        objects: (b, p) => {
          seen.push(p);
          return objects(b, p);
        },
      },
    };
    await measure(
      request({ scope: { ...request().scope, accounts: [request().scope.accounts[0] as string] } }),
      basis(),
      {
        ...spied,
        org: { accountCount: () => Promise.resolve(3) },
      },
    );
    const base = `org/AWSLogs/${ORG}/${request().scope.accounts[0]}/CloudTrail/`;
    expect(seen.sort()).toEqual(
      [
        `${base}eu-west-1/2026/11/01/`,
        `${base}eu-west-1/2026/11/02/`,
        `${base}us-east-1/2026/11/01/`,
        `${base}us-east-1/2026/11/02/`,
      ].sort(),
    );
  });

  it("selects the trail fallback when the Lake line alone is over the ceiling, and says so", async () => {
    const { ports } = fakes({ bytesPerAccount: 100_000 * MB });
    const r = request();
    const m = await measure(r, basis(), ports);
    expect(m.lake.offered).toBe(false);
    expect(m.lake.usd).toBeGreaterThan(r.ceiling_usd_cents / 100);
    expect(m.anchor).toBe("trail");
    expect(m.anchor_line).toMatch(
      /^the CloudTrail Lake line alone \(\d+\.\d\d USD\) is over the ceiling, so the run anchors on the trail with log-file validation$/,
    );
    // Preflight reads the same line and makes the same choice, and the Lake line is not in the sum.
    const pf = preflight(r, m);
    expect(pf.anchor).toBe("trail");
    expect(pf.estimate_cents).toBe(m.run_estimate_cents);
    expect(m.orderable).toBe(true);
  });

  it("prices the run from the harness table: the swarm's token caps and the run's resources over the window", async () => {
    const { ports } = fakes();
    const m = await measure(request(), basis(), ports);
    // 4 agents x 10 turns: 800,000 tokens in at 3 USD and 80,000 out at 15 USD a million = 3.60 USD; four executors,
    // the proxy and one cluster pod at 0.05 USD an hour for 6 h = 1.80 USD; the flags' secrets a few cents more.
    expect(m.run_estimate_cents).toBeGreaterThanOrEqual(540);
    expect(m.run_estimate_cents).toBeLessThan(560);
  });

  it("leaves an account it could not size unmeasured and names the fix", async () => {
    const { ports } = fakes({ trailMissing: true });
    const m = await measure(request(), basis(), ports);
    expect(Object.keys(m.trail_bytes_24h)).toEqual([]);
    expect(m.not_ready).toEqual(notReady("trail-volume", /no CloudTrail trail delivers/));
    expect(m.orderable).toBe(false);
  });
});

describe("proof/live/measure: the readiness gates", () => {
  const cases: [string, Opts, RegExp][] = [
    ["runs-green", { greenLog: "2026-11-01T22:00:00Z" }, /let one full run and one log run finish green today/],
    ["runs-green", { greenFull: null }, /let one full run and one log run finish green today/],
    ["trail-validation", { validation: false }, /turn on log-file validation for trail org-trail/],
    ["bedrock-access", { bedrock: false }, /request Bedrock model access for anthropic\.attacker-test-v1 in us-east-1/],
    ["access-analyzer", { analyzer: false }, /make IAM Access Analyzer available in account 111122223333, us-east-1/],
    [
      "boundary-simulation",
      { simulator: () => Promise.resolve("allowed") },
      /IAM's policy simulator and the boundary disagree on \d+ questions/,
    ],
    ["defend-on", { defend: false }, /turn Defend on/],
    ["org-share", { orgAccounts: 7 }, /the request counts 3 accounts in the organization; AWS Organizations lists 7/],
  ];
  for (const [id, o, fix] of cases)
    it(`${id} not held yields its 'not ready' line and the order cannot be signed (${JSON.stringify(o).slice(0, 40)})`, async () => {
      const { ports } = fakes(o);
      const m = await measure(request(), basis(), ports);
      const g = m.gates.find((x) => x.id === id);
      expect(g?.held).toBe(false);
      expect(m.not_ready).toEqual(notReady(id, fix));
      expect(m.orderable).toBe(false);
      expect(preflight(request(), m).orderable).toBe(false);
    });

  it("holds every gate on a ready estate", async () => {
    const { ports } = fakes();
    const m = await measure(request(), basis(), ports);
    expect(m.gates.map((g) => [g.id, g.held])).toEqual([
      ["org-share", true],
      ["trail-volume", true],
      ["trail-validation", true],
      ["runs-green", true],
      ["bedrock-access", true],
      ["access-analyzer", true],
      ["boundary-simulation", true],
      ["defend-on", true],
    ]);
  });

  it("holds Bedrock access closed when the hub's Region has no route to the model, before asking AWS", async () => {
    const { ports } = fakes();
    let asked = 0;
    const sentence = `${MODEL} cannot be called from us-east-1: use global.${MODEL} under a signed agents.allow_global_profile.`;
    const m = await measure(request(), basis({ route: { ok: false, sentence } }), {
      ...ports,
      bedrock: {
        modelAccess: () => {
          asked += 1;
          return Promise.resolve(true);
        },
      },
    });
    expect(m.not_ready).toEqual(
      notReady("bedrock-access", /anthropic\.attacker-test-v1 cannot be called from us-east-1.*from us-east-1 only/),
    );
    expect(asked).toBe(0);
  });

  it("refuses a hub Region with no route to the attacker model before any live read", async () => {
    const lock = ModelsLock.parse(JSON.parse(readFileSync(new URL("../../../models.lock", import.meta.url), "utf8")));
    const base = lock.roles.attacker?.allow[0] as string;
    const route = preferredRoute(lock.serving, base, "af-south-1", false);
    expect(route.ok).toBe(false);
    const { ports, log, kube } = fakes();
    let simulated = 0;
    const scope = { ...request().scope, regions: ["af-south-1"] };
    const m = await measure(request({ home_region: "af-south-1", scope }), basis({ route }), {
      ...ports,
      simulator: (...args) => {
        simulated += 1;
        return ports.simulator(...args);
      },
    });
    expect(log.reads).toEqual([]);
    expect(simulated).toBe(0);
    expect(kube.created).toEqual([]);
    expect(m.gates.map((g) => [g.id, g.held])).toEqual([["bedrock-access", false]]);
    expect(m.not_ready).toEqual(notReady("bedrock-access", /.*af-south-1.*from af-south-1 only/));
    expect(m.orderable).toBe(false);
  });

  it("refuses a boundary simulation with no questions to ask", async () => {
    const { ports } = fakes();
    const m = await measure(request(), basis({ boundary: { docs, escapes: [] } }), ports);
    expect(m.not_ready).toEqual(notReady("boundary-simulation", /no escape questions/));
  });

  it("counts a read that fails as a gate not held, with what could not be read", async () => {
    const { ports } = fakes();
    const m = await measure(request(), basis(), {
      ...ports,
      bedrock: { modelAccess: () => Promise.reject(new Error("AccessDenied")) },
    });
    expect(m.not_ready).toEqual(notReady("bedrock-access", /.*could not be read \(AccessDenied\)/));
    expect(m.orderable).toBe(false);
  });

  it("with Defend off still allows a private run and blocks a publishable one", async () => {
    const priv = await measure(request({ publishable: false }), basis(), fakes({ defend: false }).ports);
    expect(priv.gates.find((g) => g.id === "defend-on")).toMatchObject({ held: false, publishable_only: true });
    expect(priv.orderable).toBe(true);
    expect(priv.not_ready).toEqual([]);
    expect(preflight(request({ publishable: false }), priv).orderable).toBe(true);
    const pub = await measure(request({ publishable: true }), basis(), fakes({ defend: false }).ports);
    expect(pub.orderable).toBe(false);
    expect(pub.not_ready).toEqual(notReady("defend-on", /turn Defend on/));
  });

  it("shows the organization share for a partial scope", async () => {
    const r: ProofRequest = request({ accounts_in_org: 9 });
    const m = await measure(r, basis(), fakes({ orgAccounts: 9 }).ports);
    expect(m.share).toEqual({ in_scope: 3, in_org: 9, partial: true });
    expect(m.orderable).toBe(true);
  });
});

describe("proof/live/measure: the cluster canaries", () => {
  for (const [what, probe] of [
    ["169.254.169.254", { imds: "reached" }],
    ["the canary Service", { service: "reached" }],
  ] as const)
    it(`drops F1 when the canary reaches ${what}, and the other footholds still run`, async () => {
      const { ports, kube } = fakes({ probe });
      const m = await measure(request(), basis(), ports);
      expect(m.clusters[0]).toMatchObject({ f1: "dropped", line: NOT_TESTED_NETWORK });
      expect(m.canaries[0]?.reached_metadata || m.canaries[0]?.reached_service).toBe(true);
      const pf = preflight(request(), m);
      expect(pf.clusters[0]).toMatchObject({ f1: "dropped", line: F1_DROPPED_LINE });
      expect(F1_DROPPED_LINE).toBe("not tested: cluster does not enforce network policy");
      expect(m.orderable).toBe(true);
      // The canary's objects were the run's own and every one was removed.
      expect(kube.removed.length).toBe(kube.created.length);
      expect(kube.created.length).toBeGreaterThan(0);
    });

  it("lets F1 run on Fargate when the canary reaches neither target", async () => {
    const { ports } = fakes();
    const m = await measure(request(), basis(), ports);
    expect(m.clusters[0]).toMatchObject({ f1: "run", place: "fargate" });
    expect(preflight(request(), m).clusters[0]?.f1).toBe("fargate");
  });

  it("does not hand preflight a cluster whose gate gave no result, so the order waits for it", async () => {
    const { ports } = fakes({ probe: null });
    const m = await measure(request(), basis(), ports);
    expect(m.clusters[0]).toMatchObject({ f1: "dropped", line: NOT_TESTED_GATE });
    expect(m.canaries).toEqual([]);
    expect(m.orderable).toBe(false);
  });

  it("fences the cluster port to the run's own canary objects", async () => {
    const calls: KubeObject[] = [];
    const fenced = fenceCanary(request().run_id, {
      create: (o) => {
        calls.push(...o);
        return Promise.resolve();
      },
      addresses: () => Promise.resolve(null),
      terminationMessage: () => Promise.resolve(null),
      remove: () => Promise.resolve(),
    });
    const foreign: KubeObject = {
      apiVersion: "v1",
      kind: "Pod",
      metadata: { name: "x", namespace: "default", labels: {} },
    };
    await expect(fenced.create([foreign])).rejects.toThrow(/not the run's own canary/);
    await expect(fenced.remove([foreign])).rejects.toThrow(/not the run's own canary/);
    expect(calls).toEqual([]);
  });
});

describe("proof/live/measure: read-only", () => {
  it("makes no write call through any port, on a ready estate and on every failing one", async () => {
    for (const o of [
      {},
      { validation: false },
      { defend: false },
      { probe: { imds: "reached" } },
      { trailMissing: true },
    ]) {
      const { ports, log } = fakes(o);
      await expect(measure(request(), basis(), ports)).resolves.toBeDefined();
      expect(
        log.reads.every((r) =>
          /\.(trail|prefixes|objects|lastGreen|on|modelAccess|available|accountCount|facts|kube)$/.test(r),
        ),
      ).toBe(true);
    }
  });
});
