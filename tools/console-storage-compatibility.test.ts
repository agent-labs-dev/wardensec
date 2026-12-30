import { describe, expect, it } from "vitest";
import { z } from "zod";
import { DemoScenario } from "../src/console/__fixtures__/scenarios.js";
import { AgentLine, AgentsView, HardenView, readSnapshot } from "../src/console/model/cases.js";
import { writeInstallCheckRecord } from "../src/console/model/install-checks.js";
import { restoreSnapshot, storedSnapshot } from "../src/console/model/reach-storage.js";
import { eksRemovalScan } from "../src/footprint/__fixtures__/uninstall.js";
import { writeInventory } from "../src/footprint/inventory.js";
import { newestInventory } from "../src/footprint/read.js";
import { parseInventory, savedInventory } from "../src/footprint/record.js";
import { countedHitsKey, serialiseCountedHits } from "../src/lane/counted-hits.js";
import { ModelSlug } from "../src/model/ledger.js";
import { dashboardInput } from "../src/render/__fixtures__/dashboard.js";
import { snapshotBytes } from "../src/run/live-snapshot.js";
import { BUCKET, fakeBucket, INSTANCE, RUN_B, silentLog } from "../src/state/__fixtures__/fakes.js";
import { WriteOutcome } from "../src/state/optional-details.js";
import { StateStore } from "../src/state/s3.js";
import { assertPopulated, assertUnionCoverage, populated, unionChoices } from "./__fixtures__/populated-schema.js";
import { fingerprint, consoleStoredShapes as shapes } from "./store-schemas.js";

function first<T>(rows: T[]): T {
  if (rows[0] === undefined) throw new Error("Expected a populated row");
  return rows[0];
}

describe("previous console storage readers", () => {
  it("reads the earlier strict snapshot and channel-only receipt without changing either", async () => {
    // Keep the old grammar pinned independently of the expanded writer.
    const legacy = shapes["live snapshot"].extend({
      agent: AgentLine.omit({ lanes: true }).extend({
        models: z.array(AgentLine.shape.models.element.extend({ model: z.string().max(96) })),
      }),
      agents_view: AgentsView.extend({
        roles: z.array(AgentsView.shape.roles.element.extend({ model: ModelSlug.nullable() })).max(4),
      }).optional(),
      harden: z
        .array(
          HardenView.safeExtend({
            kind: z.enum(["posture.fix", "rule.tighten", "rule.instance", "suppression"]),
          }),
        )
        .max(32)
        .optional(),
    });
    const delivery = shapes["run delivery"].omit({ exports: true });
    expect(fingerprint(legacy)).toBe("9f98abddf786446fb3faeaf7a7423824dd2387790740f0e8872ba925f719b241");
    expect(fingerprint(delivery)).toBe("c5b5ffca27539e5c9a304c6fa2b23b8fbd0d83be3105c39ebe493ddacd86d21e");
    const scenario = new DemoScenario("attack");
    const snapshot = legacy.parse(storedSnapshot(await scenario.snapshot(), {}).snapshot);
    expect(readSnapshot(snapshot)).toEqual({ ok: true, value: snapshot });
    const receipt = populated(delivery);
    expect(shapes["run delivery"].parse(receipt)).toEqual(receipt);
  });

  async function exercise(
    full: boolean,
    coverage: ReadonlyMap<string, Map<string, boolean>>,
    variant?: { schema: z.ZodType; choices: ReadonlyMap<string, number> },
  ) {
    const fill = <S extends z.ZodType>(schema: S, seed?: unknown) =>
      populated(schema, seed, variant?.schema === schema ? variant.choices : undefined);
    const bucket = fakeBucket();
    const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    const at = "2026-01-01T00:00:00Z";
    const board = dashboardInput();
    const seedCert = "arn:aws:acm:us-east-1:123456789012:certificate/01234567-89ab-cdef-0123-456789abcdef";
    const inventory = eksRemovalScan();
    const inv = full
      ? {
          ...fill(shapes.footprint, {
            ...inventory,
            drift: { unexpected: inventory.rows, missing: inventory.rows },
          }),
          ...fill(shapes["footprint extras"], { stranded_certificates: [seedCert] }),
        }
      : inventory;
    const parsed = parseInventory(inv);
    if (!parsed) throw new Error("Invalid generated inventory");
    await writeInventory(
      {
        putIfAbsent: async (key, body, metadata) => {
          await store.putBytesOnce(`${store.prefix}/${key}`, body, "application/json", undefined, metadata);
          return "written";
        },
      },
      RUN_B,
      parsed,
    );
    await new Promise((resolve) => setImmediate(resolve));
    const stored = await newestInventory(store)();
    expect(stored).toEqual(savedInventory(parsed));
    expect(parseInventory(stored)).toEqual(parsed);
    let wall = Date.parse(at);
    const scenario = new DemoScenario("attack", { wall: () => wall });
    wall += 200000;
    const scenarioSnapshot = await scenario.snapshot();
    const snap = full
      ? fill(shapes["live snapshot"], {
          ...scenarioSnapshot,
          harden: scenarioSnapshot.harden?.map((row) => ({
            ...row,
            refuter: "contested",
            requires_counter_ack: true,
          })),
        })
      : scenarioSnapshot;
    if (full) {
      for (const p of snap.plans)
        p.execution.steps = p.plan.steps.map((_, i) => ({ ...first(p.execution.steps), n: i + 1 }));
      for (const c of snap.cases) {
        for (const t of c.timeline) {
          t.cites = [first(c.evidence).id];
          t.actor_ids = [first(c.actors).actor_id];
        }
        for (const n of c.swarm?.nodes ?? []) n.actor_id = first(c.actors).actor_id;
        c.response.contain_plan_id = first(snap.plans).plan_id;
        c.response.secure_plan_id = null;
      }
      if (snap.previews?.length) {
        const id = "b".repeat(64);
        snap.cases.push({ ...first(snap.cases), case_id: id });
        first(snap.previews).case_id = id;
      }
      if (snap.posture_view) snap.posture_view.new_stories = [first(snap.posture).story_id];
      const { version: _docVersion, ...pqOnly } = fill(shapes["snapshot pq readiness"], { version: snap.version });
      Object.assign(snap, { pq_readiness: pqOnly });
      for (const row of snap.triage ?? []) row.call = "matches_history";
      expect(snap.cases.length).toBeGreaterThan(0);
      for (const c of snap.cases)
        Object.assign(
          c.blast_radius,
          fill(shapes["snapshot reach"], [{ case_id: c.case_id }]).map(({ case_id, ...fields }) => fields)[0],
        );
    }
    const encoded = storedSnapshot(snap, store);
    expect(readSnapshot(encoded.snapshot).ok).toBe(true);
    await store.putLiveSnapshotBytes(snapshotBytes(encoded.snapshot), encoded.reference, undefined, encoded.pqExpected);
    await new Promise((resolve) => setImmediate(resolve));
    expect(
      await restoreSnapshot(
        encoded.snapshot,
        store.liveSnapshotKey(),
        encoded.reference,
        (key) => store.getBytes(key),
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        false,
        encoded.pqExpected,
      ),
    ).toEqual(snap);
    await store.putDashboardInput(
      RUN_B,
      full ? { ...fill(shapes.dashboard, board), ...fill(shapes["dashboard extras"]) } : board,
    );
    await store.putBlastSweep(full ? fill(shapes["blast sweep"]) : { v: 1, last_sweep_at: null, entries: [] }, null);
    const delivery = { v: 1 as const, instance_id: INSTANCE, run_id: RUN_B, at, channels: [] };
    await store.putRunDelivery(full ? fill(shapes["run delivery"], delivery) : delivery);
    const check = { at, check: "dns_delegation" as const, answer: null };
    await writeInstallCheckRecord(
      store,
      full ? fill(shapes["install check result"], { ...check, answer: { check: check.check } }) : check,
    );
    const cycle = "20260101T000000Z-abababab";
    if (full)
      await store.putBytesOnce(
        `${store.prefix}/${countedHitsKey("LR-13", cycle)}`,
        Buffer.from(
          serialiseCountedHits(fill(shapes["lane counted hits"], { cycle_id: cycle, hits: [{ rule: "LR-13" }] })),
        ),
        "application/json",
      );
    const keys: Record<keyof typeof shapes, RegExp> = {
      "live snapshot": /^live\/snapshot\.json$/,
      "snapshot reach": /^live\/reach-v1\/[a-f0-9]{64}\.json$/,
      "snapshot pq readiness": /^live\/pq-v1\/[A-Za-z0-9._-]{1,64}\.json$/,
      "snapshot pq readiness outcome": /^live\/pq-v1\/[A-Za-z0-9._-]{1,64}\.outcome$/,
      footprint: /^footprint\/[0-9A-Z]{26}\.json$/,
      "footprint extras": /^footprint\/[0-9A-Z]{26}\.json\.[a-f0-9]{64}\.extras\.json$/,
      dashboard: /^dashboard\/(current|runs\/[0-9A-Z]{26})\.json$/,
      "dashboard extras": /^dashboard\/extras-v1\/[a-f0-9]{64}\.json$/,
      "run delivery": /^runs\/[0-9A-Z]{26}\.delivery\.json$/,
      "lane counted hits": /^lane\/hits\/LR-13\/.+\.json$/,
      "install check result": /^console\/install-checks\/dns_delegation\/slot-0\.json$/,
      "blast sweep": /^blast\/sweep\.json$/,
    };
    const optional = [
      "snapshot reach",
      "snapshot pq readiness",
      "snapshot pq readiness outcome",
      "footprint extras",
      "dashboard extras",
      "lane counted hits",
    ];
    const seen = new Set<string>();
    for (const [key] of bucket.objects) {
      if (key.endsWith(".outcome.json")) {
        expect(WriteOutcome.parse(bucket.getJson(key)).state).toBe("saved");
        continue;
      }
      const matches = Object.entries(keys).filter(([, grammar]) => grammar.test(key.slice(store.prefix.length + 1)));
      expect(matches, key).toHaveLength(1);
      const name = matches[0]?.[0] as keyof typeof shapes;
      expect(shapes[name].safeParse(bucket.getJson(key)).success, key).toBe(true);
      if (full) assertPopulated(shapes[name], bucket.getJson(key), coverage.get(name));
      seen.add(name);
    }
    expect([...seen].sort()).toEqual(
      Object.keys(shapes)
        .filter((k) => full || !optional.includes(k))
        .sort(),
    );
  }

  it.each([false, true])("accept every shared object and ignore new siblings with populated=%s", async (full) => {
    const cases = Object.values<z.ZodType>(shapes).flatMap((schema) =>
      unionChoices(schema).map((choices) => ({ schema, choices })),
    );
    const coverage = new Map(Object.keys(shapes).map((name) => [name, new Map<string, boolean>()]));
    for (const variant of full ? [undefined, ...cases] : [undefined]) await exercise(full, coverage, variant);
    if (full) for (const seen of coverage.values()) assertUnionCoverage(seen);
    // Signed lane usage and rule drafts share the snapshot. Reach and readiness keep their own objects.
    expect(fingerprint(shapes["live snapshot"])).toBe(
      "d70dd12e31f62ede63c4145faffce1bd73ca433c55a47a1885e0891c27302992",
    );
    expect(fingerprint(shapes.footprint)).toBe("de89eda3aae370dadf9eb90b1a96f3c71e8e1abe17dcf262c79e55f02cb876fb");
    expect(fingerprint(shapes.dashboard)).toBe("6ec38e5c906462f04f07025036e3cce008c80eb35560f37d2bd6a1745d8da95a");
    expect(fingerprint(shapes["blast sweep"])).toBe("8a54024096b44a88e3fb909de06c501241f214c6e97ad23044f0156d074cc6f9");
  });
});
