import { describe, expect, it } from "vitest";
import { ACCOUNT } from "../model/__fixtures__/samples.js";
import { stateKeys } from "../model/manifest.js";
import type { PreviewRequest } from "../model/run-request.js";
import { ulid } from "../model/ulid.js";
import { bucket, instance, keyed, kmsKey, norm, role, user } from "../rules/custom/__fixtures__/estate.js";
import { FIELD_TABLE, FIELDS_SHA256, suffixLast } from "../rules/custom/fields.js";
import { previewKey } from "../rules/custom/preview.js";
import type { Wdc1Rule } from "../rules/custom/types.js";
import { type RuleReadsStore, ruleWizardReads } from "./rule-reads.js";

// what the wizard asks of the store in production. The ask is one request under console/runs/ (or a reason it was not
// made); the pickers are the newest snapshot's records, by handle; the preview is the file as the job wrote it.

const NOW = new Date("2026-10-22T06:00:00Z");
const match = (n: number): Wdc1Rule["match"] => ({
  over: "asset",
  kind: "ec2.instance",
  where: {
    all: [{ eq: ["MetadataOptions.HttpTokens", "optional"] }, { ge: ["MetadataOptions.HttpPutResponseHopLimit", n] }],
  },
});
const keyOf = (n: number) => previewKey(match(n), FIELDS_SHA256);

class Store implements RuleReadsStore {
  readonly scope = "wardensec" as never;
  /** Objects by key: the agents results (agent/runs/...). */
  objects = new Map<string, Uint8Array>();
  getBytes(key: string) {
    return Promise.resolve(this.objects.get(key) ?? null);
  }
  files = new Map<string, Uint8Array>();
  requests = new Map<string, PreviewRequest>();
  puts = 0;
  runs: { run_id: string; manifest: boolean }[] = [];
  records = [instance(1, { tokens: "optional" }), instance(2), bucket(1)];
  getPreviewBytes(key: string) {
    return Promise.resolve(this.files.get(key) ?? null);
  }
  putPreviewRequest(id: string, r: PreviewRequest) {
    this.puts += 1;
    this.requests.set(id, r);
    return Promise.resolve();
  }
  listPreviewRequests() {
    return Promise.resolve({ ids: [...this.requests.keys()].sort(), truncated: false });
  }
  getPreviewRequest(id: string) {
    return Promise.resolve(this.requests.get(id) ?? null);
  }
  listRunsSince() {
    return Promise.resolve({ runs: this.runs, truncated: false });
  }
  getBaselineSnapshot() {
    return Promise.resolve({ evidence: this.records });
  }
}

const reads = (store: Store, guards?: Parameters<typeof ruleWizardReads>[0]["guards"]) =>
  ruleWizardReads({ store, instanceId: "wardensec", clock: () => NOW, ...(guards === undefined ? {} : { guards }) });

describe("the wizard's production reads", () => {
  it("queues one preview request, unsigned, naming the key, the conditions and the approver, and nothing an approver typed", async () => {
    const s = new Store();
    const r = await reads(s).requestPreview?.(keyOf(1), match(1), "K-1");
    expect(r).toEqual({ ok: true });
    expect(s.requests.size).toBe(1);
    const q = [...s.requests.values()][0] as PreviewRequest;
    expect(q).toMatchObject({
      v: 1,
      kind: "preview",
      instance_id: "wardensec",
      actor: "K-1",
      key: keyOf(1),
      match: match(1),
    });
    expect(Date.parse(q.not_after) - Date.parse(q.created)).toBeLessThanOrEqual(10 * 60_000);
    expect(Object.keys(q).sort()).toEqual([
      "actor",
      "created",
      "instance_id",
      "key",
      "kind",
      "match",
      "nonce",
      "not_after",
      "v",
    ]);
  });

  it("treats asking again for conditions already queued as the same ask", async () => {
    const s = new Store();
    await reads(s).requestPreview?.(keyOf(1), match(1), "K-1");
    expect(await reads(s).requestPreview?.(keyOf(1), match(1), "K-1")).toEqual({ ok: true });
    expect(s.puts).toBe(1);
  });

  it("asks for nothing when the preview is already written", async () => {
    const s = new Store();
    s.files.set(keyOf(1), new Uint8Array([1]));
    expect(await reads(s).requestPreview?.(keyOf(1), match(1), "K-1")).toEqual({ ok: true });
    expect(s.puts).toBe(0);
  });

  it("refuses a fourth queued request from one approver, and serves another approver", async () => {
    const s = new Store();
    for (const n of [1, 2, 3]) expect(await reads(s).requestPreview?.(keyOf(n), match(n), "K-1")).toEqual({ ok: true });
    expect(await reads(s).requestPreview?.(keyOf(4), match(4), "K-1")).toEqual({ ok: false, reason: "queue_full" });
    expect(await reads(s).requestPreview?.(keyOf(4), match(4), "K-2")).toEqual({ ok: true });
    expect(s.puts).toBe(4);
  });

  it("says why when the watch needs the time, and queues nothing", async () => {
    const attack = { underAttack: () => Promise.resolve(true), laneBehind: () => Promise.resolve(false) };
    const lag = { underAttack: () => Promise.resolve(false), laneBehind: () => Promise.resolve(true) };
    for (const [g, reason] of [
      [attack, "under_attack"],
      [lag, "lane_behind"],
    ] as const) {
      const s = new Store();
      expect(await reads(s, g).requestPreview?.(keyOf(1), match(1), "K-1")).toEqual({ ok: false, reason });
      expect(s.puts).toBe(0);
    }
    // A guard it cannot read is not a refusal here: the job decides again when it serves the request.
    const s = new Store();
    const unread = { underAttack: () => Promise.reject(new Error("x")), laneBehind: () => Promise.resolve(null) };
    expect(await reads(s, unread).requestPreview?.(keyOf(1), match(1), "K-1")).toEqual({ ok: true });
  });

  it("queues nothing for conditions this release refuses or a key that is not theirs", async () => {
    const s = new Store();
    expect(await reads(s).requestPreview?.("a".repeat(64), match(1), "K-1")).toEqual({
      ok: false,
      reason: "unavailable",
    });
    const bad = { over: "asset", kind: "ec2.instance", where: { eq: ["NoSuchField", 1] } };
    expect(await reads(s).requestPreview?.(previewKey(bad as never, FIELDS_SHA256), bad, "K-1")).toEqual({
      ok: false,
      reason: "unavailable",
    });
    expect(s.puts).toBe(0);
  });

  it("picks event principals and resources by their event hashes", async () => {
    const s = new Store();
    s.runs = [{ run_id: "01JA0000000000000000000000", manifest: true }];
    const a = role(1),
      u = user(2),
      b = bucket(3);
    s.records = [a, u, b];
    const inventory = reads(s).inventory;
    const principals = [a, u].map((r) => ({ ref_h: r.material.Arn_h, name: r.resource.handle }));
    expect(await inventory("event", "principal")).toEqual(principals);
    expect(await inventory("event", "resource")).toEqual([
      ...principals,
      { ref_h: b.material.Arn_h, name: b.resource.handle },
    ]);
  });

  it("uses the referenced asset, including profile links, and actual field hashes for resources without records", async () => {
    const s = new Store();
    s.runs = [{ run_id: "01JA0000000000000000000000", manifest: true }];
    const r = role(1, { profiles: [2] }),
      key = kmsKey(1);
    const vpc = "vpc-00000000000000001";
    const ec2 = norm("ec2.instance", {
      InstanceId: "i-00000000000000001",
      VpcId: vpc,
      NetworkInterfaces: [{ SubnetId: "subnet-001" }],
    });
    s.records = [ec2, r, key, instance(2, { profile: 2 }), bucket(1, { key: 1 })];
    const hashes = async (kind: string, field: string) => (await reads(s).inventory(kind, field)).map((x) => x.ref_h);
    expect(await hashes("ec2.instance", "VpcId")).toEqual([keyed(vpc)]);
    expect(await hashes("ec2.instance", "NetworkInterfaces[].SubnetId")).toEqual([keyed("subnet-001")]);
    expect(await hashes("ec2.instance", "IamInstanceProfile.Arn")).toEqual([
      keyed(`arn:aws:iam::${ACCOUNT}:instance-profile/app-2`),
    ]);
    expect(await hashes("secretsmanager.secret", "KmsKeyArn")).toEqual([key.material.Arn_h]);
    expect(await hashes("rds.instance", "KmsKeyId")).toEqual([key.resource.stable_id_h]);
    expect(await hashes("events.rule", "RoleArn")).toEqual([r.material.Arn_h]);
    expect(await hashes("lambda.function", "Role")).toEqual([r.material.Arn_h]);
  });

  it("can pick every asset reference as stored, including nested and repeated paths", async () => {
    const s = new Store();
    s.runs = [{ run_id: "01JA0000000000000000000000", manifest: true }];
    const source = instance(1);
    const hash = keyed("referenced");
    for (const fields of Object.values(FIELD_TABLE.kinds)) {
      for (const f of fields) {
        if (f.type !== "ref" || f.name === "id" || f.need === "event") continue;
        let value: unknown = hash;
        for (const segment of suffixLast(f.read.path, "_h").split(".").reverse()) {
          value = segment.endsWith("[]") ? { [segment.slice(0, -2)]: [value] } : { [segment]: value };
        }
        s.records = [{ ...source, kind: f.need, material: {}, volatile: {}, [f.read.from]: value }];
        const items = await reads(s).inventory(f.need, f.name);
        expect(
          items.map((item) => item.ref_h),
          `${f.need}.${f.name}`,
        ).toContain(hash);
      }
    }
  });

  it("offers the newest snapshot's records of the kind by handle and keyed identity, and no name", async () => {
    const s = new Store();
    s.runs = [
      { run_id: "01JA0000000000000000000000", manifest: true },
      { run_id: "01JB0000000000000000000000", manifest: false },
    ];
    const items = await reads(s).inventory("ec2.instance", "id");
    expect(items).toHaveLength(2);
    for (const it of items) {
      expect(it.ref_h).toMatch(/^[0-9a-f]{32}$/);
      expect(it.name).toMatch(/^res-\d+$/);
    }
    expect(await reads(s).inventory("iam.role", "id")).toEqual([]);
    s.runs = [];
    expect(await reads(s).inventory("ec2.instance", "id")).toEqual([]);
  });

  it("hands the preview file over as written", async () => {
    const s = new Store();
    const bytes = new TextEncoder().encode("{}");
    s.files.set("e".repeat(64), bytes);
    expect(await reads(s).preview("e".repeat(64))).toBe(bytes);
    expect(await reads(s).preview("f".repeat(64))).toBeNull();
  });
});

// (wiring audit 2, D15): an agent's rule.draft opens in the wizard. The read is the newest agents result's harden row
// of that id; what it hands over is the typed structure only, which the route re-validates and the keeper then fills
// in.
describe("the wizard opens an agent's rule draft", () => {
  const T0 = Date.parse("2026-10-21T04:00:00Z");
  const RUN_OLD = ulid(T0);
  const RUN_NEW = ulid(T0 + 86_400_000);
  const RUN_HOURLY = ulid(T0 + 86_400_000 + 3_600_000);
  const DRAFT = {
    kind: "rule.draft",
    over: "asset",
    asset_kind: "s3.bucket",
    combine: "all",
    conds: [{ field: "PublicAccessBlockConfiguration.BlockPublicAcls", op: "eq" }],
    because: ["s1"],
  };
  const row = (id: string, kind = "rule.draft") => ({ id, kind, rule_draft: DRAFT });
  const result = (runId: string, harden: unknown[]) =>
    new TextEncoder().encode(JSON.stringify({ v: 1, run_id: runId, harden }));
  const ID_NEW = "a".repeat(64);
  const ID_OLD = "b".repeat(64);

  function store(): Store {
    const s = new Store();
    s.runs = [
      { run_id: RUN_OLD, manifest: true },
      { run_id: RUN_NEW, manifest: true },
      // An hourly run writes no agents result: the read passes over it to the newest result there is.
      { run_id: RUN_HOURLY, manifest: true },
    ];
    s.objects.set(stateKeys.agentRun(s.scope, RUN_OLD), result(RUN_OLD, [row(ID_OLD)]));
    s.objects.set(
      stateKeys.agentRun(s.scope, RUN_NEW),
      result(RUN_NEW, [row(ID_NEW), row("c".repeat(64), "posture.fix")]),
    );
    return s;
  }
  const at = (s: Store) =>
    ruleWizardReads({ store: s, instanceId: "wardensec", clock: () => new Date(T0 + 2 * 86_400_000) });

  it("hands over the draft structure of the row the newest agents result holds under that id", async () => {
    expect(await at(store()).ruleDraft?.(ID_NEW)).toEqual(DRAFT);
  });

  it("finds nothing in an older result, for another kind of row, for an id never written, or for a malformed id", async () => {
    const reads = at(store());
    expect(await reads.ruleDraft?.(ID_OLD)).toBeNull();
    expect(await reads.ruleDraft?.("c".repeat(64))).toBeNull();
    expect(await reads.ruleDraft?.("d".repeat(64))).toBeNull();
    expect(await reads.ruleDraft?.("../x")).toBeNull();
  });

  it("is null when no agents result can be read: absent, not JSON, or a result without rows", async () => {
    const s = store();
    s.objects.clear();
    expect(await at(s).ruleDraft?.(ID_NEW)).toBeNull();
    s.objects.set(stateKeys.agentRun(s.scope, RUN_NEW), new TextEncoder().encode("not json"));
    expect(await at(s).ruleDraft?.(ID_NEW)).toBeNull();
    s.objects.set(stateKeys.agentRun(s.scope, RUN_NEW), new TextEncoder().encode('{"v":1}'));
    expect(await at(s).ruleDraft?.(ID_NEW)).toBeNull();
  });
});
