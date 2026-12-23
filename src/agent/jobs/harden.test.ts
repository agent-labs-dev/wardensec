import { describe, expect, it } from "vitest";
import { buildEvidenceStore, type EvidenceStoreInput } from "../../intel/store.js";
import { callIdOf } from "../../model/__fixtures__/call-id.js";
import { event, evidence, finding, RUN_ID, T0, T1 } from "../../model/__fixtures__/samples.js";
import { HardenRecord } from "../../model/agents-result.js";
import { type Finding, findingIdFor, fingerprintFor } from "../../model/finding.js";
import type { TokHandle } from "../../quarantine/types.js";
import { FIX_TEMPLATE_IDS, fixCovers, renderFix } from "../../render/fix-templates.js";
import { shadowReplay } from "../../run/agents/step.js";
import { LOCK, scriptedRun } from "./__fixtures__/world.js";
import {
  admitHarden,
  type FixCatalog,
  hardenCandidates,
  hardenItem,
  suppressionRows,
  type TightenCatalog,
} from "./harden.js";
import type { SuppressionProposal } from "./triage.js";

// acceptance: HARDEN's proposal kinds, each confirmed by code as its kind requires; fix templates rendered by code from
// exact ids; rows ranked by code; tightenings only with code's replay count.

function fnd(n: number, rule: string, over: Partial<Finding>): Finding {
  const fingerprint = fingerprintFor(rule as Finding["rule_id"], 1, [`h-${n}`]);
  return {
    ...finding(),
    finding_id: findingIdFor(fingerprint),
    fingerprint,
    rule_id: rule as Finding["rule_id"],
    ...over,
  };
}
const instance = (h: string) =>
  [{ handle: h, type: "AWS::EC2::Instance", asset_class: "none" }] as Finding["resources"];
const IMDS_1 = fnd(1, "V-013", {
  mode: "state",
  remediation_template: "R-12",
  resources: instance("res-1"),
  exposure: { internet: true, external_principal: false },
});
const IMDS_2 = fnd(2, "V-013a", { mode: "state", remediation_template: "R-12", resources: instance("res-2") });
const BUCKET = fnd(3, "V-015", {
  mode: "state",
  remediation_template: "R-13",
  resources: [{ handle: "res-3", type: "AWS::S3::Bucket", asset_class: "none" }] as Finding["resources"],
  first_seen: "2026-08-01T00:00:00Z",
});
const ACTIVITY = fnd(4, "V-004", {});
const RESOLVED = fnd(5, "V-013", {
  mode: "state",
  remediation_template: "R-12",
  resources: instance("res-5"),
  state: "RESOLVED",
  resolved_at: T1,
});
// A rule in shadow (policy/shadow.ts): stored, shown as "would have fired", never an item.
const SHADOWED = fnd(6, "V-013", {
  mode: "state",
  remediation_template: "R-12",
  resources: instance("res-6"),
  state: "SHADOW",
  first_seen: "2026-09-01T00:00:00Z",
});
const STORE = buildEvidenceStore({
  run_id: RUN_ID,
  profile: "full",
  aws_now: T1,
  horizon: T0,
  evidence: [evidence()],
  events: [event()],
  findings: [IMDS_1, IMDS_2, BUCKET, ACTIVITY, RESOLVED, SHADOWED],
  history: { baseline: [], resolved: [] },
  aggregates: null,
  coverage: { receipts: [], controls: [], regions_by_account: {}, clusters: [] },
} as unknown as EvidenceStoreInput);

const FIXES: FixCatalog = { ids: FIX_TEMPLATE_IDS, covers: (t, f) => fixCovers(t, f) };
const TIGHTEN: TightenCatalog = {
  settings: ["rules.shadow_days"],
  tighter: (s, v) => s === "rules.shadow_days" && Number.isInteger(v) && v >= 1 && v < 7,
  replay: (_s, v) => (v >= 3 ? 2 : null),
};
const RANK = { exploited: [] };
const W = ["s1"];
const why = [{ text: "x", cites: W }];

describe("fix templates (render/fix-templates.ts)", () => {
  it("cover a finding only by rule, remediation and resource type", () => {
    expect(fixCovers("imdsv2_required", IMDS_1)).toBe(true);
    expect(fixCovers("imdsv2_required", BUCKET)).toBe(false);
    expect(fixCovers("s3_block_public_access", BUCKET)).toBe(true);
    expect(fixCovers("nope", IMDS_1)).toBe(false);
  });

  it("render the fix from exact ids AWS wrote, and nothing when any id is not of its shape", () => {
    const r = renderFix("imdsv2_required", [
      "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc12345def67890",
      "arn:aws:ec2:us-east-1:123456789012:instance/i-0123456789abcdef0",
    ]);
    expect(r?.title).toBe("Require IMDSv2 on 2 instances");
    expect(r?.steps[0]).toBe(
      "aws ec2 modify-instance-metadata-options --instance-id i-0123456789abcdef0 --http-tokens required",
    );
    expect(r?.undo).toContain("optional");
    expect(renderFix("imdsv2_required", ["arn:aws:ec2:us-east-1:123456789012:instance/i-0abc; rm -rf /"])).toBeNull();
    expect(renderFix("s3_block_public_access", ["arn:aws:s3:::Bad_Bucket"])).toBeNull();
    expect(renderFix("imdsv2_required", [])).toBeNull();
  });
});

describe("HARDEN's candidates and admission", () => {
  it("looks only at open posture findings, in code's order", () => {
    const c = hardenCandidates(STORE, RANK).map((f) => f.finding_id);
    expect(c).toEqual([IMDS_1.finding_id, BUCKET.finding_id, IMDS_2.finding_id]);
  });

  it("keeps a posture.fix only when the template covers every finding it claims", () => {
    const candidates = hardenCandidates(STORE, RANK);
    const { rows, drops } = admitHarden(
      [
        {
          kind: "posture.fix",
          template: "imdsv2_required",
          findings: [IMDS_1.finding_id, IMDS_2.finding_id],
          because: W,
          why,
        },
        {
          kind: "posture.fix",
          template: "imdsv2_required",
          findings: [IMDS_1.finding_id, BUCKET.finding_id],
          because: W,
          why,
        },
        { kind: "posture.fix", template: "imdsv2_required", findings: [RESOLVED.finding_id], because: W, why },
        { kind: "posture.fix", template: "made_up", findings: [IMDS_1.finding_id], because: W, why },
        {
          kind: "posture.fix",
          template: "imdsv2_required",
          findings: [IMDS_2.finding_id, IMDS_1.finding_id],
          because: W,
          why,
        },
      ],
      candidates,
      FIXES,
      TIGHTEN,
      RANK,
    );
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ kind: "posture.fix", template: "imdsv2_required", provenance: "model" });
    expect(rows[0]?.findings).toEqual([IMDS_1.finding_id, IMDS_2.finding_id].sort());
    expect(rows[0]?.rank.internet).toBe(true);
    expect(drops).toEqual({ uncovered: 1, not_candidate: 1, unknown_template: 1, duplicate: 1 });
  });

  it("keeps a tightening only inside its range, in the tightening direction, and with code's replay count", () => {
    const { rows, drops } = admitHarden(
      [
        { kind: "rule.tighten", rule: "V-013", setting: "rules.shadow_days", value: 3, because: W, why },
        { kind: "rule.tighten", rule: "V-013", setting: "rules.shadow_days", value: 2, because: W, why },
        { kind: "rule.tighten", rule: "V-013", setting: "rules.shadow_days", value: 30, because: W, why },
        { kind: "rule.tighten", rule: "V-013", setting: "rules.min_reviews", value: 1, because: W, why },
      ],
      [],
      FIXES,
      TIGHTEN,
      RANK,
    );
    expect(rows.map((r) => [r.setting, r.value, r.replay_count])).toEqual([["rules.shadow_days", 3, 2]]);
    expect(drops).toEqual({ no_replay: 1, not_tighter: 1, unknown_setting: 1 });
  });

  it("drops a family instance it cannot confirm and a suppression HARDEN may not make", () => {
    const { rows, drops } = admitHarden(
      [
        { kind: "rule.instance", rule: "V-015", subject: "res-3", because: W, why },
        { kind: "suppression", rule: "V-013", subject: "res-1", expires_days: 7, because: W, why },
      ],
      hardenCandidates(STORE, RANK),
      FIXES,
      TIGHTEN,
      RANK,
    );
    expect(rows).toEqual([]);
    expect(drops).toEqual({ no_predicate: 1, not_harden: 1 });
  });

  it("ranks TRIAGE's suppression rows beside them, by the findings they would quiet, subject as a keyed hash", () => {
    const p: SuppressionProposal = {
      provenance: "model",
      unit_key: "k",
      finding_set_sha256: "a".repeat(64) as SuppressionProposal["finding_set_sha256"],
      rule_id: "V-013",
      subject: "res-1",
      expires_days: 7,
      because: ["s1"],
      contested: true,
      counter: [],
      requires_counter_ack: true,
    };
    const rows = suppressionRows([p], STORE, RANK, (h) => (h === "res-1" ? "1".repeat(32) : undefined));
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ kind: "suppression", subject_h: "1".repeat(32), contested: true });
    expect(rows[0]?.findings).toEqual([IMDS_1.finding_id]);
    expect(JSON.stringify(rows)).not.toContain("res-1");
  });
});

describe("a contested suppression row carries the kinds of its counter-facts", () => {
  const base: SuppressionProposal = {
    provenance: "model",
    unit_key: "k",
    finding_set_sha256: "a".repeat(64) as SuppressionProposal["finding_set_sha256"],
    rule_id: "V-013",
    subject: "res-1",
    expires_days: 7,
    because: ["s1"],
    contested: true,
    counter: [{ kind: "query" }, { kind: "first_use" }, { kind: "query" }],
    requires_counter_ack: true,
  };
  const keyOf = (h: string) => (h === "res-1" ? "1".repeat(32) : undefined);

  it("lists each kind once, in order, and the record schema takes the row", () => {
    const [row] = suppressionRows([base], STORE, RANK, keyOf);
    expect(row?.counter).toEqual(["first_use", "query"]);
    expect(HardenRecord.safeParse(row).success).toBe(true);
  });

  it("leaves the field off when nothing was confirmed against the proposal", () => {
    const [row] = suppressionRows(
      [{ ...base, contested: false, counter: [], requires_counter_ack: false }],
      STORE,
      RANK,
      keyOf,
    );
    expect(row).not.toHaveProperty("counter");
  });
});

describe("hardenItem: one HARDEN item through the runtime and the gates", () => {
  const toks = new Map<string, TokHandle>();
  const table = {
    has: (x: string) => ["res-1", "res-2", "res-3", "user-7"].includes(x),
    token: (raw: string) => {
      const t = toks.get(raw) ?? (`tok-${toks.size + 1}` as TokHandle);
      toks.set(raw, t);
      return t;
    },
  };
  const deps = (turns: unknown[], model: string | null = callIdOf(LOCK, "hunt")) => {
    const { run, router, sent } = scriptedRun(turns);
    return {
      sent,
      run,
      d: {
        run,
        router,
        store: STORE,
        table,
        principals: 4,
        rng: () => 0.5,
        model: model === null ? null : { model, mode: "tool" as const },
        tools: () => ({ query: async () => ({ ok: false }) as const, read: async () => ({ ok: false }) as const }),
        fixes: FIXES,
        tighten: TIGHTEN,
        rank: RANK,
      },
    };
  };

  it("admits the grouping code confirms and the tightening code can replay, on the hunt role", async () => {
    const turn = {
      queries: [],
      reads: [],
      claims: [],
      proposals: [
        {
          kind: "posture.fix",
          template: "imdsv2_required",
          findings: [IMDS_1.finding_id, IMDS_2.finding_id],
          because: ["s1"],
        },
        { kind: "rule.tighten", rule: "V-013", setting: "rules.shadow_days", value: 3, because: ["s2"] },
      ],
      done: true,
    };
    const { d, sent, run } = deps([turn]);
    const out = await hardenItem(d);
    expect(sent).toEqual([callIdOf(LOCK, "hunt")]);
    expect(out.rows.map((r) => r.kind).sort()).toEqual(["posture.fix", "rule.tighten"]);
    expect(run.block().jobs).toEqual([{ job: "harden", items: 1, turns: 1 }]);
  });

  it("lets the gate drop a template the release does not have, and makes no call without a model", async () => {
    const turn = {
      queries: [],
      reads: [],
      claims: [],
      proposals: [{ kind: "posture.fix", template: "made_up", findings: [IMDS_1.finding_id], because: ["s1"] }],
      done: true,
    };
    const { d } = deps([turn]);
    expect((await hardenItem(d)).rows).toEqual([]);
    const off = deps([turn], null);
    expect((await hardenItem(off.d)).rows).toEqual([]);
    expect(off.sent).toEqual([]);
  });
});

describe("code's replay of a tightened shadow (run/agents/step.ts shadowReplay)", () => {
  it("counts the shadowed findings a shorter shadow would already have raised", () => {
    const now = Date.parse(T1);
    expect(shadowReplay(STORE, now, 3)).toBe(1);
    expect(shadowReplay(STORE, now, 30)).toBe(0);
  });
});
