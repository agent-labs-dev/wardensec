import { existsSync, readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { emberHash } from "../src/embers/registry.js";
import { ACCT, context, type Ev, event, T0, uuid } from "../src/lane/rules/__fixtures__/lane.js";
import { evaluate, LANE_RULE_IDS, type LaneRuleId } from "../src/lane/rules/index.js";
import { LaneWindow } from "../src/lane/window.js";
import { RECON_SERVICES } from "../src/model/lane-forward.js";
import {
  byteOrder,
  DetectionError,
  type DetectionSources,
  type ReplayScores,
} from "../src/release/derive/detection.js";
import { chartManifests } from "../src/release/derive/render.js";
import { isTemplate, RELEASE_FILES_V2 } from "../src/release/files.js";
import { HAND_SCAN } from "../src/replay/hand-scan.js";
import { replay } from "../src/replay/scenario.js";
import { STOLEN_KEY } from "../src/replay/stolen-key.js";
import { FIELD_TABLE, FIELDS_SHA256 } from "../src/rules/custom/fields.js";
import { fieldLines } from "../src/rules/custom/upgrade.js";
import { RULES } from "../src/rules/index.js";
import { READINESS } from "../src/rules/posture/readiness.js";

// `detection.json`: every detector the release deploys, by name and content hash — CloudWatch alarms, metric filters
// and their patterns, EventBridge rules and their patterns, the admission policies and their bindings — every rule id
// with the hash of its module under src/rules/**, the replay scoreboard (the scenario steps this release catches), the
// hash of each organisation-policy statement, and the WDC1 field table (its rule-fields.json hash and one line per
// field and enum value).

export const SCENARIOS = [STOLEN_KEY, HAND_SCAN] as const;

/** The steps each replay scenario catches, as `<scenario>/<step>`, by running the rule engine over it. */
export function scoreboard(): string[] {
  return SCENARIOS.flatMap((s) =>
    replay(s)
      .steps.filter((x) => x.detected && !("gap" in x.expected) && !("silent" in x.expected))
      .map((x) => `${s.id}/${x.id}`),
  ).sort(byteOrder);
}

// Compare elapsed event time on the replay clock. Wall time on the builder is neither reproducible nor delivery latency.
export function replayScores(epoch: number): ReplayScores {
  const salt = "ab".repeat(32);
  const role = `arn:aws:iam::${ACCT}:role/ops/BreakGlass`;
  const cases: Record<LaneRuleId, Ev[]> = {
    "LR-01": [{ name: "StopLogging", source: "cloudtrail.amazonaws.com" }],
    "LR-02": [{ name: "AssumeRole", source: "sts.amazonaws.com", rp: { roleArn: role } }],
    "LR-03": [{ name: "CreateLoginProfile", rp: { userName: "sample" } }],
    "LR-04": Array.from({ length: 3 }, (_, i) => ({ name: "CreateUser", rp: { userName: `sample-${i}` } })),
    "LR-05": [
      {
        name: "AttachUserPolicy",
        rp: { userName: "sample", policyArn: "arn:aws:iam::aws:policy/AdministratorAccess" },
      },
    ],
    "LR-06": [
      {
        name: "ModifyImageAttribute",
        source: "ec2.amazonaws.com",
        rp: { launchPermission: { add: { items: [{ group: "all" }] } } },
      },
    ],
    "LR-07": [
      {
        name: "RunInstances",
        source: "ec2.amazonaws.com",
        rp: { instanceType: "p5.48xlarge", instancesSet: { items: [{ minCount: 1, maxCount: 1 }] } },
      },
    ],
    "LR-08": [
      {
        name: "CreateUser",
        who: { type: "Root", principalId: ACCT, arn: `arn:aws:iam::${ACCT}:root`, accountId: ACCT },
        rp: { userName: "sample" },
      },
    ],
    "LR-09": ["us-east-1", "us-east-2", "us-west-1", "us-west-2", "eu-west-1", "eu-west-2"].map((region) => ({
      name: "CreateTags",
      source: "ec2.amazonaws.com",
      region,
    })),
    "LR-10": Object.entries(RECON_SERVICES).flatMap(([source, { actions }]) =>
      actions.map((name) => ({ source, name, readOnly: true })),
    ),
    "LR-11": [{ name: "DeleteRolePolicy", rp: { roleName: "app", policyName: "WardensecFence-0123456789ab" } }],
    "LR-12": [{ name: "CreateTags", source: "ec2.amazonaws.com" }],
    "LR-13": [{ name: "DeleteModelInvocationLoggingConfiguration", source: "bedrock.amazonaws.com" }],
  };
  return {
    date: new Date(epoch * 1000).toISOString().slice(0, 10),
    basis: "simulated event time",
    scenarios: SCENARIOS.map((s) => {
      const result = replay(s);
      const times = (s.input().events ?? []).map((e) => Date.parse(e.time));
      return {
        id: s.id,
        outcome: result.errors.length === 0 && result.steps.every((step) => step.held) ? "passed" : "failed",
        span_ms: times.length ? Math.max(...times) - Math.min(...times) : 0,
        detected: result.detected,
        expected: result.expected,
      };
    }),
    live: LANE_RULE_IDS.map((id) => {
      const w = new LaneWindow();
      const ctx = context({
        networkBaseline: () => "new",
        embers: { salt, watch: [{ kind: "role", h: emberHash(salt, "role", role) }] },
      });
      const first = cases[id].findIndex((e, i) =>
        evaluate(event({ ...e, id: uuid(i + 1), at: T0 + i * 1000 }), w, ctx).some((hit) => hit.rule === id),
      );
      return {
        id,
        outcome: first < 0 ? "missed" : "detected",
        first_hit_ms: first < 0 ? null : first * 1000,
        score: first < 0 ? 0 : 1,
      };
    }),
  };
}

/** Read every source from the repository at `root`. */
export function detectionSources(root: URL, epoch?: number): DetectionSources<Buffer> {
  const read = (rel: string) => readFileSync(new URL(rel, root));
  const templates = RELEASE_FILES_V2.filter(isTemplate)
    .filter((f) => existsSync(new URL(`infra/cloudformation/${f}`, root)))
    .map((name) => ({ name, bytes: read(`infra/cloudformation/${name}`) }));
  const manifests = chartManifests(fileURLToPath(new URL("charts/wardensec/", root)));
  const modules = new Map<string, string>();
  for (const pack of readdirSync(new URL("src/rules/", root), { withFileTypes: true })) {
    // src/rules/clauses/ holds the order clauses the verifier shares with a rule (defend 3.x), never a rule module.
    if (!pack.isDirectory() || pack.name.startsWith("_") || pack.name === "clauses") continue;
    for (const f of readdirSync(new URL(`src/rules/${pack.name}/`, root))) {
      const m = /^(V-\d{3}[a-z]?)\.ts$/.exec(f);
      if (m === null) continue;
      if (modules.has(m[1] as string)) throw new DetectionError(`${m[1]}: two modules`);
      modules.set(m[1] as string, `src/rules/${pack.name}/${f}`);
    }
  }
  const ids = new Set(RULES.map((r) => r.id as string));
  for (const id of modules.keys())
    if (!ids.has(id)) throw new DetectionError(`${id}: a module no registered rule names`);
  const rules = [...ids].map((id) => {
    const module = modules.get(id);
    if (module === undefined) throw new DetectionError(`${id}: no module under src/rules`);
    return { id, module, bytes: read(module) };
  });
  const orgPolicies = readdirSync(new URL("infra/org/", root))
    .filter((f) => /^(scp|rcp)-[a-z0-9-]+\.json$/.test(f))
    .sort(byteOrder)
    .map((name) => ({ name, bytes: read(`infra/org/${name}`) }));
  // The WDC1 field table: fields_sha256 is rule-fields.json's hash, and each field a written rule may read is a line,
  // so removing or narrowing one is a detection shrink in the gate's derived delta.
  const fields = { sha256: FIELDS_SHA256, lines: fieldLines(FIELD_TABLE) };
  return {
    templates,
    manifests,
    rules,
    ...(epoch === undefined ? {} : { replay: replayScores(epoch) }),
    scoreboard: scoreboard(),
    orgPolicies,
    readiness: READINESS,
    fields,
  };
}

export {
  ADMISSION_KINDS,
  DETECTOR_TYPES,
  DetectionError,
  type DetectionSources,
  detectionJson,
} from "../src/release/derive/detection.js";
