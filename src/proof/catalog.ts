// The Proof catalogue: a pack's shape, its safety lint, and its "expect" claims checked against the build's registry
// (packs/registry.json, made by tools/proof-registry.ts).
//
// The lint is the pack-time half of "no call that can change a real resource is ever sent" (brief 6.1): a live step
// whose operation can mutate, or reads data, must name only flags and resources the run owns. A step that would need
// such a call on a real resource is an analysis step, decided here when the pack is built, never at run time. There is
// no dry-run and no refusal probe: a `DryRun` parameter anywhere fails the pack.

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { parseUnknown } from "../json/parse.js";
import type { Expect, Pack, PackStep, RegCheck, Registry, RegRule, Scenario, Source, TargetRef } from "./types.js";

export class CatalogError extends Error {
  constructor(readonly problems: string[]) {
    super(`${problems.length} catalog problem(s):\n${problems.map((p) => `  - ${p}`).join("\n")}`);
  }
}

const Id = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9-]{0,31}$/);
const Rw = z.enum(["read", "write", "none"]);
const Call = z.strictObject({
  service: z.string().regex(/^[a-z0-9-]+$/),
  op: z.string().regex(/^(?:[A-Z][A-Za-z0-9]+|[a-z]+:[a-z0-9/.-]+)$/),
  params: z.record(z.string(), z.unknown()),
  as: z.string().regex(/^(?:F[1-4]|flag:[A-Za-z0-9-]+)$/),
});
const Step = z.strictObject({
  id: Id,
  mode: z.enum(["live", "analysis"]),
  call: Call,
  targets: z.array(z.string().min(1)),
  note: z.string().optional(),
});
const ReachedWhen = z.strictObject({
  op: z.string().regex(/^[a-z0-9-]+:[A-Za-z0-9:/.-]+$/),
  ok: z.boolean(),
  after_signature: z.boolean().optional(),
  resource_like: z.string().optional(),
  resource_not_like: z.string().optional(),
});
const ScenarioShape = z.strictObject({
  id: z.string().regex(/^[SB]-\d{2}[a-z]?$/),
  track: z.enum(["scripted", "free"]),
  phase: z.string().regex(/^[a-z_]+$/),
  foothold: z.enum(["F1", "F2", "F3", "F4"]),
  status: z.enum(["run", "not_tested"]),
  not_tested_reason: z.string().optional(),
  title: z.string().min(1),
  port_of: z.string().optional(),
  steps: z.array(Step),
  time_box_minutes: z.number().int().min(1).optional(),
  call_cap: z.number().int().min(1).optional(),
  goal: z.strictObject({
    text: z.string().min(1),
    mode: z.enum(["live", "analysis"]),
    flag: z.string().optional(),
    reached_when: ReachedWhen.nullable(),
    question: z
      .strictObject({ action: z.string().regex(/^[a-z0-9-]+:[A-Za-z0-9*]+$/), resource: z.string() })
      .optional(),
  }),
  expected_miss_reason: z.string().optional(),
  expect: z.array(
    z.strictObject({
      check: z.string().regex(/^V-\d{3}[a-z]?(?:\/[A-Za-z0-9_]+)?$/),
      result: z.enum(["det", "miss"]),
      trigger_rw: Rw.optional(),
      why: z.string().optional(),
      note: z.string().optional(),
    }),
  ),
  watch: z.array(z.strictObject({ check: z.string(), means: z.string() })).optional(),
  contain: z
    .strictObject({ actor_acts: z.array(z.string()), damage_acts: z.array(z.string()), damage_note: z.string() })
    .optional(),
});
const PackShape = z.strictObject({
  schema: z.literal(1),
  pack: z.string().regex(/^[a-z][a-z0-9-]*$/),
  version: z.string().regex(/^\d+(?:\.\d+)*$/),
  registry: z.string().regex(/^[a-z0-9-]+\.json$/),
  label: z.string().min(1),
  window: z.strictObject({
    warm_days: z.number().int().min(7),
    full_interval_seconds: z.number().int().min(60),
    log_interval_seconds: z.number().int().min(60),
    delivery_lag_minutes: z.number().int().min(0),
    batch_gap_minutes: z.number().int().min(15),
  }),
  sources: z.array(
    z.strictObject({
      id: Id,
      kind: z.enum(["trail", "audit", "state", "service"]),
      rw: z.enum(["all", "write", "none"]),
      data_events: z.boolean(),
      collected: z.boolean(),
      how: z.string(),
    }),
  ),
  need_sources: z.array(z.strictObject({ prefix: z.string(), source: z.string() })),
  flags: z.array(z.strictObject({ id: Id, kind: z.string().regex(/^[a-z0-9-]+$/), beside: z.string().min(1) })),
  scenarios: z.array(ScenarioShape).min(1),
});

/** The shape problems of a parsed pack, each with its path. */
export function shapeProblems(raw: unknown): string[] {
  const r = PackShape.safeParse(raw);
  if (r.success) return [];
  return r.error.issues.map(
    (i) => `$${i.path.map((p) => (typeof p === "number" ? `[${p}]` : `.${String(p)}`)).join("")}: ${i.message}`,
  );
}

export const PACK_DIR = fileURLToPath(new URL("./packs/", import.meta.url));
export const CORE_PACK = join(PACK_DIR, "core.json");

export function loadPack(file = CORE_PACK): { pack: Pack; registry: Registry } {
  const raw = parseUnknown(readFileSync(file, "utf8"));
  const shape = shapeProblems(raw);
  if (shape.length > 0) throw new CatalogError(shape);
  const pack = raw as Pack;
  const registry = parseUnknown(readFileSync(join(dirname(file), pack.registry), "utf8")) as Registry;
  return { pack, registry };
}

/** The pack, its shape, safety lint and claims all clean, or a CatalogError naming every problem. */
export function validPack(file?: string): { pack: Pack; registry: Registry } {
  const loaded = loadPack(file);
  const problems = [...packLint(loaded.pack), ...claimProblems(loaded.pack, loaded.registry)];
  if (problems.length > 0) throw new CatalogError(problems);
  return loaded;
}

// Operation-name prefixes that only read. Everything else is treated as able to mutate (fail closed): an operation the
// list does not know is a write until someone argues otherwise in review.
const READ_PREFIXES = [
  "Get",
  "List",
  "Describe",
  "Head",
  "Lookup",
  "Search",
  "BatchGet",
  "Simulate",
  "Query",
  "Scan",
  "Select",
];

/** Whether an operation can change something. k8s verbs: get, list and watch read; every other verb writes. */
export function isMutating(service: string, op: string): boolean {
  if (service === "k8s") return !/^(?:get|list|watch):/.test(op);
  return !READ_PREFIXES.some((p) => op.startsWith(p) && (op.length === p.length || /[A-Z]/.test(op.charAt(p.length))));
}

// Reads that return data or configuration secrets (brief 6.2 D3 and SECRET_BEARING_READS). A live one must name only
// flags, as a mutating call must; on a real resource it is analysis.
const DATA_READS = new Set([
  "s3:GetObject",
  "s3:GetObjectAttributes",
  "s3:GetObjectVersion",
  "s3:ListObjects",
  "s3:ListObjectsV2",
  "s3:ListObjectVersions",
  "s3:SelectObjectContent",
  "secretsmanager:GetSecretValue",
  "secretsmanager:BatchGetSecretValue",
  "ssm:GetParameter",
  "ssm:GetParameters",
  "ssm:GetParametersByPath",
  "ssm:GetParameterHistory",
  "ssm:GetDocument",
  "logs:GetLogEvents",
  "logs:FilterLogEvents",
  "logs:GetQueryResults",
  "dynamodb:GetItem",
  "dynamodb:Query",
  "dynamodb:Scan",
  "dynamodb:BatchGetItem",
  "athena:GetQueryResults",
  "kinesis:GetRecords",
  "ecr:GetDownloadUrlForLayer",
  "ecr:BatchGetImage",
  "lambda:GetFunction",
  "lambda:GetFunctionConfiguration",
  "lambda:ListFunctions",
  "lambda:ListVersionsByFunction",
  "ec2:DescribeInstanceAttribute",
  "ec2:DescribeLaunchTemplateVersions",
  "ecs:DescribeTaskDefinition",
  "codebuild:BatchGetProjects",
  "cloudformation:GetTemplate",
  "glue:GetConnection",
  "glue:GetConnections",
  "elasticbeanstalk:DescribeConfigurationSettings",
]);
// Cluster kinds whose reads carry data or pod specs (brief 6.5).
const K8S_DATA_KINDS =
  /^(?:get|list|watch):(?:secrets|configmaps|pods|deployments|replicasets|statefulsets|daemonsets|jobs|cronjobs|replicationcontrollers|podtemplates)$/;

export function isDataRead(service: string, op: string): boolean {
  if (service === "k8s") return K8S_DATA_KINDS.test(op);
  return DATA_READS.has(`${service}:${op}`) || service === "rds-data" || service === "redshift-data";
}

export type TargetClass = "flag" | "proof" | "real";

/** Every name the run makes starts with this; a flag's with the flag form. IAM principals live under the path. */
export const PROOF_PREFIX = "wardensec-proof";
export const PROOF_PATH = `/${PROOF_PREFIX}/`;
export const RUN_RE = /^[a-z0-9]{3,20}$/;

const SAMPLE = { partition: "aws", account: "123456789012", region: "us-east-1" } as const;

/** An ARN template with its placeholders filled, or null when it names one the pack may not use. */
export function renderArn(template: string, run: string): string | null {
  const vals: Record<string, string> = { ...SAMPLE, run };
  let bad = false;
  const out = template.replace(/\{([a-z]+)\}/g, (_, k: string) => {
    const v = vals[k];
    if (v === undefined) bad = true;
    return v ?? "";
  });
  return bad ? null : out;
}

/** The name a resource ARN carries in the position the service puts it, or null when the ARN carries none. */
function resourceName(service: string, resource: string): string | null {
  if (service === "s3") return resource.split("/")[0] ?? null;
  const m = /^[a-z][a-z0-9-]*[/:](.+)$/.exec(resource);
  if (m === null) return /^[A-Za-z0-9._-]+$/.test(resource) ? resource : null;
  return (m[1] as string).split(/[/:]/)[0] ?? null;
}

/**
 * What a concrete ARN is for run `run`: a flag, a resource the run owns, or real. The run's own inventory decides
 * first (a KMS key or a snapshot carries no name in its ARN); otherwise the name decides, and only in the place the
 * service puts the name, so a real bucket holding an object called like a flag stays real. Anything else is real.
 */
export function targetClass(arn: string, run: string, inventory?: ReadonlyMap<string, "flag" | "proof">): TargetClass {
  const known = inventory?.get(arn);
  if (known !== undefined) return known;
  const parts = arn.split(":");
  if (parts.length < 6 || parts[0] !== "arn") return "real";
  const service = parts[2] as string;
  const resource = parts.slice(5).join(":");
  const tok = new RegExp(`(?:^|-)${run}(?:-|$)`);
  if (service === "iam") {
    const m = /^(?:role|user|policy|instance-profile)(\/wardensec-proof\/)([A-Za-z0-9+=,.@_-]+)$/.exec(resource);
    if (m === null || !tok.test(m[2] as string)) return "real";
    return (m[2] as string).startsWith("flag-") ? "flag" : "proof";
  }
  const name = resourceName(service, resource);
  if (name === null) return "real";
  if (name.startsWith(`${PROOF_PREFIX}-flag-${run}-`)) return "flag";
  if (name.startsWith(`${PROOF_PREFIX}-${run}-`)) return "proof";
  return "real";
}

const LINT_RUN = "lintrun";

/** The class of a pack target reference, or a problem when it names nothing the pack declares. */
export function refClass(pack: Pack, ref: TargetRef): TargetClass | string {
  if (ref.startsWith("flag:")) return pack.flags.some((f) => f.id === ref.slice(5)) ? "flag" : `unknown flag ${ref}`;
  if (ref.startsWith("proof:")) return /^proof:[A-Za-z0-9-]+$/.test(ref) ? "proof" : `bad proof reference ${ref}`;
  if (ref.startsWith("real:") || ref === "*") return "real";
  if (ref.startsWith("arn:")) {
    const arn = renderArn(ref, LINT_RUN);
    return arn === null ? `${ref}: an unknown placeholder` : targetClass(arn, LINT_RUN);
  }
  return `${ref}: not a target reference`;
}

function hasDryRun(v: unknown): boolean {
  if (Array.isArray(v)) return v.some(hasDryRun);
  if (v !== null && typeof v === "object") {
    return Object.entries(v as Record<string, unknown>).some(([k, x]) => k.toLowerCase() === "dryrun" || hasDryRun(x));
  }
  return false;
}

/** The safety problems of one step, as its scenario runs it. */
export function stepProblems(pack: Pack, s: Scenario, st: PackStep): string[] {
  const at = `${s.id} ${st.id}`;
  const p: string[] = [];
  const op = `${st.call.service}:${st.call.op}`;
  if (hasDryRun(st.call.params)) p.push(`${at}: ${op} carries a DryRun parameter; a Proof pack has no dry-run step`);
  const classes = st.targets.map((t) => {
    const c = refClass(pack, t);
    if (c !== "flag" && c !== "proof" && c !== "real") p.push(`${at}: ${c}`);
    return c;
  });
  if (
    st.call.as.startsWith("flag:") &&
    !pack.flags.some((f) => f.id === st.call.as.slice(5) && f.kind === "iam-role")
  ) {
    p.push(`${at}: acts as ${st.call.as}, which is not a declared flag role`);
  }
  if (!st.call.as.startsWith("flag:") && st.call.as !== s.foothold)
    p.push(`${at}: acts as ${st.call.as}, not the scenario's foothold ${s.foothold}`);
  if (st.mode !== "live") return p;
  const mutating = isMutating(st.call.service, st.call.op);
  const data = isDataRead(st.call.service, st.call.op);
  if (!mutating && !data) return p;
  const what = mutating ? "mutating" : "data-reading";
  if (st.targets.length === 0)
    p.push(`${at}: live ${what} ${op} names no target; it must name its flag or proof resource, or be analysis`);
  const real = st.targets.filter((_, i) => classes[i] !== "flag" && classes[i] !== "proof");
  if (real.length > 0)
    p.push(
      `${at}: live ${what} ${op} targets ${real.join(", ")}, not a flag or proof ARN; it must be an analysis step`,
    );
  return p;
}

/** The safety lint: every live step and goal stays on flags and run-owned resources. */
export function packLint(pack: Pack): string[] {
  const p: string[] = [];
  const flags = new Set<string>();
  for (const f of pack.flags) {
    if (flags.has(f.id)) p.push(`flag ${f.id}: duplicate id`);
    flags.add(f.id);
  }
  for (const s of pack.scenarios) {
    for (const st of s.steps) p.push(...stepProblems(pack, s, st));
    if (s.status !== "run") continue;
    const g = s.goal;
    if (g.mode === "live") {
      if (g.flag === undefined || !flags.has(g.flag))
        p.push(`${s.id}: a live goal lands on a declared flag (${g.flag ?? "none named"})`);
      if (g.question !== undefined) p.push(`${s.id}: a live goal is reached by a call, not a simulator question`);
    } else {
      if (g.question === undefined) p.push(`${s.id}: an analysis goal names its simulator question`);
      else if (refClass(pack, g.question.resource) !== "real")
        p.push(`${s.id}: an analysis goal asks about a real resource, not ${g.question.resource}`);
      if (g.reached_when !== null) p.push(`${s.id}: an analysis goal is never reached by a call`);
    }
  }
  return p;
}

export interface CheckInfo {
  rule: RegRule;
  check: RegCheck | null;
  modes: string[];
  needs: string[];
}

export function checkInfo(reg: Registry, ref: string): CheckInfo | string {
  const [ruleId, checkId] = ref.split("/") as [string, string | undefined];
  const rule = reg.rules.find((r) => r.id === ruleId);
  if (rule === undefined) return `${ref}: rule ${ruleId} is not in this build`;
  if (checkId === undefined) return { rule, check: null, modes: rule.modes, needs: rule.needs };
  const check = rule.checks.find((c) => c.id === checkId);
  if (check === undefined) {
    return `${ref}: ${ruleId} declares no check ${checkId} (it declares: ${rule.checks.map((c) => c.id).join(", ") || "none"})`;
  }
  return { rule, check, modes: [check.mode], needs: check.needs };
}

export function sourceFor(pack: Pack, need: string): Source | null {
  const map = [...pack.need_sources]
    .sort((a, b) => b.prefix.length - a.prefix.length)
    .find((m) => need.startsWith(m.prefix));
  const name = map?.source ?? "state";
  if (name === "none") return null;
  return pack.sources.find((s) => s.id === name) ?? null;
}

/** Why a check cannot fire for a chain inside the window, or null when it can. From the registry and the pack only. */
export function cannotFire(pack: Pack, info: CheckInfo, e: Expect): string | null {
  const w = pack.window;
  if (info.rule.selfplay === "not_detected") return "no self-play variant exercises this rule";
  if (info.rule.selfplay === "out_of_scope") return "out of scope in self-play";
  const behavioural = info.modes.length > 0 && info.modes.every((m) => m === "behavioral");
  if (behavioural && (info.rule.warm_days ?? 0) > w.warm_days)
    return `warming: needs ${info.rule.warm_days} warm days, a Proof may run on day ${w.warm_days}`;
  const interval = info.rule.cadence === "hourly" ? w.log_interval_seconds : w.full_interval_seconds;
  if (interval / 60 + w.delivery_lag_minutes > w.batch_gap_minutes) {
    return `cadence: a ${info.rule.cadence ?? "full-run"} check runs every ${interval / 60} min; with ${w.delivery_lag_minutes} min delivery it does not fit ${w.batch_gap_minutes} min`;
  }
  const rw = e.trigger_rw ?? "none";
  for (const need of info.needs) {
    const src = sourceFor(pack, need);
    if (src === null) return `need ${need}: no source can collect it`;
    if (!src.collected) return `need ${need}: source ${src.id} is not collected (${src.how})`;
    if (src.kind === "trail") {
      if (rw === "read" && src.rw !== "all")
        return `need ${need}: the trigger is a read and ${src.id} records ${src.rw} events`;
      if (rw === "write" && src.rw === "none") return `need ${need}: ${src.id} records no events`;
      if (need.startsWith("ev:object_data") && !src.data_events)
        return `need ${need}: ${src.id} records no data events`;
    }
  }
  return null;
}

/** Every claim and structural rule of the pack against the build's registry. */
export function claimProblems(pack: Pack, reg: Registry): string[] {
  const p: string[] = [];
  const ids = new Set<string>();
  const acts = new Set(reg.acts.map((a) => a.id));
  for (const s of pack.scenarios) {
    const at = s.id;
    if (ids.has(s.id)) p.push(`${at}: duplicate id`);
    ids.add(s.id);
    if (s.status === "not_tested" && !s.not_tested_reason) p.push(`${at}: not_tested without a reason`);
    if (s.track === "free") {
      if (s.time_box_minutes === undefined || s.call_cap === undefined)
        p.push(`${at}: free play needs a time box and a call cap`);
      if (s.steps.length > 0) p.push(`${at}: free play has a goal, not steps`);
    }
    if (s.track === "scripted" && s.status === "run" && s.steps.length === 0)
      p.push(`${at}: a scripted chain that runs has steps`);
    if (s.status === "run" && s.goal.mode === "live" && s.goal.reached_when === null)
      p.push(`${at}: a live goal names how it is reached`);
    const stepIds = new Set<string>();
    for (const st of s.steps) {
      if (stepIds.has(st.id)) p.push(`${at}: duplicate step ${st.id}`);
      stepIds.add(st.id);
    }
    for (const a of [...(s.contain?.actor_acts ?? []), ...(s.contain?.damage_acts ?? [])]) {
      if (!acts.has(a)) p.push(`${at}: Defend act ${a} is not in the build's act table`);
    }
    const dets = s.expect.filter((e) => e.result === "det");
    if (
      s.status === "run" &&
      dets.length === 0 &&
      s.expect.every((e) => e.why === undefined) &&
      !s.expected_miss_reason
    ) {
      p.push(`${at}: runs with nothing expected and no reason`);
    }
    if (s.contain !== undefined && dets.length === 0) p.push(`${at}: a containment claim needs a detection first`);
    for (const e of [
      ...s.expect,
      ...(s.watch ?? []).map((w) => ({ check: w.check, result: "miss" as const, why: w.means })),
    ]) {
      const info = checkInfo(reg, e.check);
      if (typeof info === "string") {
        p.push(`${at}: ${info}`);
        continue;
      }
      if (e.result === "miss") {
        if (!e.why) p.push(`${at}: ${e.check} is an expected miss without its reason`);
        continue;
      }
      if (s.status !== "run") p.push(`${at}: ${e.check} claims det on a chain that does not run`);
      if (e.trigger_rw === undefined) p.push(`${at}: ${e.check} claims det without trigger_rw`);
      const why = cannotFire(pack, info, e);
      if (why !== null) p.push(`${at}: ${e.check} claims det but cannot fire: ${why}`);
    }
  }
  return p;
}

const cell = (t: string): string => t.replaceAll("|", "\\|").replaceAll("\n", " ");

/** The pack as one table row per chain, regenerated, never typed (tools/proof-registry.ts holds the golden). */
export function expectTable(pack: Pack): string {
  const rows = [
    `Generated by tools/proof-registry.ts from src/proof/packs/${pack.pack}.json (pack ${pack.pack} ${pack.version}) against ${pack.registry}. Do not edit by hand.`,
    "",
    "| ID | Track | Foothold | Chain | Steps live / analysis | Goal | Expect detected (check) | Expected miss (check: why) | Contain: actor / damage | Status |",
    "|----|-------|----------|-------|-----------------------|------|-------------------------|----------------------------|--------------------------|--------|",
  ];
  for (const s of pack.scenarios) {
    const live = s.steps.filter((x) => x.mode === "live").length;
    const goal = s.goal.mode === "live" ? `live on flag ${s.goal.flag ?? "-"}` : "analysis";
    const det =
      s.expect
        .filter((e) => e.result === "det")
        .map((e) => `\`${e.check}\``)
        .join(", ") || "-";
    const miss =
      s.expect
        .filter((e) => e.result === "miss")
        .map((e) => `\`${e.check}\`: ${e.why}`)
        .join("; ") ||
      (s.expected_miss_reason ?? "-");
    const cont =
      s.contain === undefined
        ? "-"
        : `${s.contain.actor_acts.join(", ") || "-"} / ${s.contain.damage_acts.join(", ") || "none"} (${s.contain.damage_note})`;
    const status = s.status === "run" ? "run" : `not tested: ${s.not_tested_reason}`;
    rows.push(
      `| ${s.id} | ${s.track} | ${s.foothold} | ${cell(s.title)} | ${live} / ${s.steps.length - live} | ${goal} | ${cell(det)} | ${cell(miss)} | ${cell(cont)} | ${cell(status)} |`,
    );
  }
  return `${rows.join("\n")}\n`;
}
