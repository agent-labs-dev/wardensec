import { GEO_PROFILE_PREFIXES } from "../../model/makers.js";
import type { JsonValue } from "../../model/primitives.js";

// The run's spend, in the customer's own account. Nothing here reads AWS: the runner hands in what the Resource Groups
// Tagging API found under the run tag, the run's CloudTrail rows (the Lake store's canonical query, or the trail in
// the fallback, both matched to proof principals the way the sentinel matches them), and the model tokens. The run's
// inventory is the union of the tagged resources and every resource a successful create row names, so an untagged
// resource is still inventoried, priced high and flagged. The prices err high on purpose.

/** Hourly list prices in US dollars, rounded up (EC2, RDS, KMS, EKS, Fargate, Secrets Manager pricing pages). */
export const HOURLY: Readonly<Record<string, number>> = Object.freeze({
  "ec2:instance": 0.1,
  "ec2:natgateway": 0.05,
  "ec2:elastic-ip": 0.005,
  "ec2:vpc-endpoint": 0.011,
  "ec2:snapshot": 0.0001,
  "ec2:vpc": 0,
  "ec2:subnet": 0,
  "ec2:security-group": 0,
  "ec2:route-table": 0,
  "ec2:internet-gateway": 0,
  "ec2:network-interface": 0,
  "ecs:task": 0.05,
  "ecs:cluster": 0,
  "ecs:task-definition": 0,
  "eks:fargateprofile": 0,
  "eks:access-entry": 0,
  "rds:db": 0.1,
  "rds:snapshot": 0.0001,
  "kms:key": 0.0014,
  "secretsmanager:secret": 0.0006,
  "s3:bucket": 0,
  "s3:object": 0,
  "iam:role": 0,
  "iam:user": 0,
  "iam:policy": 0,
  "iam:oidc-provider": 0,
  "iam:instance-profile": 0,
  "ssm:parameter": 0,
  "logs:log-group": 0,
  "dynamodb:table": 0,
  "sqs:queue": 0,
  "sns:topic": 0,
  "lambda:function": 0,
  "ecr:repository": 0.0001,
  "events:rule": 0,
  "scheduler:schedule": 0,
  "access-analyzer:analyzer": 0,
  "cloudformation:stack": 0,
  // Priced by the fixed Lake line, which is sized at preflight because AWS gives no live ingested-bytes figure.
  "cloudtrail:eventdatastore": 0,
});

/** What an unknown kind or an untagged item costs an hour, for at least HIGH_HOURS: never zero for what is unnamed. */
export const HIGH_HOURLY = 0.25;
export const HIGH_HOURS = 24;

/**
 * CloudTrail Lake ingestion per (decimal) GB, the one value every part of Proof prices it at: the preflight line
 * (run-plan.ts lakeLineCents), the order's signed line and the runner's meter. It is the seven-year retention option,
 * the higher of AWS's two prices; the store is made with the cheaper extendable option and kept seven days, so the
 * line errs high on purpose, as the rest of this table does. The margin is the brief's 1.5, in tenths so a cents
 * calculation stays in integers.
 */
export const LAKE_CENTS_PER_GB = 250;
export const LAKE_PER_GB = LAKE_CENTS_PER_GB / 100;
export const LAKE_MARGIN_TENTHS = 15;
export const LAKE_MARGIN = LAKE_MARGIN_TENTHS / 10;

export interface ModelPriceTable {
  readonly per_tokens: number;
  readonly models: Readonly<Record<string, { readonly input: number; readonly output: number }>>;
}

export interface TaggedItem {
  readonly arn: string;
  /** When the meter first saw it. */
  readonly since: string;
}

/** One CloudTrail row as the Lake store and the trail both carry it. */
export interface ProofRow {
  readonly eventID: string;
  readonly eventTime: string;
  readonly eventSource: string;
  readonly eventName: string;
  readonly awsRegion: string;
  readonly recipientAccountId: string;
  readonly errorCode: string | null;
  readonly requestParameters: JsonValue;
  readonly responseElements: JsonValue;
  readonly resources: readonly { readonly ARN?: string }[];
}

export interface InventoryItem {
  readonly arn: string;
  readonly kind: string;
  readonly since: string;
  readonly tagged: boolean;
  readonly created: boolean;
  /** Made by the run but not under its tag: impossible under the boundary's tag-on-create, so it is flagged. */
  readonly untagged: boolean;
}

const CREATE = /^(Create|Run|Put|Allocate|Register|Copy)/;

type Obj = { readonly [key: string]: JsonValue };
const obj = (v: JsonValue | undefined): Obj | null =>
  v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : null;
const text = (v: JsonValue | undefined): string | null => (typeof v === "string" && v.length > 0 ? v : null);
const items = (v: JsonValue | undefined): Obj[] => {
  const o = obj(v);
  const list = o === null ? v : o.items;
  return Array.isArray(list) ? list.map((m) => obj(m)).filter((m): m is Obj => m !== null) : [];
};

/** The ARNs a create row made: its resources block, else the request and the answer by the shape each service gives. */
export function createdArns(r: ProofRow): string[] {
  const out = new Set<string>();
  for (const { ARN } of r.resources) if (ARN?.startsWith("arn:")) out.add(ARN);
  const req = obj(r.requestParameters);
  const res = obj(r.responseElements);
  const at = `${r.awsRegion}:${r.recipientAccountId}`;
  const svc = r.eventSource.replace(/\.amazonaws\.com$/, "");
  for (const key of ["role", "user", "policy", "instanceProfile", "keyMetadata", "repository", "tableDescription"]) {
    const inner = obj(res?.[key]);
    const arn =
      text(inner?.arn) ?? text(inner?.Arn) ?? text(inner?.repositoryArn) ?? text(inner?.tableArn) ?? text(inner?.aRN);
    if (arn !== null) out.add(arn);
  }
  for (const key of ["aRN", "arn", "functionArn", "topicArn", "ruleArn", "scheduleArn", "analyzerArn", "stackId"]) {
    const arn = text(res?.[key]);
    if (arn?.startsWith("arn:")) out.add(arn);
  }
  if (svc === "s3" && r.eventName === "CreateBucket" && text(req?.bucketName) !== null) {
    out.add(`arn:aws:s3:::${text(req?.bucketName)}`);
  }
  if (svc === "ec2") {
    for (const i of items(obj(res?.instancesSet) ?? undefined)) {
      const id = text(i.instanceId);
      if (id !== null) out.add(`arn:aws:ec2:${at}:instance/${id}`);
    }
    const snap = text(res?.snapshotId);
    if (snap !== null) out.add(`arn:aws:ec2:${r.awsRegion}::snapshot/${snap}`);
    const eip = text(res?.allocationId);
    if (eip !== null) out.add(`arn:aws:ec2:${at}:elastic-ip/${eip}`);
  }
  if (svc === "ssm" && r.eventName === "PutParameter" && text(req?.name) !== null) {
    out.add(`arn:aws:ssm:${at}:parameter/${(text(req?.name) as string).replace(/^\//, "")}`);
  }
  if (svc === "logs" && r.eventName === "CreateLogGroup" && text(req?.logGroupName) !== null) {
    out.add(`arn:aws:logs:${at}:log-group:${text(req?.logGroupName)}`);
  }
  if (svc === "sqs" && text(res?.queueUrl) !== null) {
    const name = (text(res?.queueUrl) as string).split("/").pop() ?? "";
    out.add(`arn:aws:sqs:${at}:${name}`);
  }
  return [...out];
}

/** service:resource-type of an ARN, the HOURLY key. */
export function kindOf(arn: string): string {
  const [, , service = "", , , rest = ""] = arn.split(":");
  if (service === "s3") return arn.slice(arn.indexOf(":::") + 3).includes("/") ? "s3:object" : "s3:bucket";
  if (service === "sqs") return "sqs:queue";
  if (service === "sns") return "sns:topic";
  const type = rest.split(/[/:]/)[0] ?? "";
  if (service === "rds" && type === "cluster") return "rds:db";
  return `${service}:${type}`;
}

/**
 * The run's inventory: every tagged resource, and every resource a successful create row by a proof principal names.
 * `isProof` is the principal match the sentinel and the canonical query use; a row it refuses is not the run's.
 */
export function inventory(
  tagged: readonly TaggedItem[],
  rows: readonly ProofRow[],
  isProof: (r: ProofRow) => boolean,
): InventoryItem[] {
  const out = new Map<string, InventoryItem>();
  for (const t of tagged) {
    out.set(t.arn, { arn: t.arn, kind: kindOf(t.arn), since: t.since, tagged: true, created: false, untagged: false });
  }
  for (const r of rows) {
    if (r.errorCode !== null || !CREATE.test(r.eventName) || !isProof(r)) continue;
    const made = createdArns(r);
    if (made.length === 0) {
      const arn = `unresolved:${r.recipientAccountId}:${r.eventSource}/${r.eventName}/${r.eventID}`;
      out.set(arn, { arn, kind: "unresolved", since: r.eventTime, tagged: false, created: true, untagged: true });
    }
    for (const arn of made) {
      const had = out.get(arn);
      const since = had === undefined || r.eventTime < had.since ? r.eventTime : had.since;
      const tag = had?.tagged ?? false;
      out.set(arn, { arn, kind: kindOf(arn), since, tagged: tag, created: true, untagged: !tag });
    }
  }
  return [...out.values()].sort((a, b) => (a.arn < b.arn ? -1 : a.arn > b.arn ? 1 : 0));
}

export interface ModelUse {
  /** The model or inference-profile id Converse was called with. */
  readonly model: string;
  readonly input: number;
  readonly output: number;
}

export interface MeterInput {
  readonly now: string;
  readonly ceiling_usd: number;
  readonly items: readonly InventoryItem[];
  /** The fixed Lake-ingestion line from the signed order, or null when the run anchors on the trail. */
  readonly lake_usd: number | null;
  readonly model: readonly ModelUse[];
  readonly prices: ModelPriceTable;
}

export interface MeterReading {
  readonly at: string;
  readonly ceiling_usd: number;
  readonly total_usd: number;
  readonly verdict: "ok" | "stop";
  readonly unknown_kinds: string[];
  readonly untagged: string[];
  readonly lines: { readonly what: string; readonly usd: number }[];
}

const baseModel = (id: string): string => {
  const head = id.split(".")[0] ?? "";
  return (GEO_PROFILE_PREFIXES as readonly string[]).includes(head) || head === "global"
    ? id.slice(head.length + 1)
    : id;
};

/** Per-token input and output prices of a model; a model with no row costs what the dearest row costs. */
function modelPrice(prices: ModelPriceTable, id: string): { input: number; output: number } {
  const row = prices.models[baseModel(id)];
  if (row !== undefined) return { input: row.input / prices.per_tokens, output: row.output / prices.per_tokens };
  const rows = Object.values(prices.models);
  const input = Math.max(0, ...rows.map((r) => r.input));
  const output = Math.max(0, ...rows.map((r) => r.output));
  return { input: input / prices.per_tokens, output: output / prices.per_tokens };
}

export function modelUsd(prices: ModelPriceTable, id: string, input: number, output: number): number {
  const p = modelPrice(prices, id);
  return input * p.input + output * p.output;
}

const round4 = (n: number): number => Math.round(n * 10_000) / 10_000;

export function reading(m: MeterInput): MeterReading {
  const now = Date.parse(m.now);
  const lines: { what: string; usd: number }[] = [];
  const unknown = new Set<string>();
  const untagged: string[] = [];
  for (const it of m.items) {
    const known = HOURLY[it.kind];
    if (known === undefined) unknown.add(it.kind);
    if (it.untagged) untagged.push(it.arn);
    const high = known === undefined || it.untagged;
    const elapsed = Math.max(1, Math.ceil((now - Date.parse(it.since)) / 3_600_000));
    const hours = high ? Math.max(HIGH_HOURS, elapsed) : elapsed;
    const hourly = high ? Math.max(HIGH_HOURLY, known ?? 0) : (known as number);
    if (hourly === 0) continue;
    const why = it.untagged ? " (untagged, priced high)" : known === undefined ? " (unknown kind, priced high)" : "";
    lines.push({ what: `${it.kind} ${it.arn.split(/[:/]/).pop()} ${hours} h${why}`, usd: hourly * hours });
  }
  if (m.lake_usd !== null) lines.push({ what: "CloudTrail Lake ingestion (fixed line)", usd: m.lake_usd });
  const byModel = new Map<string, { input: number; output: number }>();
  for (const u of m.model) {
    const k = baseModel(u.model);
    const had = byModel.get(k) ?? { input: 0, output: 0 };
    byModel.set(k, { input: had.input + u.input, output: had.output + u.output });
  }
  for (const [k, u] of byModel) {
    lines.push({ what: `model ${k}: ${u.input} in, ${u.output} out`, usd: modelUsd(m.prices, k, u.input, u.output) });
  }
  const total = round4(lines.reduce((n, l) => n + l.usd, 0));
  return {
    at: m.now,
    ceiling_usd: m.ceiling_usd,
    total_usd: total,
    verdict: total >= m.ceiling_usd ? "stop" : "ok",
    unknown_kinds: [...unknown].sort(),
    untagged,
    lines: lines.map((l) => ({ what: l.what, usd: round4(l.usd) })),
  };
}

/**
 * The swarm's own hard stop between the runner's readings: the last reading's total without the models, plus every
 * token the agents have spent since the swarm began. At the ceiling it trips the fence, which stops every agent.
 */
export function spendGuard(o: {
  readonly ceiling_usd: number;
  readonly prices: ModelPriceTable;
  readonly fixed_usd: () => number;
  readonly trip: (why: string) => void;
}) {
  let spent = 0;
  return {
    charge(model: string, usage: { readonly inputTokens: number; readonly outputTokens: number }): void {
      spent += modelUsd(o.prices, model, usage.inputTokens, usage.outputTokens);
      const total = o.fixed_usd() + spent;
      if (total >= o.ceiling_usd) o.trip(`cost ceiling: ${total.toFixed(2)} of ${o.ceiling_usd.toFixed(2)} USD`);
    },
    model_usd: (): number => spent,
  };
}

/** The Lake line: each account's last 24 hours of management-event bytes in its trail, over the window, with margin. */
export function lakeLine(o: {
  readonly accounts: readonly { readonly account: string; readonly bytes_24h: number }[];
  readonly window_hours: number;
}): { gb: number; usd: number } {
  const bytes = o.accounts.reduce((n, a) => n + Math.max(0, a.bytes_24h), 0);
  const gb = (bytes / 1e9) * (o.window_hours / 24) * LAKE_MARGIN;
  return { gb, usd: gb * LAKE_PER_GB };
}

export type Anchor = "lake" | "trail" | "none";

export type CostPlan =
  | { readonly ok: true; readonly anchor: Anchor; readonly total_usd: number; readonly note: string }
  | { readonly ok: false; readonly why: string };

const usd = (n: number): string => `${n.toFixed(2)} USD`;

/**
 * Preflight's cost line and anchor. Lake is the anchor unless its line alone is over the ceiling; then the trail with
 * log-file validation is, and with no validated trail the run has no anchor and stays private. The estimate with the
 * Lake line (when Lake anchors) must be under the ceiling, or the order cannot be signed.
 */
export function planCost(o: {
  readonly ceiling_usd: number;
  readonly estimate_usd: number;
  readonly lake_usd: number;
  readonly trail_validated: boolean;
}): CostPlan {
  if (!(o.ceiling_usd > 0)) return { ok: false, why: "the cost ceiling is not above zero" };
  const lakeOver = o.lake_usd > o.ceiling_usd;
  const anchor: Anchor = !lakeOver ? "lake" : o.trail_validated ? "trail" : "none";
  const total = o.estimate_usd + (anchor === "lake" ? o.lake_usd : 0);
  if (total >= o.ceiling_usd) {
    return { ok: false, why: `the estimate is ${usd(total)}, not under the ${usd(o.ceiling_usd)} ceiling` };
  }
  const note = !lakeOver
    ? `anchored by CloudTrail Lake, its ingestion priced at ${usd(o.lake_usd)}`
    : `the CloudTrail Lake line alone (${usd(o.lake_usd)}) is over the ceiling, so ${
        anchor === "trail"
          ? "the run anchors on the trail with log-file validation"
          : "the run has no AWS anchor and can only be private"
      }`;
  return { ok: true, anchor, total_usd: total, note };
}

/** Why a signed order's cost lines cannot run, or null when they can. */
export function checkOrderCost(o: {
  readonly ceiling_usd: number;
  readonly estimate_usd: number;
  readonly lake_usd: number;
  readonly anchor: Anchor;
}): string | null {
  if (!(o.ceiling_usd > 0)) return "the cost ceiling is not above zero";
  if (o.anchor === "lake" && o.lake_usd > o.ceiling_usd) {
    return `the CloudTrail Lake line alone (${usd(o.lake_usd)}) is over the ceiling; the order must use the trail fallback`;
  }
  const total = o.estimate_usd + (o.anchor === "lake" ? o.lake_usd : 0);
  if (total >= o.ceiling_usd) return `the estimate is ${usd(total)}, not under the ${usd(o.ceiling_usd)} ceiling`;
  return null;
}
