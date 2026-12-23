import { type Estate, type Sentence, say } from "../console/model/cases.js";
import type { EvidenceStore } from "../intel/store.js";
import type { EvidenceRecord } from "../model/evidence.js";
import { TrailMaterial } from "../rules/core/V-002.js";

/**
 * Whether the trails read this run record object reads of one bucket. Selected: a logging trail that covers the
 * bucket's account and Region selects read events on all of its objects. Not selected: every trail was read and none
 * does. Undecidable: a selector, the trail's reach or the bucket's place cannot be told from what was read. Unread: no
 * trail, or some trail's status or selectors, could be read, so the answer is neither yes nor no.
 */
export type BucketReads = "selected" | "not_selected" | "undecidable" | "unread";

/** How one selector, trail or set of trails answers: reads recorded, not recorded, or not told. */
type Answer = "yes" | "no" | "unknown";

/** The bucket an S3 bucket ARN names, with the ARN's partition; null for any other ARN. */
export function bucketOfArn(arn: string): string | null {
  const m = /^arn:aws[a-z-]*:s3:::([^/]+)$/.exec(arn);
  return m === null ? null : (m[1] as string);
}

const best = (xs: readonly Answer[]): Answer =>
  xs.includes("yes") ? "yes" : xs.includes("unknown") ? "unknown" : "no";

type Field = { readonly Field?: unknown } & Record<string, unknown>;
const OPERATORS = ["Equals", "StartsWith", "EndsWith", "NotEquals", "NotStartsWith", "NotEndsWith"] as const;

/** The operators a field uses besides Equals; any of them on a field this reader does not parse makes it unknown. */
function others(f: Field): string[] {
  return OPERATORS.filter((op) => op !== "Equals" && Array.isArray(f[op]) && (f[op] as unknown[]).length > 0);
}

const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x) => typeof x === "string") : []);

/** Whether one advanced selector records reads of every object of the bucket whose object ARNs start with `objects`. */
function advancedReads(fields: readonly Field[], objects: string): Answer {
  const eq = (name: string) => fields.filter((f) => f.Field === name).flatMap((f) => strings(f.Equals));
  if (!eq("eventCategory").includes("Data") || !eq("resources.type").includes("AWS::S3::Object")) return "no";
  let answer: Answer = "yes";
  for (const f of fields) {
    if (f.Field === "eventCategory" || f.Field === "resources.type") {
      if (others(f).length > 0) answer = "unknown";
      continue;
    }
    if (f.Field === "readOnly") {
      const v = strings(f.Equals);
      if (others(f).length > 0 || v.length !== 1) answer = "unknown";
      else if (v[0] === "false") return "no";
      else if (v[0] !== "true") answer = "unknown";
      continue;
    }
    if (f.Field === "resources.ARN") {
      const starts = strings(f.StartsWith);
      const equals = strings(f.Equals);
      const excludes = OPERATORS.filter((op) => op.startsWith("Not") || op === "EndsWith").some(
        (op) => strings(f[op]).length > 0,
      );
      // A prefix of the bucket's object ARN covers every object; a longer prefix or an exact object covers some.
      const whole = starts.some((s) => objects.startsWith(s));
      const some = [...starts, ...equals].some((s) => s.startsWith(objects));
      if (excludes) answer = "unknown";
      else if (!whole) {
        if (!some) return "no";
        answer = "unknown";
      }
      continue;
    }
    // eventName, eventSource, a user identity and every other field narrow the events in ways not read here.
    answer = "unknown";
  }
  return answer;
}

/** Whether a trail's selectors record object reads of the bucket: basic selectors name buckets only as keyed hashes. */
function selectorReads(m: TrailMaterial, objects: string): Answer {
  const advanced = (m.AdvancedEventSelectors ?? []).map((s) =>
    advancedReads((s.FieldSelectors ?? []) as Field[], objects),
  );
  const basic = (m.EventSelectors ?? []).map((s): Answer => {
    const s3 = (s.DataResources ?? []).some((d) => d.Type === "AWS::S3::Object");
    if (!s3) return "no";
    return s.ReadWriteType === "WriteOnly" ? "no" : "unknown";
  });
  return best([...advanced, ...basic]);
}

/**
 * Whether a logging trail reaches the bucket: its account (an organization trail reaches its members), and its
 * Region (only a multi-Region trail is known to, since the bucket's own Region is not read).
 */
function reaches(record: EvidenceRecord, m: TrailMaterial, account: string | null): Answer {
  const owner = m.trail_owner_account ?? record.source.account;
  const inAccount: Answer =
    m.IsOrganizationTrail === true ? "yes" : account === null ? "unknown" : owner === account ? "yes" : "no";
  if (inAccount === "no") return "no";
  if (m.IsMultiRegionTrail === undefined) return "unknown";
  return m.IsMultiRegionTrail ? inAccount : "unknown";
}

/**
 * One reachable bucket against every trail read this run, with the trail records that decide it: the selecting trails,
 * else every trail read. `bucketHandle` finds the bucket's own record, for its account.
 */
export function bucketReads(
  store: EvidenceStore,
  bucketArn: string,
  bucketHandle?: string,
): { state: BucketReads; trails: string[] } {
  const prefix = /^(arn:aws[a-z-]*):s3:::/.exec(bucketArn)?.[1];
  const name = bucketOfArn(bucketArn);
  if (prefix === undefined || name === null) return { state: "undecidable", trails: [] };
  const objects = `${prefix}:s3:::${name}/`;
  const bucket = (store.byKind.get("s3.bucket") ?? [])
    .map((id) => store.evidence.get(id))
    .find((r) => r !== undefined && r.resource.handle === bucketHandle);
  const account = bucket?.source.account ?? null;
  const ids = store.byKind.get("cloudtrail.trail") ?? [];
  if (ids.length === 0) return { state: "unread", trails: [] };
  let unread = false;
  const answers: { id: string; a: Answer }[] = [];
  for (const id of ids) {
    const record = store.evidence.get(id);
    const parsed = TrailMaterial.safeParse(record?.material);
    if (record === undefined || !parsed.success || parsed.data.Status?.IsLogging === undefined) {
      unread = true;
      continue;
    }
    const m = parsed.data;
    if (!m.Status?.IsLogging) {
      answers.push({ id, a: "no" });
      continue;
    }
    const where = reaches(record, m, account);
    const what = selectorReads(m, objects);
    answers.push({
      id,
      a: where === "no" || what === "no" ? "no" : where === "yes" && what === "yes" ? "yes" : "unknown",
    });
  }
  const selecting = answers.filter((x) => x.a === "yes").map((x) => x.id);
  if (selecting.length > 0) return { state: "selected", trails: selecting };
  const all = answers.map((x) => x.id);
  if (unread) return { state: "unread", trails: all };
  return { state: answers.some((x) => x.a === "unknown") ? "undecidable" : "not_selected", trails: all };
}

/** The sentence a reachable bucket's row adds: what the trails read this run prove for this bucket. */
export function bucketReadsSentence(state: BucketReads, name: Estate): Sentence {
  switch (state) {
    case "selected":
      return say`A logging trail that reaches ${name}'s account and Region selects read events on all of its objects.`;
    case "not_selected":
      return say`No trail read this run records object reads of ${name}.`;
    case "undecidable":
      return say`Whether a logging trail records object reads of ${name} cannot be told from its selectors and reach.`;
    case "unread":
      return say`A trail or its status was not read, so whether object reads of ${name} are recorded is not known.`;
  }
}
