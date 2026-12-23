import { DNS_SUBDOMAIN, isObject, type KubeObject, type KubeRef } from "./address.js";

// Whether the two cluster controllers act on Warden's own objects, measured after the gate applies them: the
// SecretStore's and each ExternalSecret's Ready condition, and each TargetGroupBinding's status.observedGeneration
// against its metadata.generation. Discovery says only that a CRD exists; a controller's status on our objects is its
// answer, and only to an apply that gave it something to answer: a write to an object's main resource leaves the status
// an earlier reconcile wrote, so a status counts as settled only on an object the apply created, or on an ExternalSecret
// or TargetGroupBinding whose new generation the status names. Any other status is `unmeasured`, never settled and
// never a refusal. One closed code per cause, each with one fixed sentence and one command; a read the cluster refused is
// `unread`, which is never a pass and never a refusal. Names in a sentence are the render's kinds and DNS names or a
// webhook name held to the controller's DNS suffix; no other server text reaches a sentence (Principle 10).

export const CONTROLLER_CODES = Object.freeze([
  "GATE_KUBE_ESO_NOT_RECONCILING",
  "GATE_KUBE_ESO_NOT_READY",
  "GATE_KUBE_LBC_NOT_RECONCILING",
  "GATE_KUBE_LBC_WEBHOOK_UNREACHABLE",
] as const);
export type ControllerCode = (typeof CONTROLLER_CODES)[number];

/**
 * How long the gate waits for both controllers after an apply, and how often it reads. Both controllers reconcile an
 * object on its watch event, within seconds while they run; a reconcile that fails is retried with a backoff that
 * doubles from 5 ms, so a minute covers about thirteen retries of a transient error. The minute and the reads fit
 * inside setup's two-minute wait for the gate's answer, with the apply before them.
 */
export const SETTLE_WAIT_MS = 60_000;
export const SETTLE_POLL_MS = 5_000;

export const ESO_PODS_COMMAND = "kubectl get pods -A -l app.kubernetes.io/name=external-secrets";
export const ESO_DESCRIBE_COMMAND = "kubectl -n wardensec describe secretstores,externalsecrets";
export const LBC_PODS_COMMAND = "kubectl get pods -A -l app.kubernetes.io/name=aws-load-balancer-controller";

/** The one command each code prints, by code: never taken from an answer. */
export const CONTROLLER_COMMANDS: Readonly<Record<ControllerCode, string>> = Object.freeze({
  GATE_KUBE_ESO_NOT_RECONCILING: ESO_PODS_COMMAND,
  GATE_KUBE_ESO_NOT_READY: ESO_DESCRIBE_COMMAND,
  GATE_KUBE_LBC_NOT_RECONCILING: LBC_PODS_COMMAND,
  GATE_KUBE_LBC_WEBHOOK_UNREACHABLE: LBC_PODS_COMMAND,
});

/** The load balancer controller's admission webhooks all end in its API group. */
export const LBC_WEBHOOK = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?\.elbv2\.k8s\.aws$/;

/** The External Secrets controller's Ready=False reasons (its v1 API's constants), each in plain words. */
export const ESO_REASONS: Readonly<Record<string, string>> = Object.freeze({
  InvalidStoreConfiguration: "the controller found the SecretStore's configuration invalid",
  InvalidProviderConfig: "the controller found the SecretStore's AWS provider settings invalid",
  ValidationFailed: "the controller could not validate its access to AWS Secrets Manager",
  SecretSyncedError: "the controller could not read a secret from AWS Secrets Manager or write it to the cluster",
  SecretMissing: "the Secret the controller writes is missing",
  SecretDeleted: "the Secret the controller writes was deleted",
  UpdateFailed: "the controller could not update the Secret it writes",
});

export const esoReason = (reason: unknown): string =>
  typeof reason === "string" && Object.hasOwn(ESO_REASONS, reason) ? reason : "Unknown";

export const esoNotReadySentence = (object: string, reason: string): string => {
  const category = esoReason(reason);
  const why = category === "Unknown" ? category : `${category}: ${ESO_REASONS[category]}`;
  return `The External Secrets controller (ESO) answered and marked Warden's ${object} not Ready (${why}), so Warden's pods would wait on a Secret that is not written.`;
};
export const esoNotReconcilingSentence = (object: string, waitedS: number): string =>
  `No External Secrets controller (ESO) acted on Warden's ${object}: the install service applied it and ${waitedS} seconds later it still had no Ready condition for that apply, so Warden's pods would wait on Secrets nothing writes.`;
export const lbcNotReconcilingSentence = (object: string, waitedS: number): string =>
  `No AWS Load Balancer Controller reconciled Warden's ${object}: the install service applied it and ${waitedS} seconds later its status.observedGeneration had not reached its generation, so nothing registers the console behind its load balancer.`;

// ---- one object's status -----------------------------------------------------------------------------------------

export type ControllerState = "settled" | "not_reconciling" | "not_ready" | "absent" | "unread" | "unmeasured";
export type ObjectState = "settled" | "pending" | "not_ready" | "absent" | "unread" | "unmeasured";
export interface ObjectReading {
  readonly object: string;
  readonly state: ObjectState;
  readonly reason: string | null;
}

export const ESO_KINDS: readonly string[] = Object.freeze(["SecretStore", "ExternalSecret"]);
export const LBC_KINDS: readonly string[] = Object.freeze(["TargetGroupBinding"]);
const REASON = /^[A-Za-z]{1,64}$/;
const count = (v: unknown): number | null => (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : null);

/**
 * What the apply did to an object, from its plan: created it, moved its generation (a change to anything but its
 * metadata and status), changed its metadata alone, or left it as it was.
 */
export type ApplyChange = "created" | "generation" | "metadata" | "none";
export interface MeasuredRef extends KubeRef {
  readonly change: ApplyChange;
}

// ESO stamps status.syncedResourceVersion "<generation>-<hash of labels and annotations>" on each sync that succeeds.
const SYNCED = /^([0-9]{1,15})-/;

/** One live object (null: it does not exist) as its controller left it, after an apply that made `change` to it. */
export function readingOf(ref: Pick<MeasuredRef, "kind" | "name" | "change">, live: KubeObject | null): ObjectReading {
  const object = `${ref.kind} ${ref.name}`;
  if (live === null) return { object, state: "absent", reason: null };
  const status = isObject(live.status) ? live.status : {};
  const generation = count(isObject(live.metadata) ? live.metadata.generation : undefined);
  // `seen` is the generation the status names; null when it names none, as a SecretStore's never does.
  const answered = (seen: number | null, names: boolean): ObjectState => {
    if (ref.change === "created") return "settled";
    if (ref.change !== "generation" || !names) return "unmeasured";
    return generation !== null && seen !== null && seen >= generation ? "settled" : "pending";
  };
  if (LBC_KINDS.includes(ref.kind)) {
    const observed = count(status.observedGeneration);
    const reconciled = generation !== null && observed !== null && observed >= generation;
    return { object, state: reconciled ? answered(observed, true) : "pending", reason: null };
  }
  const conditions = Array.isArray(status.conditions) ? status.conditions : [];
  const ready = conditions.find((c) => isObject(c) && c.type === "Ready");
  if (!isObject(ready) || (ready.status !== "True" && ready.status !== "False" && ready.status !== "Unknown")) {
    return { object, state: "pending", reason: null };
  }
  if (ready.status === "True") {
    const synced = typeof status.syncedResourceVersion === "string" ? SYNCED.exec(status.syncedResourceVersion) : null;
    const seen = ref.kind === "ExternalSecret" && synced !== null ? Number(synced[1]) : null;
    return { object, state: answered(seen, ref.kind === "ExternalSecret"), reason: null };
  }
  return { object, state: "not_ready", reason: esoReason(ready.reason) };
}

// ---- one controller's answer -------------------------------------------------------------------------------------

export interface ControllerReading {
  readonly state: ControllerState;
  /** The object the state is about: the first that holds it, by the render's kind and name. */
  readonly object: string | null;
  /** The controller's own Ready reason, for not_ready only. */
  readonly reason: string | null;
}

// A measured refusal outranks an unread object: what was read is said. Absent outranks settled: an object of the render
// the cluster does not hold was never applied.
const PRECEDENCE: readonly ObjectState[] = ["not_ready", "pending", "unread", "absent"];

/**
 * A controller's objects' readings as one answer; `absent` when the render holds none of its objects. One object that
 * answered this apply shows the controller acting; with none, the controller was not measured.
 */
export function judgeController(readings: readonly ObjectReading[]): ControllerReading {
  for (const state of PRECEDENCE) {
    const first = readings.find((r) => r.state === state);
    if (first !== undefined) {
      return {
        state: state === "pending" ? "not_reconciling" : state,
        object: first.object,
        reason: state === "not_ready" ? first.reason : null,
      };
    }
  }
  if (readings.length === 0) return { state: "absent", object: null, reason: null };
  const settled = readings.some((r) => r.state === "settled");
  return { state: settled ? "settled" : "unmeasured", object: null, reason: null };
}

export interface ControllerMeasurement {
  readonly waited_s: number;
  readonly eso: ControllerReading;
  readonly lbc: ControllerReading;
}

/** The refusals a measurement makes, ESO first; none for settled, absent, unread or unmeasured. */
export function controllerRefusals(m: ControllerMeasurement): { code: ControllerCode; detail: string }[] {
  const out: { code: ControllerCode; detail: string }[] = [];
  const { eso, lbc } = m;
  if (eso.state === "not_ready") {
    out.push({
      code: "GATE_KUBE_ESO_NOT_READY",
      detail: esoNotReadySentence(eso.object ?? "", eso.reason ?? "Unknown"),
    });
  } else if (eso.state === "not_reconciling") {
    out.push({
      code: "GATE_KUBE_ESO_NOT_RECONCILING",
      detail: esoNotReconcilingSentence(eso.object ?? "", m.waited_s),
    });
  }
  if (lbc.state === "not_reconciling") {
    out.push({
      code: "GATE_KUBE_LBC_NOT_RECONCILING",
      detail: lbcNotReconcilingSentence(lbc.object ?? "", m.waited_s),
    });
  }
  return out;
}

/** A measurement that refuses nothing, in one closed word, as an apply's answer carries it. */
export const CONTROLLERS_SUMMARIES = Object.freeze(["settled", "absent", "unread", "unmeasured"] as const);
export type ControllersSummary = (typeof CONTROLLERS_SUMMARIES)[number];
export function summaryOf(m: ControllerMeasurement): ControllersSummary {
  const states = [m.eso.state, m.lbc.state];
  if (states.includes("unread")) return "unread";
  if (states.includes("absent")) return "absent";
  return states.includes("unmeasured") ? "unmeasured" : "settled";
}

// ---- the measurement ---------------------------------------------------------------------------------------------

export interface MeasureDeps {
  /** The live object, null when absent; throws when the read is refused or unanswered. */
  get(ref: KubeRef): Promise<KubeObject | null>;
  now(): number;
  sleep(ms: number): Promise<void>;
}

/**
 * Reads every object of the controllers' kinds among `refs` until each is settled, absent, unread or unmeasured, or
 * the wait is spent, and judges each controller. A refused read is final for that object. The wait is checked before
 * each read, so it overruns by at most one read's own deadline, and the rounds are counted too, so a clock that does
 * not move still ends it.
 */
export async function measureControllers(
  deps: MeasureDeps,
  refs: readonly MeasuredRef[],
  opts: { waitMs?: number; pollMs?: number } = {},
): Promise<ControllerMeasurement> {
  const waitMs = opts.waitMs ?? SETTLE_WAIT_MS;
  const pollMs = opts.pollMs ?? SETTLE_POLL_MS;
  const ours = refs.filter((r) => ESO_KINDS.includes(r.kind) || LBC_KINDS.includes(r.kind));
  const readings = new Map<MeasuredRef, ObjectReading>(ours.map((r) => [r, readingOf(r, {})]));
  const final = (r: ObjectReading) => r.state !== "pending" && r.state !== "not_ready";
  const start = deps.now();
  const rounds = Math.ceil(waitMs / pollMs) + 1;
  const spent = () => deps.now() - start >= waitMs;
  for (let round = 0; round < rounds; round++) {
    for (const ref of ours) {
      if (final(readings.get(ref) as ObjectReading) || (round > 0 && spent())) continue;
      let live: KubeObject | null;
      try {
        live = await deps.get(ref);
      } catch {
        readings.set(ref, { object: `${ref.kind} ${ref.name}`, state: "unread", reason: null });
        continue;
      }
      readings.set(ref, readingOf(ref, live));
    }
    if ([...readings.values()].every(final) || spent() || round === rounds - 1) break;
    await deps.sleep(Math.min(pollMs, Math.max(0, waitMs - (deps.now() - start))));
  }
  const of = (kinds: readonly string[]) =>
    judgeController(ours.filter((r) => kinds.includes(r.kind)).map((r) => readings.get(r) as ObjectReading));
  return { waited_s: Math.round((deps.now() - start) / 1000), eso: of(ESO_KINDS), lbc: of(LBC_KINDS) };
}

// ---- the record in gate/cluster.json -----------------------------------------------------------------------------

/** What the gate keeps of its last measurement, beside the cluster's endpoint: the plan it followed and when. */
export interface ControllersRecord extends ControllerMeasurement {
  readonly kube_plan_sha256: string;
  readonly measured_at: string;
}

const STATES: readonly string[] = ["settled", "not_reconciling", "not_ready", "absent", "unread", "unmeasured"];
const OBJECT = new RegExp(`^(${[...ESO_KINDS, ...LBC_KINDS].join("|")}) (.{1,253})$`);
const exactly = (o: Record<string, unknown>, keys: readonly string[]) =>
  Object.keys(o).length === keys.length && keys.every((k) => Object.hasOwn(o, k));

function isReading(v: unknown): v is ControllerReading {
  if (!isObject(v) || !exactly(v, ["state", "object", "reason"]) || !STATES.includes(v.state as string)) return false;
  const name = typeof v.object === "string" ? OBJECT.exec(v.object)?.[2] : undefined;
  return (
    (v.object === null || (name !== undefined && DNS_SUBDOMAIN.test(name))) &&
    (v.reason === null || (typeof v.reason === "string" && REASON.test(v.reason)))
  );
}

/** A measurement, strictly: two readings and a whole number of seconds no longer than the wait and one read. */
export function isMeasurement(v: unknown): v is ControllerMeasurement {
  return (
    isObject(v) &&
    exactly(v, ["waited_s", "eso", "lbc"]) &&
    count(v.waited_s) !== null &&
    (v.waited_s as number) <= 600 &&
    isReading(v.eso) &&
    isReading(v.lbc)
  );
}

const ISO = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{3})?Z$/;
export function isControllersRecord(v: unknown): v is ControllersRecord {
  if (!isObject(v) || !exactly(v, ["kube_plan_sha256", "measured_at", "waited_s", "eso", "lbc"])) return false;
  const { kube_plan_sha256, measured_at, ...m } = v;
  return (
    typeof kube_plan_sha256 === "string" &&
    /^[0-9a-f]{64}$/.test(kube_plan_sha256) &&
    typeof measured_at === "string" &&
    ISO.test(measured_at) &&
    isMeasurement(m)
  );
}

/** What R11 is given of the record: read (a record, or none yet), or not read and why, in the reader's words. */
export type ControllersRead = { read: true; record: ControllersRecord | null } | { read: false; why: string };
