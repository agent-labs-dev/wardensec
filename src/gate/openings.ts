import { createHash } from "node:crypto";
import type { FoldState } from "../authority/kernel/fold.js";
import { AwsError } from "../awslite/http.js";
import { isEgressHostName } from "../egress/config.js";
import { doorKey } from "../notary/door-address.js";
import { readOpeningFile } from "../notary/opening.js";
import { needsWebhookStage, webhookHostKey } from "./webhook-hosts.js";

// the production source of `ReconcileDeps.channelOpening` (defined here). The notary stores each
// `witness.channels` record's openings, and genesis's owner channel opening, write-once at
// `door/<record_sha256>.json` (notary/opening.ts), the prefix only it writes and only the gate reads. This reads
// them for the applied records, newest first, then position 0, and answers a channel's address and nonce. It proves
// nothing itself: effective.ts proves each opening against the effective channel's fingerprint before any
// subscription is derived, so a wrong file opens nothing.

export type ChannelOpeningReader = (
  channel_id: string,
) => Promise<{ readonly address: string; readonly nonce: string } | null>;

/** At most this many applied channel records are read for one reconcile. */
export const MAX_OPENING_RECORDS = 64;

export function channelOpeningReader(
  get: (key: string) => Promise<Uint8Array | null>,
  state: FoldState,
  skip?: (sha: string) => Promise<boolean>,
): ChannelOpeningReader {
  const records = state.decisions
    .filter((d) => d.kind === "witness.channels" && d.status === "applied")
    .map((d) => d.body_sha256)
    .reverse()
    .slice(0, MAX_OPENING_RECORDS);
  // Position 0 last: a channel genesis made effective and a later set kept is opened only there.
  const genesis = state.install?.genesis_body_sha256;
  if (typeof genesis === "string" && /^[0-9a-f]{64}$/.test(genesis)) records.push(genesis);
  let loaded: ReturnType<typeof load> | null = null;
  const load = async () => {
    const out = new Map<string, { address: string; nonce: string }>();
    let unread = false;
    for (const sha of records) {
      if (await skip?.(sha)) continue;
      let bytes: Uint8Array | null = null;
      try {
        bytes = await get(doorKey(sha));
      } catch {
        unread = true;
      }
      const seal = readOpeningFile(bytes);
      if (seal === null || !("openings" in seal)) continue;
      for (const o of seal.openings) {
        if (!out.has(o.channel_id)) out.set(o.channel_id, { address: o.address, nonce: o.nonce });
      }
    }
    return { out, unread };
  };
  return async (channel_id) => {
    loaded ??= load();
    const { out, unread } = await loaded;
    const value = out.get(channel_id);
    if (!value && unread) throw new Error("an alert recipient opening could not be read");
    return value ?? null;
  };
}

// ----: the staged values for the push step ----------------------------------------------------------------
//
// A `secret.stage` record names a value by its sha256; the console sealed the value to the drafted body and the notary,
// once the record landed, stored it at `door/<record_sha256>.json` (notary/opening.ts). The gate, and only the gate,
// reads those openings for the applied stages of the scanner's two secrets (`notify_address`, `webhook_signing_key`),
// proves each value against its record's fingerprint, and writes the proved values to the push step's secret
// `wardensec/<InstallId>/push-staged`, which ESO syncs into Kubernetes Secret `wardensec-push-staged` and the scanner
// alone mounts (charts/wardensec/templates/externalsecret.yaml, cronjobs.yaml). A value that does not prove, or whose opening is missing, reaches nobody and refuses its record.
//
// The secret holds two string fields, the Secret's two data keys: `notify_address`, every proved notify value (a Slack
// incoming-webhook URL or a signed webhook's URL), one per line in ledger order; and `webhook_signing_key`, the newest
// applied signing key stage's value when it proved, or "" (never an older key). A staged value with whitespace or a
// control character is refused, so a line is a value. An opening that could not be read (not one that failed its
// proof) leaves the secret unwritten and refuses GATE_PARAM_NOT_READ.
// Which of them is used is the push step's to decide, against the signed channel set (slackTargets): staging a value
// adds no channel.

/** The push step's two secrets, the ones this path writes. */
export const PUSH_STAGED_SECRETS = Object.freeze(["notify_address", "webhook_signing_key"] as const);
/** The largest staged value: the seal's own bound. */
export const STAGED_VALUE_MAX_CHARS = 512;
const PRINTABLE = /^[\x21-\x7e]+$/;

export interface PushStagedValues {
  readonly notify_address: readonly string[];
  readonly webhook_signing_key: string | null;
}

export interface PushStagedPlan {
  /** False when no scanner stage was ever applied: the secret is left as it is. */
  readonly due: boolean;
  /** The secret's string: two string fields, never logged. */
  readonly text: string;
  /** The request token: one per ledger history of the stages, so a repeat makes no version and A, B, A still moves. */
  readonly token: string;
  /**
   * True when an applied stage's opening could not be read (as opposed to read and failed its proof): the secret must
   * then be left as it is, since a write would drop that value from every channel until a later reconcile.
   */
  readonly unread: boolean;
  /** Each applied scanner stage, whether its opening was read, and whether it proved. */
  readonly stages: readonly { readonly record_sha256: string; readonly proved: boolean; readonly read: boolean }[];
}

const sha256Hex = (s: string): string => createHash("sha256").update(s, "utf8").digest("hex");

/** The secret's string for these values: the two data keys the chart's ExternalSecret reads, in a fixed order. */
export function pushStagedText(v: PushStagedValues): string {
  return JSON.stringify({
    notify_address: v.notify_address.join("\n"),
    webhook_signing_key: v.webhook_signing_key ?? "",
  });
}

type PushStage = FoldState["secret_records"]["stages"][number];

/** Reserve the newest opening of each active address and the newest key before filling the remaining history. */
export function appliedPushStages(state: FoldState) {
  const scanner = (s: string) => (PUSH_STAGED_SECRETS as readonly string[]).includes(s);
  const applied = new Set(
    state.decisions.filter((d) => d.kind === "secret.stage" && d.status === "applied").map((d) => d.body_sha256),
  );
  const all = (state.secret_records?.stages ?? []).filter((s) => scanner(s.secret) && applied.has(s.by));
  const effective = new Set(
    (state.witness_records?.channels ?? []).filter((c) => c.kind === "webhook").map((c) => c.fp),
  );
  const addresses = new Map<string, PushStage>();
  let key: PushStage | null = null;
  for (const stage of all) {
    if (stage.secret === "webhook_signing_key") key = stage;
    else if (effective.has(stage.fingerprint)) addresses.set(stage.fingerprint, stage);
  }
  const selected = new Set(addresses.values());
  if (key) selected.add(key);
  if (selected.size > MAX_OPENING_RECORDS) return null;
  for (let i = all.length - 1; i >= 0 && selected.size < MAX_OPENING_RECORDS; i--) {
    const stage = all[i];
    if (stage) selected.add(stage);
  }
  return { stages: all.filter((s) => selected.has(s)), addresses, key };
}

/**
 * The fingerprint (sha256 of the value) of the signing key the keepers staged last: the newest applied
 * `webhook_signing_key` stage, or null when none applied. The courier signs only with a mounted key of exactly this
 * fingerprint (run/lifecycle.ts stagedCourierKey), and the gate writes no other key.
 */
export function stagedSigningKeyFingerprint(state: FoldState): string | null {
  return appliedPushStages(state)?.key?.fingerprint ?? null;
}

/** A missing read can be retried. A file that does not open its signed fingerprint proves nothing. */
async function openStage(get: PushStagedPort["get"], stage: PushStage) {
  let bytes: Uint8Array | null;
  try {
    bytes = await get(doorKey(stage.by));
  } catch {
    return undefined;
  }
  if (bytes === null) return undefined;
  const seal = readOpeningFile(bytes);
  const value = seal !== null && "value" in seal ? seal.value : null;
  return value !== null &&
    value.length <= STAGED_VALUE_MAX_CHARS &&
    PRINTABLE.test(value) &&
    sha256Hex(value) === stage.fingerprint
    ? value
    : null;
}

function webhookHost(value: string | null) {
  if (!value || !/^https:\/\/[a-z0-9.-]+(?::443)?(?:[/?#]|$)/i.test(value)) return null;
  try {
    const host = new URL(value).hostname;
    return isEgressHostName(host) ? host : null;
  } catch {
    return null;
  }
}

/** The console cannot open door files. Publish only the verified DNS name for the exact signed review. */
export async function projectWebhookHost(
  store: Pick<import("./lease.js").GateStore, "get" | "putIfAbsent">,
  get: PushStagedPort["get"],
  stage: PushStage,
) {
  if (stage.secret !== "notify_address") return true;
  const key = webhookHostKey(stage.by);
  const prior = await store.get(key);
  if (prior !== null) return true;
  const value = await openStage(get, stage);
  if (value === undefined) return false;
  const host = webhookHost(value);
  if (!host) return true;
  const bytes = Buffer.from(JSON.stringify(host));
  if ((await store.putIfAbsent(key, bytes)) === "put") return true;
  const existing = await store.get(key);
  return existing !== null && bytes.equals(existing);
}

/** Only open addresses selected by effective webhook fingerprints. Never expose the URL to a stack plan. */
export async function effectiveWebhookHosts(state: FoldState, get: PushStagedPort["get"] | undefined) {
  const selected = appliedPushStages(state);
  if (selected === null) return "unread" as const;
  const hosts = new Set<string>();
  for (const channel of state.witness_records?.channels ?? []) {
    if (!needsWebhookStage(state, channel)) continue;
    const stage = selected.addresses.get(channel.fp);
    if (!stage) return "unproved" as const;
    const value = get && (await openStage(get, stage));
    if (value === undefined) return "unread" as const;
    const host = webhookHost(value);
    if (!host) return "unproved" as const;
    hosts.add(host);
  }
  return [...hosts].sort();
}

/**
 * What the push step's secret should hold for this fold: the applied stages of the scanner's secrets, each opened from
 * the notary's store and proved against its fingerprint. Active selections take priority over ancillary stages.
 */
export async function planPushStaged(
  get: (key: string) => Promise<Uint8Array | null>,
  state: FoldState,
  skipped: ReadonlySet<string> = new Set(),
): Promise<PushStagedPlan> {
  const scanner = (s: string) => (PUSH_STAGED_SECRETS as readonly string[]).includes(s);
  const all = (state.secret_records?.stages ?? []).filter((s) => scanner(s.secret));
  const selected = appliedPushStages(state);
  if (!selected) return { due: true, text: "", token: "", unread: true, stages: [] };
  // The signing key is the newest applied stage's or none: an older key never stands in for a newer stage that did
  // not prove (a rotated, leaked key stays out of service).
  const newestKey = selected.key?.by;
  const notify: string[] = [];
  let key: string | null = null;
  let unread = false;
  const out: { record_sha256: string; proved: boolean; read: boolean }[] = [];
  for (const s of selected.stages) {
    if (skipped.has(s.by)) continue;
    const value = await openStage(get, s);
    if (value === undefined) unread = true;
    out.push({ record_sha256: s.by, proved: value != null, read: value !== undefined });
    if (value == null) continue;
    if (s.secret === "webhook_signing_key") {
      if (s.by === newestKey) key = value;
    } else if ((selected.addresses.get(s.fingerprint) ?? s) === s && !notify.includes(value)) notify.push(value);
  }
  const text = pushStagedText({ notify_address: notify, webhook_signing_key: key });
  const history = state.decisions
    .filter((d) => d.kind === "secret.stage")
    .map((d) => `${d.body_sha256}:${d.status}`)
    .join(",");
  return { due: all.length > 0, unread, text, token: sha256Hex(`${text}\n${history}`), stages: out };
}

/** The push-staged port reconcile drives: one idempotent write of the secret's string. */
export interface PushStagedPort {
  /** The notary's store (`door/`), read for each applied stage's opening. */
  readonly get: (key: string) => Promise<Uint8Array | null>;
  /** Writes the secret's string under the request token; false when the write failed. */
  readonly put: (text: string, token: string) => Promise<boolean | "pending">;
}

/** The production port: the release bucket's `door/` prefix and Secrets Manager's PutSecretValue on the one secret. */
export function pushStagedPort(o: {
  readonly get: (key: string) => Promise<Uint8Array | null>;
  readonly secrets: { putSecretValue(id: string, text: string, token: string): Promise<{ versionId: string }> };
  readonly installId: string;
}): PushStagedPort {
  const id = pushStagedSecretName(o.installId);
  return {
    get: o.get,
    put: async (text, token) => {
      try {
        const result = await o.secrets.putSecretValue(id, text, token);
        return result.versionId === token ? true : "pending";
      } catch (error) {
        if (
          error instanceof AwsError &&
          error.status >= 400 &&
          error.status < 500 &&
          error.kind !== "throttled" &&
          error.kind !== "malformed" &&
          error.kind !== "conflict"
        )
          return false;
        return "pending";
      }
    },
  };
}

/** `wardensec/<InstallId>/push-staged`: the hub's PushStagedSecret. */
export function pushStagedSecretName(installId: string): string {
  return `wardensec/${installId}/push-staged`;
}
