import { z } from "zod";
import { DecisionSignature } from "./decision.js";
import { QUARTER_HOUR_MS } from "./grid.js";
import { addIssue, Email, InstanceId, IsoDateTime, RunId, Sha256Hex } from "./primitives.js";
import { RunProfile } from "./profile.js";

// "Run a scan now" (the tick gate in src/run/gate.ts). A request never creates a Job or a Pod.

// A captured request dies fast; its signed not_after bounds it and covers the next gate, 30 min whatever the tick.
export const RUN_REQUEST_MAX_TTL_MS = 2 * QUARTER_HOUR_MS;

const b64url = (min: number, max: number) =>
  z
    .string()
    .min(min)
    .max(max)
    .regex(/^[A-Za-z0-9_-]+$/, "expected base64url");

const Note = z
  .string()
  .min(1)
  .max(200)
  .regex(/^[^\p{Cc}\p{Cf}]+$/u, "one line, no control characters");

// What the operator's authenticator signs: the challenge is sha256(RFC 8785 canonical JSON of this object), exactly as
// a decision body's is (the canonical body hash).
export const RunRequestBody = z
  .strictObject({
    v: z.literal(1),
    kind: z.literal("run"),
    // Binds the signature to one instance: a request signed for staging starts nothing in production.
    instance_id: InstanceId,
    created: IsoDateTime,
    not_after: IsoDateTime,
    actor: Email,
    // 16+ random bytes: two identical requests are two different bodies, and a copied body is a replay.
    nonce: b64url(22, 64),
    note: Note,
    // Send test.
    send_test: z
      .string()
      .regex(/^C-[0-9a-f]{8}$/, "a channel id")
      .optional(),
  })
  .check((ctx) => {
    const created = Date.parse(ctx.value.created);
    const notAfter = Date.parse(ctx.value.not_after);
    if (!(notAfter > created)) addIssue(ctx, ["not_after"], "not_after must follow created");
    if (notAfter - created > RUN_REQUEST_MAX_TTL_MS) {
      addIssue(ctx, ["not_after"], `not_after at most ${RUN_REQUEST_MAX_TTL_MS / 60_000} minutes after created`);
    }
  });
export type RunRequestBody = z.infer<typeof RunRequestBody>;

// The object under console/runs/<ULID>.json: the body the passkey signed, with the assertion beside it. The console
// writes it with If-None-Match and the bucket policy's DenyRunRequestOverwrite refuses any write without that header,
// so a request, like a decision record, can never be replaced.
export const RunRequest = RunRequestBody.extend({ sig: DecisionSignature });
export type RunRequest = z.infer<typeof RunRequest>;

// A request object is small by construction; anything larger is not one. The gate caps its reads at this.
export const RUN_REQUEST_MAX_BYTES = 8 * 1024;

// Why a request did not start a run, or that it did.
export const RunRequestVerdict = z.enum(["accepted", "refused", "expired"]);
export type RunRequestVerdict = z.infer<typeof RunRequestVerdict>;

// Why a request was refused. `signature` and `not_operator` are a console that cannot produce an operator's signature,
// which is the interesting case: a handful in a UTC day is worth a self finding.
export const RunRequestRefusal = z.enum([
  "foreign_instance",
  "future",
  "malformed",
  "not_operator",
  "unknown_credential",
  "no_rp_id",
  "signature",
  // A signed run request body_hash already settled under an earlier ULID.
  "replay",
  // A good request the limits held at the check that read it, answered rather than left to lapse.
  "min_gap",
  "daily_limit",
  "uncounted",
]);
export type RunRequestRefusal = z.infer<typeof RunRequestRefusal>;

export const RunRequestRecord = z
  .strictObject({
    v: z.literal(1),
    // The request's own key under console/runs/, without the prefix or the suffix.
    request_id: z.string().regex(/^[0-9A-HJKMNP-TV-Z]{26}$/, "expected a ULID"),
    instance_id: InstanceId,
    verdict: RunRequestVerdict,
    // When the gate decided, not when the console asked.
    decided: IsoDateTime,
    // accepted: the run this request started. Absent otherwise.
    run_id: RunId.optional(),
    // accepted: a scheduled scan that check started anyway answered it; it is no manual run and not counted as one.
    served_by: z.literal("scheduled").optional(),
    // refused: which check said no. Absent otherwise.
    why: RunRequestRefusal.optional(),
    // The body hash the signature was checked against; absent when the object did not parse as a body at all.
    body_hash: Sha256Hex.optional(),
  })
  .check((ctx) => {
    const r = ctx.value;
    if (r.verdict === "accepted" && r.run_id === undefined)
      addIssue(ctx, ["run_id"], "an accepted request names a run");
    if (r.verdict !== "accepted" && r.run_id !== undefined) {
      addIssue(ctx, ["run_id"], "only an accepted request names a run");
    }
    if (r.verdict !== "accepted" && r.served_by !== undefined) {
      addIssue(ctx, ["served_by"], "only an accepted request is served");
    }
    if (r.verdict === "refused" && r.why === undefined) addIssue(ctx, ["why"], "a refusal names its reason");
    if (r.verdict !== "refused" && r.why !== undefined) addIssue(ctx, ["why"], "only a refusal names a reason");
  });
export type RunRequestRecord = z.infer<typeof RunRequestRecord>;

export const RUN_REQUEST_RECORD_MAX_BYTES = 4 * 1024;

// The scanner's terminal failure, independent of its board and manifest.
export const RunFailure = z.strictObject({
  v: z.literal(1),
  run_id: RunId,
  instance_id: InstanceId,
  finished: IsoDateTime,
  step: z.string().regex(/^[a-z_]{1,24}$/),
  reason: z.enum(["invalid_rules_input", "time_limit", "error"]),
});
export type RunFailure = z.infer<typeof RunFailure>;

// runs/<run_id>.started.json: written by the gate at the moment it commits, before the run does anything else.
export const RunStartTrigger = z.enum(["scheduled", "manual", "break_glass", "tick"]);
export type RunStartTrigger = z.infer<typeof RunStartTrigger>;

export const RunStart = z.strictObject({
  v: z.literal(1),
  run_id: RunId,
  instance_id: InstanceId,
  started: IsoDateTime,
  trigger: RunStartTrigger,
  // absent on a marker written before profiles.
  profile: RunProfile.optional(),
  // The pod this run is executing in, as HOSTNAME reports it; absent out of cluster.
  pod_name: z.string().min(1).max(253).optional(),
  // the request under console/runs/ this run answers (manual, or scheduled with a waiting request).
  request_id: z
    .string()
    .regex(/^[0-9A-HJKMNP-TV-Z]{26}$/, "expected a ULID")
    .optional(),
  // scheduled only: the grid point this run answered for.
  due_at: IsoDateTime.optional(),
});
export type RunStart = z.infer<typeof RunStart>;

export const RUN_START_MAX_BYTES = 4 * 1024;

// A request for a customer-rule preview (step 3). It travels the run-request path: the console writes it under
// console/runs/ as `preview-<ULID>.json`, and the wardensec-preview worker, never the lane worker, serves it.
export const PREVIEW_WINDOWS = [1, 7, 14, 30] as const;
export const PREVIEW_DEFAULT_WINDOW = 30;
export const PREVIEW_MAX_QUEUED_PER_KEEPER = 3;
export const PreviewRequest = z
  .strictObject({
    v: z.literal(1),
    kind: z.literal("preview"),
    instance_id: InstanceId,
    created: IsoDateTime,
    not_after: IsoDateTime,
    // The keeper who asked, as the console's authority names them (a ledger id, never typed text): the queue is counted
    // per keeper.
    actor: z.string().regex(/^[A-Za-z0-9._:@+-]{1,128}$/),
    nonce: b64url(22, 64),
    // sha256 over the canonical form of {lang, fields_sha256, match}: the file's name, `previews/<key>.json`.
    key: z.string().regex(/^[0-9a-f]{64}$/),
    // The conditions (a WDC1 `match`), checked by the reader against the rule schema; opaque here.
    match: z.json(),
    window_days: z.union([z.literal(1), z.literal(7), z.literal(14), z.literal(30)]).optional(),
  })
  .check((ctx) => {
    const created = Date.parse(ctx.value.created);
    const notAfter = Date.parse(ctx.value.not_after);
    if (!(notAfter > created)) addIssue(ctx, ["not_after"], "not_after must follow created");
    if (notAfter - created > RUN_REQUEST_MAX_TTL_MS) {
      addIssue(ctx, ["not_after"], `not_after at most ${RUN_REQUEST_MAX_TTL_MS / 60_000} minutes after created`);
    }
  });
export type PreviewRequest = z.infer<typeof PreviewRequest>;

// console/runs/measure-<ULID>.json: an ask to measure a quieting allowlist change (policy/measure.ts). Never authority.
export const MEASURE_REQUEST_WINDOW_MS = 3 * 86_400_000;
export const MEASURE_MAX_PER_RUN = 4;
export const MeasureRequest = z.strictObject({
  v: z.literal(1),
  kind: z.literal("measure"),
  instance_id: InstanceId,
  created: IsoDateTime,
  actor: z.string().regex(/^[A-Za-z0-9._:@+-]{1,128}$/),
  change: z.json(),
});
export type MeasureRequest = z.infer<typeof MeasureRequest>;
