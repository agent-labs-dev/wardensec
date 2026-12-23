import { randomBytes } from "node:crypto";
import type { z } from "zod";
import { SEND_TEST_APPROVAL } from "../authority/words/run-request.js";
import type { DormantByDesignKind, PolicyOverlay } from "../model/config.js";
import type {
  ConsoleSecret,
  DecidingBody,
  DecisionBody,
  DecisionRefusalReason,
  SettingChange,
  SettingKey,
} from "../model/decision.js";
import type { EnrolmentRefusalReason } from "../model/enrolment.js";
import type { Finding } from "../model/finding.js";
import { type DecisionId, type FindingId, RunId, type Sha256Hex } from "../model/primitives.js";
import type { RunRequestRefusal } from "../model/run-request.js";
import { RUN_REQUEST_MAX_TTL_MS, RunRequestBody } from "../model/run-request.js";
import type { SuppressionReason } from "../model/suppression.js";
import { materialAhashOf } from "../policy/bind.js";
import { canonical } from "../policy/canonical.js";
import { attestationChallenge } from "../policy/enrolments.js";
import { runRequestBodyHash } from "../policy/run-requests.js";
import type { DashboardFinding } from "../render/dashboard-types.js";
import type { FindingsBoard } from "../state/s3.js";
import { BundleReader } from "../state/show.js";
import { formValue, MAX_FORM_BYTES } from "./http.js";
import type { ConsoleStore } from "./store.js";
import type { RequestContext } from "./types.js";

// What a decision says, and how the console drafts one.

const HIDDEN = /[\p{Cc}\p{Cf}]/u;

export type DecideTarget =
  | { kind: "finding"; fid: FindingId }
  | { kind: "config" }
  // Administering Warden itself: a setting laid over git until it lapses, or a secret value staged for the sink.
  | { kind: "admin" }
  | { kind: "decision"; id: DecisionId }
  // "Run a scan now" (model/run-request.ts). It decides nothing and applies nothing: it is a request the scanner's next
  // tick may take, signed on the same authenticator, verified by the same code, and refused by the same reader.
  | { kind: "run" };

// Every refusal code the console writes. Closed, so a refusal is logged by its code in clear.
export const REFUSAL_CODES = [
  "action",
  "actor",
  "actor_sub",
  "already_approved",
  "body",
  "broken_ledger",
  "class_facts",
  "conflict",
  "direction",
  "duplicate",
  "edge_identity",
  "ended",
  "entries",
  "expired",
  "expires",
  "fingerprint",
  "future",
  "handoff_expired",
  "handoff_other_key",
  "incomplete",
  "instance",
  "invalid",
  "key",
  "ledger_broken",
  "model",
  "moved",
  "no_rp_id",
  "no_secret_writer",
  "no_value",
  "not_a_secret",
  "not_on_board",
  "not_operator",
  "not_suppressible",
  "note",
  "reason",
  "ref_mismatch",
  "ref_not_found",
  "retired",
  "route",
  "scope",
  "secret",
  "secret_value",
  "secret_write",
  "self_approval",
  "send_test",
  "setting_key",
  "setting_value",
  "severity",
  "signature_shape",
  "stale",
  "unknown_credential",
  "what",
  "write_failed",
] as const;
export type RefusalCode =
  | (typeof REFUSAL_CODES)[number]
  | DecisionRefusalReason
  | EnrolmentRefusalReason
  | RunRequestRefusal;

export interface Refusal {
  status: number;
  // What the request log may carry: the sentence can name a person.
  code: RefusalCode;
  // A plain sentence that names the fix.
  text: string;
}

export type Outcome<T> = { ok: true; value: T } | { ok: false; refusal: Refusal };

export interface Draft {
  target: DecideTarget;
  // A decision, or a request that a scan start now.
  body: DecisionBody | RunRequestBody;
  // The console's own description, which the signer shows apart from the body, muted.
  title: string;
  // One sentence on what signing does.
  summary: string;
}

export interface BodySection {
  heading: string;
  rows: [string, string][];
}

function refused(status: number, code: RefusalCode, text: string): { ok: false; refusal: Refusal } {
  return { ok: false, refusal: { status, code, text } };
}

export interface TargetPaths {
  // The page the decision is about, the words for a link to it, and that page as a refusal names it.
  back: string;
  backLabel: string;
  draftFrom: string;
  // The draft route and the intent form id it verifies: the page that renders the draft form issues that intent.
  draft: string;
  draftForm: string;
  // The decide route and the intent form id it verifies: the review page issues that intent, and the signer carries it
  // back untouched.
  decide: string;
  decideForm: string;
}

// The one place a target's paths and form ids are spelled. The routes verify these form ids and the pages issue them,
// so a form and the route that reads it cannot drift apart.
export function targetPaths(target: DecideTarget): TargetPaths {
  if (target.kind === "finding") {
    const id = target.fid.slice(2);
    return {
      back: `/f/${id}`,
      backLabel: "Back to the finding",
      draftFrom: "the finding's page",
      draft: `/f/${id}/draft`,
      draftForm: `draft:f:${id}`,
      decide: `/f/${id}/decide`,
      decideForm: `decide:f:${id}`,
    };
  }
  if (target.kind === "config") {
    return {
      back: "/decisions/config",
      backLabel: "Back to config",
      draftFrom: "the Config page",
      draft: "/config/draft",
      draftForm: "draft:config",
      decide: "/config/decide",
      decideForm: "decide:config",
    };
  }
  if (target.kind === "admin") {
    return {
      back: "/decisions/config",
      backLabel: "Back to config",
      draftFrom: "the Config page",
      draft: "/config/admin/draft",
      draftForm: "draft:admin",
      decide: "/config/admin/decide",
      decideForm: "decide:admin",
    };
  }
  if (target.kind === "run") {
    return {
      back: "/runs",
      backLabel: "Back to runs",
      draftFrom: "the Runs page",
      draft: "/runs/request",
      draftForm: "draft:runs",
      decide: "/runs/decide",
      decideForm: "decide:runs",
    };
  }
  return {
    back: "/decisions",
    backLabel: "Back to decisions",
    draftFrom: "the Decisions page",
    draft: `/decisions/${target.id}/draft`,
    draftForm: `draft:d:${target.id}`,
    decide: `/decisions/${target.id}/decide`,
    decideForm: `decide:d:${target.id}`,
  };
}

// The target a decide form id names, or null for any other form id. It is read back through targetPaths, so it answers
// only for an id targetPaths spells; the server uses it to name the page a signed reply it cannot take belongs to.
export function decideTargetOf(formId: string): DecideTarget | null {
  if (formId === "decide:runs" || formId.startsWith("decide:runs:")) return { kind: "run" };
  const id = formId.slice(formId.lastIndexOf(":") + 1);
  const candidates: DecideTarget[] = [
    { kind: "config" },
    { kind: "admin" },
    { kind: "run" },
    { kind: "finding", fid: `f/${id}` },
    { kind: "decision", id },
  ];
  return candidates.find((t) => targetPaths(t).decideForm === formId) ?? null;
}

/** Intent form id for POST /runs/decide, bound to the signed run request's canonical body hash. */
export function runDecideFormId(bodyHash: string): string {
  return `decide:runs:${bodyHash}`;
}

// A malformed submission has no binding. The fallback cannot be an issued challenge or a body hash.
function formBinding(form: URLSearchParams | null, read: (body: unknown) => string | null): string | null {
  const raw = formValue(form, "body", MAX_FORM_BYTES);
  if (raw === null) return null;
  try {
    return read(JSON.parse(raw));
  } catch {
    return null;
  }
}

export function runDecideFormFrom(form: URLSearchParams | null): string {
  const hash = formBinding(form, (body) => {
    const parsed = RunRequestBody.safeParse(body);
    return parsed.success ? runRequestBodyHash(parsed.data) : null;
  });
  return runDecideFormId(hash ?? "unreadable");
}

// The draft forms.
export const DRAFT_FIELDS = {
  finding: ["scope", "reason", "note", "expires_days", "proposed_by_model", "model_confidence"],
  config: ["key", "entries", "note", "expires_days"],
  admin: ["what", "setting_key", "setting_value", "secret", "secret_value", "note", "expires_days"],
  decision: ["action", "note"],
  // Send test, from Settings › Alerts, names one channel.
  run: ["note", "send_test"],
} as const;
export const NOTE_MAX_CHARS = 200;

type DraftField = (typeof DRAFT_FIELDS)[keyof typeof DRAFT_FIELDS][number];

// A draft route reads a field only by a name DRAFT_FIELDS lists, so the list cannot fall behind the parser.
function field(form: URLSearchParams | null, name: DraftField, max: number): string | null {
  return formValue(form, name, max);
}

// How far a signed draft's creation time may be from the console's clock when it comes back to its decide route.
export const FRESH_MS = 15 * 60_000;
// The decide intent the review page hands the signer lasts twice that window, so a reply that comes back late is
// refused by the check that says to draft it again, not by the generic form expiry that says to reload.
export const HANDOFF_TTL_MS = 30 * 60_000;

// A decide POST whose intent has aged out.
export function lateReply(target: DecideTarget): Refusal {
  return {
    status: 400,
    code: "handoff_expired",
    text: `This signed reply came back more than ${HANDOFF_TTL_MS / 60_000} minutes after it was drafted, so nothing was recorded. Draft it again from ${targetPaths(target).draftFrom} and sign it.`,
  };
}

// A decide POST whose intent was signed with a key this console does not hold (intent.ts, `other_key`).
export function otherKeyReply(target: DecideTarget): Refusal {
  return {
    status: 400,
    code: "handoff_other_key",
    text: `This signed reply carries an intent key this console does not hold, so nothing was recorded. Draft it again from ${targetPaths(target).draftFrom} and sign it. If it happens again, the console's replicas are not reading one intent key and runbooks/R-console-edge.md says how to tell.`,
  };
}

// ---- the words ----

export const REASON_WORD: Readonly<Record<SuppressionReason, string>> = {
  accepted_risk: "accepted risk",
  false_positive: "false positive",
  documented_exception: "documented exception",
  compensating_control: "compensating control",
  not_affected: "not affected",
  withdrawn_by_source: "withdrawn by its source",
  private_package: "private package",
};

type OverlayKey = keyof PolicyOverlay;

const OVERLAY_WORD: Readonly<Record<OverlayKey, string>> = {
  deployer_principals: "Deployer principal",
  known_external_accounts: "Known external account",
  intentionally_public_buckets: "Intentionally public bucket",
  weak_imds_asgs: "IMDSv1 allowed on",
  image_registries: "Image registry",
  dormant_by_design: "Kept idle by design",
  cluster_admins: "Cluster admin",
};

export const SETTING_WORD: Readonly<Record<SettingKey, string>> = {
  "digest.min_severity": "Digest minimum severity",
  "llm.enabled": "Model",
  "llm.chat.spend_cap_day_usd": "Chat spend cap for a day",
};

export function settingValueWords(value: SettingChange["value"]): string {
  if (typeof value === "boolean") return value ? "on" : "off";
  if (typeof value === "number") return `US$${value.toFixed(2)}`;
  return value.toUpperCase();
}

// The secret the console may set and may never read.
export const SECRET_WORD: Readonly<Record<ConsoleSecret, string>> = {
  model_key: "the model key",
};

// An allowlists.dormant_by_design kind in words; the signer's page carries the same table (src/signer/page.ts).
const DORMANT_KIND_WORD: Readonly<Record<DormantByDesignKind, string>> = {
  break_glass: "break glass",
  org_access: "organization access",
  bootstrap: "bootstrap",
  warden: "Warden itself",
};

// Times as the signer prints them: the UTC minute, never a locale, so both pages say exactly the same thing.
export function whenText(iso: string): string {
  return /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}/.test(iso)
    ? `${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC`
    : iso;
}

function overlayRows(overlay: PolicyOverlay): [string, string][] {
  const rows: [string, string][] = [];
  for (const e of overlay.deployer_principals ?? []) rows.push([OVERLAY_WORD.deployer_principals, e]);
  for (const e of overlay.known_external_accounts ?? []) {
    rows.push([OVERLAY_WORD.known_external_accounts, `${e.id}: ${e.reason}, until ${whenText(e.expires)}`]);
  }
  for (const e of overlay.intentionally_public_buckets ?? []) rows.push([OVERLAY_WORD.intentionally_public_buckets, e]);
  for (const e of overlay.weak_imds_asgs ?? []) {
    rows.push([OVERLAY_WORD.weak_imds_asgs, `${e.asg_or_lt_tag}, at most ${e.max_count} instances`]);
  }
  for (const e of overlay.image_registries ?? []) rows.push([OVERLAY_WORD.image_registries, e]);
  for (const e of overlay.dormant_by_design ?? []) {
    rows.push([
      OVERLAY_WORD.dormant_by_design,
      `${e.arn}: ${DORMANT_KIND_WORD[e.kind]}, owner ${e.owner}; ${e.reason}; reviewed ${e.reviewed}, until ${whenText(e.expires)}`,
    ]);
  }
  for (const e of overlay.cluster_admins ?? []) {
    rows.push([
      OVERLAY_WORD.cluster_admins,
      `${e.arn}: owner ${e.owner}; ${e.reason}; reviewed ${e.reviewed}, until ${whenText(e.expires)}`,
    ]);
  }
  return rows;
}

function decidingSection(b: DecisionBody | DecidingBody, by: string): BodySection {
  const rows: [string, string][] = [];
  let heading = "Add entries to the allowlists";
  if (b.kind === "suppress" && b.target !== undefined) {
    heading = "Stop reporting one finding";
    rows.push(
      ["Finding", b.target.finding_id],
      ["Rule", b.target.rule_id],
      ["Severity cap", b.target.max_severity.toUpperCase()],
    );
  } else if (b.kind === "accept_class" && b.class !== undefined) {
    heading = "Accept a class of findings";
    rows.push(["Applies to", "every current and future finding with exactly these facts"], ["Rule", b.class.rule_id]);
    for (const key of Object.keys(b.class.facts).sort()) rows.push([`Fact ${key}`, String(b.class.facts[key])]);
    rows.push(["Severity cap", b.class.max_severity.toUpperCase()]);
  } else if (b.kind === "setting" && b.setting !== undefined) {
    heading = "Change one setting until it lapses";
    rows.push(["Setting", SETTING_WORD[b.setting.key]], ["To", settingValueWords(b.setting.value)]);
  } else if (b.kind === "secret_stage" && b.secret !== undefined) {
    // The value is never in the body: the body reaches the ledger, and the ledger is public for ever to everyone who
    // can read the bucket.
    heading = "Stage a secret value";
    rows.push(
      ["Secret", SECRET_WORD[b.secret.secret]],
      ["Fingerprint", b.secret.fingerprint],
      ["Draft handle", b.secret.value_id],
    );
  } else if (b.overlay !== undefined) {
    rows.push(...overlayRows(b.overlay));
  }
  if (b.reason !== undefined) rows.push(["Reason", REASON_WORD[b.reason]]);
  if (b.expires !== undefined) rows.push(["Until", whenText(b.expires)]);
  if (b.proposed_by_model !== undefined || b.model_confidence !== undefined) {
    const confidence = b.model_confidence === undefined ? "" : `, ${b.model_confidence} confidence`;
    rows.push(["Proposed by the model", `${b.proposed_by_model === true ? "yes" : "no"}${confidence}`]);
  }
  rows.push(["Note", b.note], [by, b.actor], ["Instance", b.instance_id], ["Created", whenText(b.created)]);
  return { heading, rows };
}

// The body in words, from the body alone: the signer's page says exactly this.
export function describeRunRequest(body: RunRequestBody): BodySection[] {
  const test = body.send_test;
  return [
    {
      heading: test === undefined ? "Ask Warden to scan now" : "Ask Warden to send a test message",
      rows: [
        [
          "What this does",
          test === undefined
            ? "asks the scanner to start a run at its next check; it changes nothing else"
            : `${SEND_TEST_APPROVAL} The request names channel ${test}.`,
        ],
        ["Note", body.note],
        ["Requested by", body.actor],
        ["Instance", body.instance_id],
        ["Created", whenText(body.created)],
        ["Valid until", whenText(body.not_after)],
      ],
    },
  ];
}

export function describeBody(body: DecisionBody | RunRequestBody): BodySection[] {
  if (body.kind === "run") return describeRunRequest(body);
  if (body.kind !== "approve" && body.kind !== "revoke") return [decidingSection(body, "Signed by")];
  const act: BodySection = {
    heading:
      body.kind === "approve" ? "You are approving another operator's decision" : "You are revoking this decision",
    rows: [
      ["Note", body.note],
      ["Signed by", body.actor],
      ["Instance", body.instance_id],
      ["Created", whenText(body.created)],
    ],
  };
  return body.target_body === undefined ? [act] : [act, decidingSection(body.target_body, "Decided by")];
}

// ---- the quorum ----

// How many operators a decision needs is not in the body: it is the roster `approvals`, which the signer
// cannot read. So the body's words above never state it, and the console says it beside them, from the reviewed file.

// ---- the hand-offs ----

export interface SignHandoff {
  v: 1;
  return: string;
  intent: string;
  body: DecisionBody | RunRequestBody;
  credentials: string[];
  context: { title: string };
}

// A URL fragment never reaches a server: not the console's, not Cloudflare's, not the signer's.
export function fragmentOf(value: unknown): string {
  return Buffer.from(JSON.stringify(value), "utf8").toString("base64url");
}

export function signLink(signingHostname: string, handoff: SignHandoff): string {
  return `https://${signingHostname}/sign#${fragmentOf(handoff)}`;
}

// The passkey hand-off.
export interface EnrolHandoff {
  v: 1;
  kind: "enroll_credential" | "revoke_credential";
  intent: string;
  instance_id: string;
  created: string;
  actor: string;
  actor_sub: string;
  nonce: string;
  note: string;
  // enroll_credential.
  challenge?: string;
  first?: boolean;
  // The credential ids this operator already holds: what the authenticator must not duplicate, and — for anyone who
  // holds one — what must authorise the new key.
  exclude?: string[];
  edge_token_hash?: string;
  // revoke_credential: the key being withdrawn, and the label the page shows so a person knows which device it is.
  credential_id?: string;
  spki_fingerprint?: string;
  label?: string;
}

// The two passkey forms, named here because the Passkeys page issues the intents and routes/passkeys.ts verifies them:
// one place, so a page cannot issue an intent for a form its route does not accept.
export const REGISTER_FORM = "passkeys:register";
export const REVOKE_FORM = "passkeys:revoke";

/** Intent form id for POST /passkeys/register, bound to the server-issued 32-byte ceremony challenge. */
export function registerFormFor(challenge: string): string {
  return `${REGISTER_FORM}:${challenge}`;
}

/** Extracts the registration challenge from a posted enrolment form to bind intent verification. */
export function registerFormFrom(form: URLSearchParams | null): string {
  const challenge = formBinding(form, (value) => {
    const body = value as { attestation?: { client_data_json?: unknown } } | null;
    const clientData = body?.attestation?.client_data_json;
    return typeof clientData === "string" ? attestationChallenge(clientData) : null;
  });
  return registerFormFor(challenge ?? "unreadable");
}

export function enrolLink(signingHostname: string, handoff: EnrolHandoff): string {
  return `https://${signingHostname}/register#${fragmentOf(handoff)}`;
}

// ---- the board ----

export interface OnBoard {
  runId: RunId;
  shown: z.infer<typeof DashboardFinding>;
  finding: Finding;
  board: FindingsBoard;
  // The material hash of the finding's cited records in that run: what a suppression binds (I8), computed exactly as
  // the console's exception draft and the engine compute it.
  ahash: Sha256Hex;
}

// A finding as the current board carries it, with the run's own copy of it and of its cited records.
export async function findOnBoard(store: ConsoleStore, fid: string): Promise<OnBoard | null> {
  const dash = await store.dashboard();
  const shown = dash?.findings.find((f) => f.fid === fid);
  const runId = RunId.safeParse(dash?.run.run_id);
  if (shown === undefined || !runId.success) return null;
  const board = await store.state.getFindings(runId.data);
  const finding = board?.findings.find((f) => f.finding_id === fid);
  if (board === null || finding === undefined) return null;
  const cited = await new BundleReader(store.state).citedRecords(runId.data, finding);
  return { runId: runId.data, shown, finding, board, ahash: materialAhashOf(finding, cited.cited) };
}

function actorOf(ctx: RequestContext): Outcome<string> {
  return ctx.identity.email === null
    ? refused(403, "not_operator", "Only an operator signed in with an e-mail address can draft a decision.")
    : { ok: true, value: ctx.identity.email };
}

function noteOf(form: URLSearchParams | null): Outcome<string> {
  const note = (field(form, "note", 2000) ?? "").trim();
  if (note.length === 0 || note.length > NOTE_MAX_CHARS || HIDDEN.test(note)) {
    return refused(
      400,
      "note",
      `Write a note of one line, up to ${NOTE_MAX_CHARS} characters, saying why. It is recorded with the decision.`,
    );
  }
  return { ok: true, value: note };
}

function baseFields(ctx: RequestContext, actor: string) {
  return {
    v: 1,
    instance_id: ctx.deps.config.config.instance_id,
    created: ctx.now.toISOString(),
    actor,
    // 16 random bytes: two identical requests are two bodies, and a copied body is a replay.
    nonce: randomBytes(16).toString("base64url"),
  };
}

// The Runs page's one operator form.
export function draftForRun(ctx: RequestContext): Outcome<Draft> {
  const actor = actorOf(ctx);
  if (!actor.ok) return actor;
  // Send test names one channel. Its note says so in fixed words unless the person wrote one.
  const test = (field(ctx.req.form, "send_test", 16) ?? "").trim();
  const typed = (field(ctx.req.form, "note", 2000) ?? "").trim();
  const note = test !== "" && typed === "" ? ({ ok: true, value: "Send test" } as const) : noteOf(ctx.req.form);
  if (!note.ok) return note;
  const candidate = {
    ...baseFields(ctx, actor.value),
    kind: "run" as const,
    not_after: new Date(ctx.now.getTime() + RUN_REQUEST_MAX_TTL_MS).toISOString(),
    note: note.value,
    ...(test === "" ? {} : { send_test: test }),
  };
  const parsed = RunRequestBody.safeParse(candidate);
  if (!parsed.success) {
    return refused(400, "invalid", "This request does not validate. Write the note again and press the button.");
  }
  try {
    canonical(parsed.data);
  } catch {
    return refused(400, "invalid", "This request carries text that cannot be signed. Write the note again.");
  }
  return {
    ok: true,
    value: {
      target: { kind: "run" },
      body: parsed.data,
      title: test === "" ? "Run a scan now" : "Send a test message",
      summary:
        test === ""
          ? "Signing records a request that Warden scan now. The scanner takes it at its next check, subject to this install's own limits; nothing else changes."
          : SEND_TEST_APPROVAL,
    },
  };
}
