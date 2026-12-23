import { DecisionSignature } from "../model/decision.js";
import { RUN_REQUEST_MAX_TTL_MS, RunRequestBody } from "../model/run-request.js";
import { untrusted } from "../obs/untrusted.js";
import { canonical } from "../policy/canonical.js";
import { FUTURE_SKEW_MS, runRequestBodyHash, runRequestRefusal } from "../policy/run-requests.js";
import { isStateError } from "../state/errors.js";
import { type SendTestRefusal, sendTestChannel } from "./authority/channels.js";
import { formValue, MAX_FORM_BYTES, redirect } from "./http.js";
import { readCauseOf } from "./model/read-model.js";
import { renderRefusal } from "./pages/review.js";
import { type DecideTarget, FRESH_MS, type Outcome, type Refusal, type RefusalCode, targetPaths } from "./review.js";
import { signingKeysOf } from "./signing-keys.js";
import type { ConsoleResponse, RequestContext } from "./types.js";
import { readFailures } from "./words/read-failures.js";
import { NOT_A_SIGNER, NOT_YOUR_PASSKEY } from "./words/refusals.js";

// POST /runs/decide: a signed request that a scan start now comes back from the signer with its assertion and the
// console's own intent. Never that the run started.

const TARGET: DecideTarget = { kind: "run" };

// why a Send test names no channel it may reach, one sentence per closed word.
const SEND_TEST_WORDS: Readonly<Record<SendTestRefusal | "no_ledger", string>> = {
  unknown_channel: "That is not a channel id, so nothing was recorded.",
  not_effective:
    "That channel is not in effect: it is still waiting, or it was removed. Nothing was recorded; send a test once Settings, Alerts shows it in effect.",
  no_signing_key: "Stage a signing key in Settings › Alerts before testing a signed webhook. Nothing was recorded.",
  not_sendable:
    "This request can test a staged Slack channel or signed webhook. Use Settings › Alerts to test Notice or Pager.",
  not_staged: "The address behind that channel is not staged and in effect, so nothing was recorded.",
  no_ledger: readFailures.channel("incomplete"),
};

/** A Send test must name an effective channel the console can test. */
export async function sendTestRefusal(ctx: RequestContext, channel_id: string): Promise<string | null> {
  const authority = ctx.deps.authority;
  if (authority === undefined) return SEND_TEST_WORDS.no_ledger;
  let state: Awaited<ReturnType<typeof authority.fold>>;
  try {
    state = await authority.fold();
  } catch (e) {
    return readFailures.channel(readCauseOf(e));
  }
  if (state.degraded !== null) return SEND_TEST_WORDS.no_ledger;
  const r = sendTestChannel(state, channel_id);
  return r.ok ? null : SEND_TEST_WORDS[r.refusal];
}

const NOT_A_REQUEST =
  "The signer's reply does not carry a request this console drafted, so nothing was recorded. Press Run a scan now again and sign it on the signer.";

function no(status: number, code: RefusalCode, text: string): { ok: false; refusal: Refusal } {
  return { ok: false, refusal: { status, code, text } };
}

export interface CheckedRequest {
  body: RunRequestBody;
  sig: DecisionSignature;
}

export async function checkRunRequest(ctx: RequestContext): Promise<Outcome<CheckedRequest>> {
  const cfg = ctx.deps.config.config;
  const paths = targetPaths(TARGET);
  const form = ctx.req.form;
  const raw = formValue(form, "body", MAX_FORM_BYTES);
  const fields = {
    credential_id: formValue(form, "sig_credential_id", 2048),
    authenticator_data: formValue(form, "sig_authenticator_data", 2048),
    client_data_json: formValue(form, "sig_client_data_json", 8192),
    signature: formValue(form, "sig_signature", 2048),
  };
  if (raw === null || Object.values(fields).some((v) => v === null)) {
    return no(
      400,
      "incomplete",
      `The signer's reply is incomplete, so nothing was recorded. Try again from ${paths.draftFrom}.`,
    );
  }

  // Recorded exactly as signed: it parses as a request and is already canonical, so the hash the authenticator signed
  // is the hash of what the gate will read back.
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return no(400, "body", NOT_A_REQUEST);
  }
  const shape = RunRequestBody.safeParse(parsed);
  if (!shape.success) return no(400, "body", NOT_A_REQUEST);
  const body = shape.data;
  let text: string | null;
  try {
    text = canonical(body);
  } catch {
    text = null;
  }
  if (text !== raw) return no(400, "body", NOT_A_REQUEST);
  const sig = DecisionSignature.safeParse(fields);
  if (!sig.success) {
    return no(
      400,
      "signature_shape",
      `The signer's reply does not carry a well-formed passkey signature, so nothing was recorded. Try again from ${paths.draftFrom}.`,
    );
  }
  // The actor is the person Access says is here, not a name the body chose.
  if (body.actor !== ctx.identity.email) {
    return no(
      403,
      "actor",
      `This request was drafted for ${body.actor}, and you are signed in as ${ctx.identity.email ?? "a service token"}. Draft it again while signed in as yourself.`,
    );
  }
  if (body.instance_id !== cfg.instance_id) {
    return no(
      400,
      "instance",
      `This request is for instance ${body.instance_id}, and this console serves ${cfg.instance_id}. Draft it again here.`,
    );
  }
  const age = ctx.now.getTime() - Date.parse(body.created);
  if (age < -FRESH_MS) {
    return no(
      409,
      "future",
      "This request is dated ahead of this console's clock, so nothing was recorded. Try again; if it happens again, the console's clock is wrong.",
    );
  }
  if (!(age <= FRESH_MS)) {
    return no(409, "stale", "This draft is more than 15 minutes old, so nothing was recorded. Press the button again.");
  }
  // A request signed so late that its own window has already closed would be written, read once and recorded expired.
  if (Date.parse(body.not_after) <= ctx.now.getTime()) {
    return no(409, "expired", "This request has already expired, so nothing was recorded. Press the button again.");
  }

  // The scanner's own check, bound to the signer's hostname, never the console's, against the operators as the scanner
  // resolves them: the file plus the passkeys this console enrolled. The file alone refused every passkey registered
  // through the console as unknown_credential.
  const signing = cfg.console.signing_hostname ?? undefined;
  const why = runRequestRefusal({ ...body, sig: sig.data }, runRequestBodyHash(body), {
    instanceId: cfg.instance_id,
    operators: await ctx.deps.store.operators(),
    // this person's own roster keys alone, though the scanner takes any keeper's: the console holds the people key.
    keeperKeys: (await signingKeysOf(ctx)).roster.map((k) => k.credential),
    rpId: signing,
    now: ctx.now,
  });
  if (why === "no_rp_id") {
    return no(
      400,
      why,
      "console.signing_hostname is not set, so no signature can verify. Set it in the config and redeploy.",
    );
  }
  if (why === "not_operator") {
    return no(403, why, NOT_A_SIGNER);
  }
  if (why === "unknown_credential") {
    return no(403, why, NOT_YOUR_PASSKEY);
  }
  if (why !== null) {
    return no(
      422,
      why,
      `The signature does not verify for ${signing ?? "the signer"}, so nothing was recorded. Try again; if it fails again, register this passkey again on Passkeys.`,
    );
  }
  if (body.send_test !== undefined) {
    const refused = await sendTestRefusal(ctx, body.send_test);
    if (refused !== null) return no(409, "send_test", refused);
  }
  return { ok: true, value: { body, sig: sig.data } };
}

export async function requestRun(ctx: RequestContext): Promise<ConsoleResponse> {
  const checked = await checkRunRequest(ctx);
  if (!checked.ok) {
    ctx.deps.log.warn("console.run_request.unrecorded", {
      sub: untrusted(ctx.identity.key),
      refusal: checked.refusal.code,
    });
    return renderRefusal(ctx, TARGET, checked.refusal, "decide");
  }
  const bodyHash = runRequestBodyHash(checked.value.body);
  // Deduplicate by body_hash across ULIDs before writing a fresh request key: a replayed POST /runs/decide within
  // the validity window must never create a second runnable ULID. The scanner gate enforces the same rule independently.
  const windowMs = RUN_REQUEST_MAX_TTL_MS + 2 * FUTURE_SKEW_MS;
  const nowMs = ctx.now.getTime();
  const duplicate = await alreadyRecorded(ctx, bodyHash, nowMs, windowMs);
  if (duplicate) {
    const refusal: Refusal = {
      status: 409,
      code: "replay",
      text: "That signed scan request was already recorded, so nothing new was written. Draft a new request if you want another scan.",
    };
    ctx.deps.log.warn("console.run_request.unrecorded", { sub: untrusted(ctx.identity.key), refusal: refusal.code });
    return renderRefusal(ctx, TARGET, refusal, "decide");
  }
  // The key is a fresh ULID, so requests sort by the time they were asked and the gate's listing can be bounded on it.
  // The write is conditional and the bucket policy refuses any write to this prefix without that condition, so this
  // object can never be replaced once the gate has read it.
  const id = ctx.deps.newDecisionId().slice(2);
  try {
    await ctx.deps.store.state.putRunRequest(id, { ...checked.value.body, sig: checked.value.sig });
  } catch (e) {
    const clash = isStateError(e) && e.code === "STATE_PRECONDITION_FAILED";
    const refusal: Refusal = {
      status: clash ? 409 : 502,
      code: clash ? "conflict" : "write_failed",
      text: clash
        ? "Another request was recorded under this key, so nothing was recorded. Press the button again."
        : "The request could not be written to the state bucket, so nothing was recorded. Press the button again; if it fails again, the console's role has lost its write on console/.",
    };
    ctx.deps.log.warn("console.run_request.unrecorded", { sub: untrusted(ctx.identity.key), refusal: refusal.code });
    return renderRefusal(ctx, TARGET, refusal, "decide");
  }
  ctx.deps.log.info("console.run_request.recorded", { sub: untrusted(ctx.identity.key), request_id: untrusted(id) });
  return redirect(`/runs?requested=${id}`);
}

async function alreadyRecorded(
  ctx: RequestContext,
  bodyHash: string,
  nowMs: number,
  windowMs: number,
): Promise<boolean> {
  const state = ctx.deps.store.state;
  try {
    const pending = await state.listRunRequests(nowMs - windowMs, nowMs + FUTURE_SKEW_MS, { keepPartial: true });
    for (const existingId of pending.ids) {
      const existing = await state.getRunRequest(existingId).catch(() => null);
      if (existing !== null && runRequestBodyHash(existing) === bodyHash) return true;
    }
    const settled = await state.listRunRequestRecords(nowMs - 2 * windowMs);
    for (const existingId of settled.ids) {
      const record = await state.getRunRequestRecord(existingId).catch(() => null);
      if (record !== null && record.body_hash === bodyHash) return true;
    }
  } catch {
    // If listing fails here, fall through to the conditional write; the scanner gate enforces body_hash deduplication
    // authoritatively and fails closed if records cannot be read.
  }
  return false;
}
