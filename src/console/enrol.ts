import { randomBytes } from "node:crypto";
import { EnrolmentBody, EnrolmentSignatures } from "../model/enrolment.js";
import { untrusted } from "../obs/untrusted.js";
import { canonical } from "../policy/canonical.js";
import {
  appendEnrolment,
  type EnrolmentCandidate,
  EnrolmentConflictError,
  enrolmentBodyHash,
  refusalForEnrolment,
} from "../policy/enrolments.js";
import { formValue, MAX_FORM_BYTES, redirect } from "./http.js";
import type { EdgeProof } from "./identity.js";
import { renderPasskeys } from "./pages/passkeys.js";
import { FRESH_MS, type Outcome, type Refusal, type RefusalCode } from "./review.js";
import type { ConsoleResponse, RequestContext } from "./types.js";

// POST /passkeys/register and POST /passkeys/revoke: the signer's reply for a passkey, checked and
// appended to the credential ledger. Nothing here can make a body count that the scanner would refuse, and nothing here
// is trusted by the scanner because the console wrote it.

const NOT_A_BODY =
  "The signer's reply does not carry a passkey record this console drafted, so nothing was recorded. Open Passkeys again and start over.";

export interface CheckedEnrolment {
  body: EnrolmentBody;
  sig: EnrolmentSignatures;
  edge_identity?: EdgeProof;
}

function no(status: number, code: RefusalCode, text: string): { ok: false; refusal: Refusal } {
  return { ok: false, refusal: { status, code, text } };
}

// A challenge for one create ceremony: 32 bytes from the console, never from the page.
export function newEnrolChallenge(): string {
  return randomBytes(32).toString("base64url");
}

export function newEnrolNonce(): string {
  return randomBytes(18).toString("base64url");
}

function assertionFields(ctx: RequestContext, prefix: string): Record<string, string | null> | null {
  const form = ctx.req.form;
  const fields = {
    credential_id: formValue(form, `${prefix}_credential_id`, 2048),
    authenticator_data: formValue(form, `${prefix}_authenticator_data`, 2048),
    client_data_json: formValue(form, `${prefix}_client_data_json`, 8192),
    signature: formValue(form, `${prefix}_signature`, 2048),
  };
  return Object.values(fields).every((v) => v === null) ? null : fields;
}

const REFUSAL_TEXT: Readonly<Record<string, string>> = {
  foreign_instance: "That passkey record is for another instance. Start again on this console.",
  future:
    "That record is dated ahead of this console's clock, so nothing was recorded. Try again; if it happens twice, the console's clock is wrong.",
  out_of_order: "That record is dated before the last one in the ledger, so nothing was recorded. Try again.",
  replay: "That exact record is already in the ledger. There is nothing more to do.",
  challenge_reused:
    "That registration was already used once. Passkeys refuses a repeat, so nothing was recorded: choose Register this device again for a fresh one.",
  not_operator:
    "This older passkey ledger does not count you as a signer, so no passkey was recorded. Approvers add passkeys on the Approvers page.",
  no_rp_id: "console.signing_hostname is not set, so no passkey can be registered. Set it in the config and redeploy.",
  attestation:
    "The device's registration did not verify for this signer, so nothing was recorded. Choose Register this device again, and use a device that supports ES256, Ed25519 or RS256.",
  possession:
    "The new passkey did not sign for itself, so nothing was recorded. Choose Register this device again and complete both prompts.",
  no_existing_credential:
    "A further passkey has to be authorized by one you already hold, and none signed, so nothing was recorded. Register from a device that can reach one of your existing passkeys.",
  signature:
    "The signature did not verify for this signer, so nothing was recorded. Try again; if it fails again, sign on the device you registered.",
  edge_identity:
    "Your first passkey has to carry your own signed sign-in, and this console could not produce one, so nothing was recorded. Sign in again and try once more.",
  not_first:
    "You already hold a passkey, so this one has to be authorized by it rather than recorded as your first. Choose Register this device again.",
  duplicate_credential: "That passkey is already recorded, so nothing was added. It can already sign decisions.",
  revoked_credential:
    "That passkey was removed before, and a removal is permanent. Register a new one on this device instead.",
  too_many_credentials:
    "You already hold as many passkeys as an operator may. Remove one on this page, then register this device.",
  not_own_credential:
    "That passkey is not one of yours to remove, so nothing was recorded. Only the person who holds a passkey can remove it; an approver is removed on the Approvers page.",
  self_revocation_signature:
    "A passkey cannot sign its own removal, so nothing was recorded. Remove it from another device you have registered.",
  floor_breach:
    "Removing that passkey would leave too few people able to sign for the older decision ledger's quorum, so nothing was recorded.",
};

const REFUSAL_STATUS: Readonly<Record<string, number>> = {
  not_operator: 403,
  not_own_credential: 403,
  signature: 422,
  possession: 422,
  attestation: 422,
  edge_identity: 403,
  replay: 409,
  duplicate_credential: 409,
  revoked_credential: 409,
  future: 409,
  out_of_order: 409,
  challenge_reused: 409,
};

function refusedText(why: string): string {
  return (
    REFUSAL_TEXT[why] ??
    "The ledger would refuse this passkey record, so nothing was recorded. Open Passkeys again and start over."
  );
}

export async function checkEnrolment(ctx: RequestContext): Promise<Outcome<CheckedEnrolment>> {
  const cfg = ctx.deps.config.config;
  const raw = formValue(ctx.req.form, "body", MAX_FORM_BYTES);
  if (raw === null) return no(400, "incomplete", NOT_A_BODY);

  // The body is recorded exactly as signed: it parses, and it is already canonical, so the hash the authenticator
  // signed is the hash of what the ledger will hold.
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return no(400, "body", NOT_A_BODY);
  }
  const shape = EnrolmentBody.safeParse(parsed);
  if (!shape.success) return no(400, "body", NOT_A_BODY);
  const body = shape.data;
  let text: string | null;
  try {
    text = canonical(body);
  } catch {
    text = null;
  }
  if (text !== raw) return no(400, "body", NOT_A_BODY);

  // The actor is the person the sign-in says is here, not a name the body chose, and the sub is what survives an
  // e-mail change.
  if (body.actor !== ctx.identity.email) {
    return no(
      403,
      "actor",
      `That record was drafted for ${body.actor}, and you are signed in as ${ctx.identity.email}. Open Passkeys again and start over.`,
    );
  }
  if (body.actor_sub !== ctx.identity.key) {
    return no(403, "actor_sub", "That record names another sign-in than yours, so nothing was recorded.");
  }
  if (body.instance_id !== cfg.instance_id) {
    return no(
      400,
      "instance",
      `That record is for instance ${body.instance_id}, and this console serves ${cfg.instance_id}. Start again here.`,
    );
  }
  const age = ctx.now.getTime() - Date.parse(body.created);
  if (age < -FRESH_MS) return no(409, "future", refusedText("future"));
  if (!(age <= FRESH_MS)) {
    return no(
      409,
      "stale",
      "That took more than 15 minutes, so nothing was recorded. Open Passkeys again and register within 15 minutes.",
    );
  }

  const credential = assertionFields(ctx, "sig_credential");
  const existing = assertionFields(ctx, "sig_existing");
  const sigShape = EnrolmentSignatures.safeParse({
    ...(credential === null ? {} : { credential }),
    ...(existing === null ? {} : { existing }),
  });
  if (!sigShape.success) {
    return no(
      400,
      "signature_shape",
      "The signer's reply does not carry a well-formed passkey signature, so nothing was recorded. Open Passkeys again and start over.",
    );
  }

  // A first passkey is proved by the load balancer's own signature over this person's Cognito identity, taken from the
  // request that carried the ceremony.
  let edge: EdgeProof | undefined;
  if (body.kind === "enroll_credential" && body.first === true) {
    const proof = await ctx.deps.identity.proof?.(ctx.req.headers[ctx.deps.identity.header], ctx.now.getTime());
    if (proof === undefined || proof === null) return no(403, "edge_identity", refusedText("edge_identity"));
    edge = proof;
  }

  const set = await ctx.deps.store.enrolments();
  if (set.broken !== null) {
    return no(
      409,
      "broken_ledger",
      `The credential ledger did not verify (${set.broken.why}), so nothing was recorded. The next run reports it; until it is fixed, no passkey can be registered here.`,
    );
  }
  const candidate: EnrolmentCandidate = {
    body,
    body_hash: enrolmentBodyHash(body),
    sig: sigShape.data,
    ...(edge === undefined ? {} : { edge_identity: edge }),
  };
  // registerFormFor binds the issued challenge to the HMAC intent. The server verifies that intent
  // with registerFormFrom before this route runs. The submitted attestation supplies no independent expectation.
  const why = await refusalForEnrolment(candidate, { ...ctx.deps.store.enrolmentContext(), now: ctx.now }, set.state);
  if (why !== null) return no(REFUSAL_STATUS[why] ?? 400, why, refusedText(why));
  return { ok: true, value: { body, sig: sigShape.data, ...(edge === undefined ? {} : { edge_identity: edge }) } };
}

export async function enrol(ctx: RequestContext): Promise<ConsoleResponse> {
  const checked = await checkEnrolment(ctx);
  if (!checked.ok) {
    ctx.deps.log.warn("console.passkey.unrecorded", {
      sub: untrusted(ctx.identity.key),
      refusal: checked.refusal.code,
    });
    // The error lands on the Passkeys page itself, beside the list it is about.
    return await renderPasskeys(ctx, { error: checked.refusal });
  }
  let id: string;
  try {
    id = (await appendEnrolment(ctx.deps.store.state, checked.value, ctx.deps.newEnrolmentId)).id;
  } catch (e) {
    if (!(e instanceof EnrolmentConflictError)) throw e;
    return await renderPasskeys(ctx, {
      error: {
        status: 409,
        code: "conflict",
        text: "The credential ledger moved twice while this was being recorded, so nothing was recorded. Try again.",
      },
    });
  }
  ctx.deps.store.invalidate();
  ctx.deps.log.info("console.passkey.recorded", {
    sub: untrusted(ctx.identity.key),
    enrolment_id: untrusted(id),
    kind: checked.value.body.kind,
  });
  const done = checked.value.body.kind === "enroll_credential" ? "enrolled" : "removed";
  return redirect(`/passkeys?${done}=${id}`);
}
