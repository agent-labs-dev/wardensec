import { createHash } from "node:crypto";
import { z } from "zod";
import { canon } from "../../authority/kernel/canon.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { IsoDateTime, Sha256Hex } from "../../model/primitives.js";
import { verifyAssertion } from "../../policy/webauthn.js";
import { rosterOf } from "../../verifier/authority.js";
import { RESPONSE_PLAN_TAG } from "../../verifier/challenge.js";
import { judgeSignatures } from "../../verifier/judge/quorum.js";
import { planChallenge } from "../../verifier/plan/challenge.js";
import { defendLocked, licenseIdOf } from "../defend-access.js";
import { formValue } from "../http.js";
import { PLAN_CONTROL_KINDS, type PlanAssertion } from "../model/cases.js";
import { readLicense } from "../pages/license.js";
import { signingKeysOf } from "../signing-keys.js";
import type { RequestContext } from "../types.js";
import { PASSKEY_WORDS } from "../words/passkeys.js";

// The scenario executor still checks signed control records. The live source is read-only.
export const CONTROL_TAG = "WDRC";
export const CONTROL_CTX = "wardensec.defend.plan.control.v1";
const ULID = /^[0-9A-HJKMNP-TV-Z]{26}$/;
export const PlanControlBody = z.strictObject({
  v: z.literal(1),
  ctx: z.literal(CONTROL_CTX),
  kind: z.enum(PLAN_CONTROL_KINDS),
  instance_id: z.string().min(1).max(64),
  plan_id: z.string().regex(ULID),
  plan_sha256: Sha256Hex,
  step: z.number().int().min(1).max(60).nullable(),
  created: IsoDateTime,
  actor: z.string().min(3).max(254),
  nonce: z.string().regex(/^[0-9a-f]{32}$/),
});
export type PlanControlBody = z.infer<typeof PlanControlBody>;

/** The control hash: the tag, a zero byte, then the canonical body. */
export function controlHash(body: PlanControlBody): string {
  return createHash("sha256")
    .update(Buffer.concat([Buffer.from(CONTROL_TAG, "ascii"), Buffer.of(0), Buffer.from(canon(body), "utf8")]))
    .digest("hex");
}

/** Whether this person can sign anything here, and if not, the sentence that says why. */
export type SignReadiness =
  | { ok: true; signing: string; credentials: string[] }
  | { ok: false; why: "viewer" | "no_signer" | "no_passkey"; text: string };

export async function signReadiness(ctx: RequestContext): Promise<SignReadiness> {
  if (ctx.role === "viewer") {
    return { ok: false, why: "viewer", text: "You sign in as a viewer: an operator signs the response." };
  }
  const signing = ctx.deps.config.config.console.signing_hostname ?? null;
  if (signing === null) {
    return {
      ok: false,
      why: "no_signer",
      text: "console.signing_hostname is not set, so nothing can be signed. Set it in the config and redeploy the console and the signer.",
    };
  }
  const keys = await signingKeysOf(ctx);
  const credentials = keys.all.map((c) => c.id);
  if (credentials.length === 0) {
    return {
      ok: false,
      why: "no_passkey",
      text: keys.unread
        ? PASSKEY_WORDS.ledger_unread
        : "You hold no passkey yet, so you cannot sign. Register one on Passkeys.",
    };
  }
  return { ok: true, signing, credentials };
}

/** Defend is locked for new work; the licence id the request link carries. */
export interface DefendLock {
  readonly license_id: string | null;
}

/**
 * whether signing a response plan is locked because the console's own fold holds no Defend licence. A licence that
 * cannot be read locks too (fail closed).
 */
export async function defendLock(ctx: Pick<RequestContext, "deps">): Promise<DefendLock | null> {
  if (ctx.deps.license === undefined) return null;
  const read = await readLicense(ctx);
  if (read === null) return { license_id: null };
  return defendLocked(read.status) ? { license_id: licenseIdOf(read.status) } : null;
}

// ---- the assertion ----

export type Verified =
  | { ok: true; credential_id: string; assertion: PlanAssertion }
  | { ok: false; status: number; code: "incomplete" | "no_rp_id" | "unknown_credential" | "signature"; text: string };

/** Verifies the signer's reply in the form against this person's own passkeys, for `hashHex` as the challenge. */
export async function verifyKeeper(ctx: RequestContext, hashHex: string): Promise<Verified> {
  const form = ctx.req.form;
  const sig = {
    credential_id: formValue(form, "sig_credential_id", 2048),
    authenticator_data: formValue(form, "sig_authenticator_data", 2048),
    client_data_json: formValue(form, "sig_client_data_json", 8192),
    signature: formValue(form, "sig_signature", 2048),
  };
  if (Object.values(sig).some((v) => v === null)) {
    return {
      ok: false,
      status: 400,
      code: "incomplete",
      text: "The signer's reply is incomplete, so nothing was done. Sign again.",
    };
  }
  const rpId = ctx.deps.config.config.console.signing_hostname ?? undefined;
  if (rpId === undefined) {
    return {
      ok: false,
      status: 503,
      code: "no_rp_id",
      text: "console.signing_hostname is not set, so no signature can verify.",
    };
  }
  const credential = (await signingKeysOf(ctx)).all.find((c) => c.id === sig.credential_id);
  if (credential === undefined) {
    return {
      ok: false,
      status: 403,
      code: "unknown_credential",
      text: "The passkey that signed is not one of yours, so nothing was done.",
    };
  }
  const result = verifyAssertion(
    {
      credential_id: sig.credential_id as string,
      authenticator_data: sig.authenticator_data as string,
      client_data_json: sig.client_data_json as string,
      signature: sig.signature as string,
    },
    credential,
    { challenge: planChallenge(hashHex), rpId, origin: `https://${rpId}` },
  );
  if (!result.ok) {
    return {
      ok: false,
      status: 422,
      code: "signature",
      text: "The signature does not verify, so nothing was done. Sign again.",
    };
  }
  return {
    ok: true,
    credential_id: credential.id,
    assertion: {
      credential_id: sig.credential_id as string,
      authenticator_data: sig.authenticator_data as string,
      client_data_json: sig.client_data_json as string,
      signature: sig.signature as string,
    },
  };
}

/**
 * Judges the signer's reply the way the verifier will: the same `judgeSignatures` the verifier's plan judge runs at its
 * check 11, over the same roster read from the same fold (state, key class, the signed floor, a frozen key), with the
 * relying party and origin the install's fold carries, the response-plan tag and the plan's own canonical bytes. So
 * every rule the verifier applies to the assertion (authenticator data of exactly its length, no attested-credential or
 * extension flags, a possible backup pair, the backup-eligible flag the key enrolled with, the algorithm, the counter
 * rule) refuses here too, before the reply can take the write-once slot a later, genuine signature would need. The
 * console reads only the authority ledger's counter marks: the Defend ledger's own marks stay with the verifier, which
 * judges the same signature again and remains the root of trust. Any failure is one 422 in fixed words.
 */
export function verifyKeeperReply(
  sig: Readonly<Record<string, unknown>>,
  state: FoldState,
  plan: { readonly c14n: string; readonly created_ms: number },
  now_ms: number,
): { ok: true } | { ok: false; status: number; text: string } {
  const field = (name: string, max: number): string | null => {
    const v = sig[name];
    return typeof v === "string" && v.length > 0 && v.length <= max ? v : null;
  };
  if (
    field("authenticator_data", 2048) === null ||
    field("client_data_json", 8192) === null ||
    field("signature", 2048) === null
  ) {
    return {
      ok: false,
      status: 400,
      text: "The signer's reply is incomplete, so nothing was written. Sign again.",
    };
  }
  const judged = judgeSignatures(
    {
      tag: RESPONSE_PLAN_TAG,
      body_c14n: plan.c14n,
      created_ms: plan.created_ms,
      last_modified_ms: now_ms,
      cls: "standard",
      renew: false,
    },
    [sig],
    rosterOf(state, new Map()),
  );
  if (!judged.ok) {
    return {
      ok: false,
      status: 422,
      text: "The signature does not verify against your passkey for this plan, so nothing was written. Sign again.",
    };
  }
  return { ok: true };
}

export const PLAN_ID = ULID;
