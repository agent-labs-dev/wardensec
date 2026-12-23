import { canon } from "../../authority/kernel/canon.js";
import type { OperatorsFile } from "../../model/config.js";
import { credentialsOf } from "../../policy/enrolments.js";
import { verifyAssertion } from "../../policy/webauthn.js";
import { planChallenge } from "../../verifier/plan/challenge.js";
import { SignedPlanControl, SignedPlanRecord } from "../model/cases.js";
import { controlHash, PlanControlBody } from "./sign.js";

// The executor's own check of a signed plan or control (verification sits with the verifier, not the console).

export interface SignerTrust {
  operators: OperatorsFile;
  // console.signing_hostname: the WebAuthn rpId, and https://<it> the origin.
  rpId: string;
  // config.instance_id: a control body is bound to one install.
  instanceId: string;
}

export type SignedCheck =
  | { ok: true }
  | { ok: false; why: "shape" | "hash" | "body" | "unknown_credential" | "signature" };

function assertionOk(
  keeper: string,
  assertion: SignedPlanRecord["assertion"],
  hashHex: string,
  trust: SignerTrust,
): SignedCheck {
  const credential = credentialsOf(keeper, trust.operators).find((c) => c.id === assertion.credential_id);
  if (credential === undefined) return { ok: false, why: "unknown_credential" };
  const v = verifyAssertion(assertion, credential, {
    challenge: planChallenge(hashHex),
    rpId: trust.rpId,
    origin: `https://${trust.rpId}`,
  });
  return v.ok ? { ok: true } : { ok: false, why: "signature" };
}

/** Whether `record` is a keeper's verified signature over the plan whose hash the executor holds. */
export function checkSignedPlan(record: unknown, heldPlanSha256: string, trust: SignerTrust): SignedCheck {
  const r = SignedPlanRecord.safeParse(record);
  if (!r.success) return { ok: false, why: "shape" };
  if (r.data.plan_sha256 !== heldPlanSha256) return { ok: false, why: "hash" };
  return assertionOk(r.data.keeper, r.data.assertion, r.data.plan_sha256, trust);
}

/** Whether `control` is a keeper's verified signature over a control body for the plan the executor holds. */
export function checkSignedControl(control: unknown, heldPlanSha256: string, trust: SignerTrust): SignedCheck {
  const r = SignedPlanControl.safeParse(control);
  if (!r.success) return { ok: false, why: "shape" };
  const c = r.data;
  if (c.plan_sha256 !== heldPlanSha256) return { ok: false, why: "hash" };
  let parsed: unknown;
  try {
    parsed = JSON.parse(c.control_body);
  } catch {
    return { ok: false, why: "body" };
  }
  const body = PlanControlBody.safeParse(parsed);
  if (!body.success || canon(body.data) !== c.control_body) return { ok: false, why: "body" };
  const b = body.data;
  if (
    b.instance_id !== trust.instanceId ||
    b.plan_id !== c.plan_id ||
    b.plan_sha256 !== c.plan_sha256 ||
    b.kind !== c.kind ||
    b.step !== c.step ||
    b.actor !== c.keeper
  ) {
    return { ok: false, why: "body" };
  }
  if (controlHash(b) !== c.control_sha256) return { ok: false, why: "hash" };
  return assertionOk(c.keeper, c.assertion, c.control_sha256, trust);
}
