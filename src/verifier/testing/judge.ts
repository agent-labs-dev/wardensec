// Test-only builders for the judge: keeper passkeys and terminal keys that sign Defend's tagged messages, a roster,
// and a valid act body taken from the recorded vectors. Fictional ids only.

import { createHash, generateKeyPairSync, type KeyObject, sign } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { PolicyReader } from "../../authority/kernel/assurance.js";
import { canon } from "../../authority/kernel/canon.js";
import { POLICY_DEFAULTS } from "../../authority/kernel/policykeys.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { parseUnknown } from "../../json/parse.js";
import {
  armour,
  encodeSshsig,
  publicKeyBlob,
  SK_ED25519,
  signatureBlob,
  signedData,
  skSignedData,
} from "../../release/sshsig.js";
import { challengeOf, type DefendTag, signedMessage, taggedHash } from "../challenge.js";
import type { JudgeCredential, JudgeKeeper, Roster } from "../judge/quorum.js";
import { SSHSIG_NAMESPACE } from "../judge/quorum.js";

export const RP_ID = "sign.wd.example.test";
export const ORIGIN = `https://${RP_ID}`;
export const INSTANCE = "prod";
export const HUB = "111122223333";
const sha = (b: Uint8Array | string): Buffer => createHash("sha256").update(b).digest();
const b64u = (b: Uint8Array): string => Buffer.from(b).toString("base64url");

export interface TestKey {
  readonly keeper: string;
  readonly cred: JudgeCredential;
  readonly priv: KeyObject;
  readonly application?: string;
  counter: number;
}

let serial = 0;
function nextId(): string {
  serial += 1;
  return b64u(Buffer.from(`judge-credential-${String(serial).padStart(5, "0")}`));
}

export function passkey(keeper: string, o: Partial<JudgeCredential> = {}): TestKey {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const synced = (o.key_class ?? "synced") === "synced";
  const cred: JudgeCredential = {
    credential_id: nextId(),
    type: "webauthn",
    state: "live",
    key_class: synced ? "synced" : "device_bound",
    backup_eligible: synced,
    alg: -7,
    key: b64u(publicKey.export({ type: "spki", format: "der" })),
    mark: { last_counter: 0, last_counter_at: 0 },
    ...o,
  };
  return { keeper, cred, priv: privateKey, counter: 0 };
}

export function terminalKey(
  keeper: string,
  o: Partial<JudgeCredential> = {},
  app = `ssh:wardensec-${INSTANCE}`,
): TestKey {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const raw = Buffer.from(publicKey.export({ format: "jwk" }).x ?? "", "base64url");
  const cred: JudgeCredential = {
    credential_id: nextId(),
    type: "sshsk",
    state: "live",
    key_class: "attested_hardware",
    backup_eligible: false,
    alg: -8,
    key: b64u(publicKeyBlob(SK_ED25519, raw, app)),
    mark: { last_counter: 0, last_counter_at: 0 },
    ...o,
  };
  return { keeper, cred, priv: privateKey, counter: 0, application: app };
}

export interface SignOpts {
  readonly flags?: number;
  readonly counter?: number;
  readonly tag?: DefendTag;
  /** Sign the untagged authority challenge instead (a cross-type attempt). */
  readonly untagged?: boolean;
  readonly origin?: string;
  readonly namespace?: string;
}

/** A WebAuthn assertion over the tagged challenge, or an `sshsig` for a terminal key. Advances the key's counter. */
export function signAct(k: TestKey, bodyC14n: string, o: SignOpts = {}): Record<string, Json> {
  k.counter += 1;
  const counter = o.counter ?? k.counter;
  const tag = o.tag ?? "WDD1";
  if (k.cred.type === "sshsk") {
    const data = signedData(signedMessage(tag, bodyC14n), o.namespace ?? SSHSIG_NAMESPACE);
    const flags = o.flags ?? 0x05;
    const app = k.application ?? `ssh:wardensec-${INSTANCE}`;
    const sig = sign(null, skSignedData(app, flags, counter, data), k.priv);
    const blob = encodeSshsig({
      keyBlob: Buffer.from(k.cred.key, "base64url"),
      namespace: o.namespace ?? SSHSIG_NAMESPACE,
      sigBlob: signatureBlob(SK_ED25519, sig, flags, counter),
    });
    return { kind: "sshsig", credential_id: k.cred.credential_id, sshsig: armour(blob) };
  }
  const c = Buffer.alloc(4);
  c.writeUInt32BE(counter);
  const flags = o.flags ?? 0x01 | 0x04 | (k.cred.backup_eligible ? 0x18 : 0);
  const auth = Buffer.concat([sha(RP_ID), Buffer.from([flags]), c]);
  const challenge = o.untagged ? b64u(sha(bodyC14n)) : challengeOf(taggedHash(tag, bodyC14n));
  const client = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge, origin: o.origin ?? ORIGIN }));
  const signature = sign("sha256", Buffer.concat([auth, sha(client)]), k.priv);
  return {
    kind: "webauthn",
    credential_id: k.cred.credential_id,
    authenticator_data: b64u(auth),
    client_data_json: b64u(client),
    signature: b64u(signature),
  };
}

export function keeper(id: string, keys: readonly TestKey[], state: JudgeKeeper["state"] = "confirmed"): JudgeKeeper {
  return { keeper_id: id, state, credentials: keys.map((k) => k.cred) };
}

export function roster(keepers: readonly JudgeKeeper[], policy: Record<string, Json> = {}): Roster {
  const read: PolicyReader = (key) =>
    Object.hasOwn(policy, key) ? (policy[key] as Json) : (POLICY_DEFAULTS[key] as Json);
  return { keepers, party: { rp_id: RP_ID, origin: ORIGIN }, instance_id: INSTANCE, read, defend_marks: new Map() };
}

/** The policy ARN the recorded vectors attach, and the one Defend's session policies admit (session-policy.ts). */
const VECTOR_DENY_ALL = "arn:aws:iam::444455556666:policy/wardensec-defend-denyall";
const DENY_ALL = "arn:aws:iam::444455556666:policy/wardensec/Wardensec-Defend-DenyAll";

/**
 * The recorded vector's valid standard act body, as a mutable copy, attaching the real DenyAll: a session policy
 * admits that one ARN only, and the head tests hold every hand call to it.
 */
export function actBody(): Record<string, Json> {
  const dir = join(import.meta.dirname, "..", "__vectors__", "records");
  for (const f of readdirSync(dir).sort()) {
    const v = parseUnknown(readFileSync(join(dir, f), "utf8")) as { name: string; text: string };
    if (v.name.startsWith("act: a standard quarantine"))
      return (parseUnknown(v.text.split(VECTOR_DENY_ALL).join(DENY_ALL)) as { body: Record<string, Json> }).body;
  }
  throw new Error("act vector missing");
}

/** A body made critical (plan and body); a critical body may live an hour, so its `not_after` is 12:45. */
export function withClass(body: Record<string, Json>, cls: "standard" | "critical"): Record<string, Json> {
  const not_after: Json = cls === "critical" ? "2026-10-09T12:45:00Z" : (body.not_after ?? null);
  return {
    ...body,
    not_after,
    class: cls,
    plan: { ...(body.plan as Record<string, Json>), class: cls, quorum: cls === "critical" ? 2 : 1 },
  };
}

export function request(body: Record<string, Json>, sigs: readonly Record<string, Json>[]): string {
  return canon({ body, sigs });
}
