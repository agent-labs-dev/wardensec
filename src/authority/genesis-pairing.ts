import { DOOR_TOKEN } from "../notary/door-seal.js";
import { genesisChoiceLines } from "./genesis-choice-lines.js";
import { checkWindow, readBody } from "./kernel/body.js";
import { canon } from "./kernel/canon.js";
import { fromLastModified } from "./kernel/clock.js";
import { enrolChallenge } from "./kernel/enrol.js";
import { foundingTranscript } from "./kernel/founding-transcript.js";
import { type Commitments, ownerFingerprint, verifyGenesis } from "./kernel/genesis.js";
import { type EnrolEnv, foundRoster } from "./kernel/keepers.js";
import { KEY_CLASS_WORDS } from "./kernel/key-class-words.js";
import { type AuthorityRecord, MAX_GENESIS_RECORD_BYTES, parseEnvelope } from "./kernel/record.js";
import { seal, sealText } from "./kernel/seal.js";
import { type Json, parseStrict } from "./kernel/strictjson.js";

/** The installer writes only the offer. The console stages only the public request. */
export function pairingKey(
  instance: string,
  commitment: string,
  file: "offer" | "request" | "inputs" | "draft",
): string {
  if (!/^[0-9a-f]{64}$/.test(commitment) || !/^[a-z2-7]{8}$/.test(instance))
    throw new RangeError("Invalid setup pairing key");
  if (file === "inputs") return `wardensec/${instance}/pair/${commitment}-inputs.json`;
  if (file === "draft") return `stock/setup-pairing/${commitment}-draft.json`;
  return file === "offer" ? `stock/setup-pairing/${commitment}.json` : `wardensec/${instance}/pair/${commitment}.json`;
}

export interface PairingInstall {
  readonly instanceId: string;
  readonly account: string;
  readonly bucket: string;
  readonly generation: number;
  readonly commitment: string;
  readonly owner: string;
  readonly consoleOrigin: string;
  readonly signingOrigin: string;
  readonly releaseSha256: string;
  readonly kernelSha256: string;
  readonly deadline: number;
}

export interface ReviewedPairing {
  readonly digest: string;
  readonly reading: readonly string[];
  readonly words: string;
  readonly signBy: number;
  readonly record: string;
  readonly body: string;
  readonly door?: string;
}

/** The canonical candidate includes the passkey claim and ceremony. The opening is held by setup alone. */
export function pairingWords(candidate: AuthorityRecord): string | null {
  if (candidate.ceremonies === undefined) return null;
  const words = seal(foundingTranscript(candidate)?.digest);
  return words === null ? null : sealText(words);
}

/** Recognizes the closed public shape the signing callback may stage. */
export function pairingCommitment(candidate: AuthorityRecord): string | null {
  const read = readBody(candidate.body_c14n);
  if (!read.ok || read.header.kind !== "genesis" || candidate.ceremonies === undefined) return null;
  const setup = read.body.setup;
  return setup !== null &&
    typeof setup === "object" &&
    !Array.isArray(setup) &&
    Object.keys(setup).length === 1 &&
    "commitment" in setup &&
    typeof setup.commitment === "string" &&
    /^[0-9a-f]{64}$/.test(setup.commitment)
    ? setup.commitment
    : null;
}

/** Checks the exact candidate before the terminal compares its seal. Only the returned record may be submitted. */
export function reviewPairing(
  candidate: Uint8Array,
  at: PairingInstall,
  code: string,
  now: number,
  expectedChallenge: string,
): ReviewedPairing | null {
  if (!Number.isSafeInteger(now) || now < 0 || now >= at.deadline) return null;
  const lm = fromLastModified(now);
  if (candidate.length > MAX_GENESIS_RECORD_BYTES) return null;
  // Only the public request may wrap the signed envelope. The wrapper never enters the transcript or ledger.
  let door: string | undefined;
  let envelope = parseEnvelope(candidate, { source: "mailbox" });
  if (!envelope.ok && envelope.stray === "wrong_version") {
    const parsed = parseStrict(Buffer.from(candidate).toString("utf8"));
    if (!parsed.ok || !parsed.value || typeof parsed.value !== "object" || !("door" in parsed.value)) return null;
    const wrapped = parsed.value;
    if (
      Object.keys(wrapped).length !== 2 ||
      wrapped.record === undefined ||
      typeof wrapped.door !== "string" ||
      !DOOR_TOKEN.test(wrapped.door)
    )
      return null;
    door = wrapped.door;
    envelope = parseEnvelope(Buffer.from(JSON.stringify(wrapped.record)), { source: "mailbox" });
  }
  if (!envelope.ok) return null;
  const record = envelope.record;
  if (record.sig !== undefined || record.cosig !== undefined) return null;
  const read = readBody(record.body_c14n);
  if (!read.ok || read.header.kind !== "genesis" || checkWindow(read.header, lm) !== null) return null;
  if (pairingCommitment(record) !== at.commitment) return null;
  if (enrolChallenge(read.body) !== expectedChallenge) return null;
  const transcript = foundingTranscript(record);
  if (transcript === null) return null;
  const owner_fp = ownerFingerprint(code, at.owner);
  if (owner_fp === null) return null;
  const body_c14n = canon({
    ...read.body,
    setup: { code, owner_fp, commitment: at.commitment, confirmed: transcript.digest },
  });
  const commitments: Commitments = { genesis: at.commitment, recovery: null, a17_readback: null };
  const genesis = verifyGenesis({
    body_c14n,
    commitments,
    bucket: { name: at.bucket, generation: at.generation },
    sts_account_id: at.account,
    tampered: false,
  });
  if (
    !genesis.ok ||
    (genesis.facts.invite === null) !== (door === undefined) ||
    genesis.header.instance_id !== at.instanceId ||
    genesis.facts.console_origin !== at.consoleOrigin ||
    genesis.facts.signing_origin !== at.signingOrigin ||
    genesis.facts.release.release_sha256 !== at.releaseSha256 ||
    genesis.facts.release.kernel_sha256 !== at.kernelSha256
  )
    return null;

  const enrol: EnrolEnv = {
    party: { origin: genesis.facts.signing_origin, rp_id: genesis.facts.signing_rp_id },
    enrol_min: "synced",
    models: [],
  };
  const opened = { ...record, body_c14n, seq: 0, lm, signer: null };
  const roster = foundRoster(opened, enrol);
  const founder = roster.ok ? roster.roster.keepers[0] : undefined;
  if (founder === undefined) return null;
  const words = pairingWords(record);
  if (words === null) return null;
  return {
    ...(door === undefined ? {} : { door }),
    digest: transcript.digest,
    reading: foundingReading(founder, genesis.facts, at.instanceId, at.owner, read.header.hub_account_id),
    words,
    signBy: Math.min(Date.parse(read.header.sign_by), at.deadline),
    record: canon({ v: record.v, body_c14n, ceremonies: record.ceremonies as unknown as Json }),
    body: body_c14n,
  };
}

export function foundingReading(
  founder: import("./kernel/keepers.js").Keeper,
  facts: import("./kernel/genesis.js").GenesisFacts,
  instance: string,
  owner: string,
  account?: string,
): string[] {
  const d = facts.defend_deployment;
  return [
    `Approver: ${founder.display} · sign-in: ${owner} · identity hash: ${founder.email_hmac}`,
    ...founder.credentials.map(
      (k) =>
        `Passkey: ${KEY_CLASS_WORDS[k.key_class]} · public key SHA-256 ${k.spki_sha256} · ${k.alg === -7 ? "ES256" : k.alg === -8 ? "Ed25519" : "RS256"} · ${k.attestation.status === "verified" ? k.attestation.model : "unnamed passkey"}`,
    ),
    `Install: ${instance}`,
    ...genesisChoiceLines(facts, account),
    ...(facts.invite === null ? [] : [`Invited sign-in identity hash: ${facts.invite.email_hmac}`]),
    ...Object.entries(facts.defend?.settings.other ?? {})
      .filter(([name]) => name !== "deploy_assumers")
      .map(([name, value]) => `Defend setting ${name}: ${canon(value)}`),
    ...(d === undefined
      ? []
      : [
          `Roles that may use the deployment role: ${canon(d.facts.deploy_assumers)}`,
          "The account root user can always change Defend.",
          ...d.facts.path_targets.map((arn) => `Measured target: ${arn}`),
          ...d.facts.path_access,
          `Alarm destinations: ${d.facts.alarm_targets.join(", ") || "none"}`,
          `Concurrency: ${d.facts.concurrency}`,
          `Network deployment facts: ${d.facts.network.join(", ")}`,
          `Deployment facts (hash): ${d.sha256}`,
        ]),
  ];
}
