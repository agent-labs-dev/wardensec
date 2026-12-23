// Genesis setup.

import { createHash, randomBytes } from "node:crypto";
import { z } from "zod";
import { genesisChoiceLines } from "../authority/genesis-choice-lines.js";
import { fromLastModified } from "../authority/kernel/clock.js";
import type { FoldState } from "../authority/kernel/fold.js";
import { normaliseAddress, ownerChannel, ownerCommitment, ownerFingerprint } from "../authority/kernel/genesis.js";
import { foundRoster, type KeeperCredential } from "../authority/kernel/keepers.js";
import { KEY_CLASS_WORDS } from "../authority/kernel/key-class-words.js";
import { MAX_GENESIS_RECORD_BYTES, parseEnvelope, recordKey } from "../authority/kernel/record.js";
import { seal, sealText } from "../authority/kernel/seal.js";
import { drawSetupV2 } from "../authority/setup-words.js";
import { isAccessDenied, isNotFound } from "../install/aws.js";
import { type AwsCaller, callAllPages } from "../install/aws-call.js";
import { REINSTALL_RETENTION } from "../model/recovery-words.js";
import type { SetupAws } from "./aws.js";

export const GENESIS_COMMITMENT = /^[0-9a-f]{64}$/;
export const GENESIS_TAG = "wardensec:genesis-commitment";
export const GENESIS_PARAMETER = "GenesisCommitment";

export {
  codeFromWords,
  codeWords,
  SETUP_CODE_BYTES,
  SETUP_WORD_COUNT,
  type WordsResult,
} from "../authority/setup-words.js";

export interface DrawnCode {
  readonly code: string;
  readonly words: readonly string[];
  readonly commitment: string;
  /**
   * The owner address's channel fingerprint bound into the commitment (4.13 rule 3), or null when no address was given.
   * The address itself is never kept: only this hash, inside the commitment, reaches the hub.
   */
  readonly owner_fp: string | null;
  /** The first keeper's confirmation channel id and nonce, derived from the code (the page derives the same). */
  readonly owner_channel: { readonly channel_id: string; readonly nonce: string } | null;
}

/** Draws a setup code from the system's random source (tests pass their own). */
export function drawSetupCode(bytes: (n: number) => Uint8Array = randomBytes, ownerAddress?: string): DrawnCode {
  const { code, words, commitment } = drawSetupV2(bytes);
  if (ownerAddress === undefined) {
    return Object.freeze({
      code,
      words,
      commitment,
      owner_fp: null,
      owner_channel: null,
    });
  }
  if (normaliseAddress(ownerAddress) === null) throw new Error("the owner address is not one e-mail address");
  const owner_fp = ownerFingerprint(code, ownerAddress) as string;
  return Object.freeze({
    code,
    words,
    commitment: ownerCommitment(code, owner_fp) as string,
    owner_fp,
    owner_channel: ownerChannel(code),
  });
}

export function setupWordsLines(drawn: DrawnCode): string[] {
  return ["Keep these setup words private until you make your first signature.", drawn.words.join(" ")];
}

function ownerBindingLines(drawn: DrawnCode): string[] {
  return drawn.owner_fp === null
    ? []
    : [
        "",
        "The value also binds the owner address you typed: the first approver confirms with that address at",
        "onboarding, and the readback after the first signature goes only there.",
      ];
}

/** What `warden setup code` prints, once. */
export function setupCodeLines(drawn: DrawnCode): string[] {
  return [
    ...setupWordsLines(drawn),
    "",
    "Give the step that commits it the value below: A06 on a first install, A06b to replace a code before the first signature, A18",
    "for a new approver set. It is a hash of the words and reveals nothing about them:",
    "",
    `  --parameter ${GENESIS_PARAMETER}=${drawn.commitment}`,
    "",
    "Running this again draws different words. Use the words from the run whose commitment you give the step.",
    ...ownerBindingLines(drawn),
  ];
}

export function setupWordsWalkLines(drawn: DrawnCode, consoleHostname: string, ownerAddress?: string): string[] {
  return [
    `These are your ${drawn.words.length} setup words. Warden keeps them only in this file.`,
    drawn.words.join(" "),
    `Paste the line above at https://${consoleHostname} when the console asks for your setup words, to make your first signature. Keep this file private until then.`,
    "If this file is lost or shared before the first signature, run `warden uninstall`, then start setup again.",
    ...(drawn.owner_fp === null || ownerAddress === undefined
      ? []
      : [`They are bound to ${ownerAddress}, the address the first approver confirms with.`]),
  ];
}

// ---- position 0 ----

/** Whether the authority bucket holds position 0, read with the operator's own session. */
export type PositionZero = "present" | "absent" | { readonly unread: string };

export function authorityBucketName(account: string, installId: string, generation: string): string {
  return `wardensec-authority-${account}-${installId}-g${generation}`;
}

/** One GetObject on `r/000000000000.json`. */
export async function readPositionZero(aws: SetupAws, bucket: string, owner: string): Promise<PositionZero> {
  try {
    await aws.call(
      "s3",
      "GetObject",
      { Bucket: bucket, Key: recordKey(0), ExpectedBucketOwner: owner },
      z.object({ Body: z.unknown() }),
    );
    return "present";
  } catch (e) {
    if (isNotFound(e, "NoSuchKey", "NoSuchBucket")) return "absent";
    if (isAccessDenied(e)) return { unread: `reading ${bucket}/${recordKey(0)} was refused` };
    return { unread: `reading ${bucket}/${recordKey(0)} failed` };
  }
}

/** Read retained versions even if the object's current version is hidden by a delete marker. */
export async function readRetainedPositionZero(aws: AwsCaller, bucket: string, owner: string): Promise<PositionZero> {
  const key = recordKey(0);
  const objects = z.array(z.object({ Key: z.string() })).optional();
  try {
    const pages = await callAllPages(
      aws,
      "s3",
      "ListObjectVersions",
      { Bucket: bucket, Prefix: key, ExpectedBucketOwner: owner },
      z.object({ Versions: objects, DeleteMarkers: objects }),
    );
    if (pages.some(({ Versions }) => Versions?.some(({ Key }) => Key === key))) return "present";
    if (pages.some(({ DeleteMarkers }) => DeleteMarkers?.some(({ Key }) => Key === key)))
      return { unread: "the founding position has a delete marker" };
    return "absent";
  } catch (e) {
    return isNotFound(e, "NoSuchBucket") ? "absent" : { unread: "retained founding records could not be read" };
  }
}

/** The genesis record's hash: SHA-256 of position 0's stored bytes, the value the verifier folds from (fold.ts). */
export type GenesisHash = { readonly sha256: string } | "absent" | { readonly unread: string };

/** One GetObject on position 0, hashed as stored. Absent and unread answer as readPositionZero's do. */
export async function readGenesisSha256(aws: SetupAws, bucket: string, owner: string): Promise<GenesisHash> {
  const bytes = await readGenesisBytes(aws, bucket, owner);
  return bytes instanceof Uint8Array ? { sha256: createHash("sha256").update(bytes).digest("hex") } : bytes;
}

export async function readGenesisBytes(
  aws: SetupAws,
  bucket: string,
  owner: string,
): Promise<Uint8Array | "absent" | { readonly unread: string }> {
  const where = `${bucket}/${recordKey(0)}`;
  try {
    const got = await aws.call(
      "s3",
      "GetObject",
      { Bucket: bucket, Key: recordKey(0), ExpectedBucketOwner: owner },
      z.object({ Body: z.unknown(), ContentLength: z.number().optional() }),
    );
    if (got.ContentLength !== undefined && got.ContentLength > MAX_GENESIS_RECORD_BYTES)
      return { unread: "oversize genesis" };
    const body = got.Body as { transformToByteArray?: unknown } | null | undefined;
    if (body === null || typeof body !== "object" || typeof body.transformToByteArray !== "function")
      return { unread: `reading ${where} answered with no body` };
    const bytes = (await (body.transformToByteArray as () => Promise<Uint8Array>).call(body)) as Uint8Array;
    return bytes.length <= MAX_GENESIS_RECORD_BYTES ? bytes : { unread: "oversize genesis" };
  } catch (e) {
    if (isNotFound(e, "NoSuchKey", "NoSuchBucket")) return "absent";
    if (isAccessDenied(e)) return { unread: `reading ${where} was refused` };
    return { unread: `reading ${where} failed` };
  }
}

// ---- the commitment's life on the hub ----

export interface CommitmentInput {
  /** What the hub stack carries: a commitment, null when it carries none or there is no hub, "unread" when unread. */
  readonly carried: string | null | "unread";
  /** What the operator typed for this act, if anything. */
  readonly typed: string | undefined;
  readonly drawn?: string | undefined;
}

export type CommitmentDecision =
  | { readonly kind: "keep"; readonly value: string; readonly why: string }
  | { readonly kind: "typed"; readonly why: string }
  | { readonly kind: "refuse"; readonly why: string; readonly evenTyped: boolean };

export const NO_COMMITMENT = "no setup code is committed on this hub yet";

// A first install draws the words in `go`; only a replacement or a new approver set uses `setup code`.
const DRAW_FIRST =
  "run `warden setup go`: it saves the setup words to a private file and carries their commitment to the install";
export const DRAW_NEW_CODE =
  "run `warden setup code`, keep the private words file it saves, and type the commitment it prints";

/** A06: the live value is kept on re-run; a first commitment is typed; a different one is A06b's job. */
export function a09Commitment(i: CommitmentInput): CommitmentDecision {
  if (i.typed !== undefined && !GENESIS_COMMITMENT.test(i.typed)) {
    return {
      kind: "refuse",
      evenTyped: true,
      why: `the typed value is not a commitment (64 lower-case hex). To get one, ${DRAW_FIRST}`,
    };
  }
  if (i.carried === "unread") {
    return {
      kind: "refuse",
      evenTyped: i.typed !== undefined,
      why: "nothing could read the hub stack, so nothing here can say whether a setup code is already committed. Submitting none would remove the tag the first signature is checked against; read the stack and run the step again",
    };
  }
  if (i.carried !== null) {
    if (i.typed !== undefined && i.typed !== i.carried) {
      return {
        kind: "refuse",
        evenTyped: true,
        why: "the hub already carries a setup-code commitment and this step keeps it. Issuing a new code is step A06b, which is refused once a first signature exists",
      };
    }
    return {
      kind: "keep",
      value: i.carried,
      why: "read from the hub stack: the setup code committed earlier, kept. The words were shown once when it was drawn",
    };
  }
  if (i.typed !== undefined) {
    return {
      kind: "typed",
      why: "you typed it: the commitment of the setup words you drew with `warden setup code`",
    };
  }
  if (i.drawn !== undefined && GENESIS_COMMITMENT.test(i.drawn)) {
    return {
      kind: "keep",
      value: i.drawn,
      why: "the commitment of the setup words this install drew and saved to its private words file; only their commitment is kept here",
    };
  }
  return {
    kind: "refuse",
    evenTyped: false,
    why: `${NO_COMMITMENT}, and the first signature cannot happen without one. ${DRAW_FIRST}`,
  };
}

/** A06b: a new code, refused once a genesis exists or when nobody could read whether one does. */
export function a09bCommitment(
  i: CommitmentInput & { readonly positionZero: PositionZero | null },
): CommitmentDecision {
  if (i.carried === "unread" || i.carried === null) {
    return {
      kind: "refuse",
      evenTyped: true,
      why:
        i.carried === null
          ? "there is no setup code on a hub yet to reissue. Run step A06 first; it takes the first commitment"
          : "nothing could read the hub stack, so nothing here can say what would be replaced",
    };
  }
  const p = i.positionZero;
  if (p === "present") {
    return {
      kind: "refuse",
      evenTyped: true,
      why:
        "a first signature exists: position 0 of the ledger bucket is taken, and its code is spent. A new commitment would no longer match it and every reading of the ledger would stop trusting it. If every approver passkey is lost, ask the account administrator to remove Warden and reinstall it. " +
        REINSTALL_RETENTION,
    };
  }
  if (p === null || typeof p === "object") {
    return {
      kind: "refuse",
      evenTyped: true,
      why: `nothing could read whether a first signature exists (${p === null ? "the ledger bucket was not read" : p.unread}), and reissuing after one would cut the ledger off from its own founding. Read the ledger bucket and run the step again`,
    };
  }
  if (i.typed === undefined) {
    return { kind: "refuse", evenTyped: false, why: `this step replaces the setup code. ${DRAW_NEW_CODE}` };
  }
  if (!GENESIS_COMMITMENT.test(i.typed)) {
    return {
      kind: "refuse",
      evenTyped: true,
      why: `the typed value is not a commitment (64 lower-case hex). ${DRAW_NEW_CODE}`,
    };
  }
  if (i.typed === i.carried) {
    return { kind: "refuse", evenTyped: true, why: `that is the commitment the hub already carries. ${DRAW_NEW_CODE}` };
  }
  return {
    kind: "typed",
    why: "you typed it: a new setup code, replacing the old one before any first signature. The old words stop working",
  };
}

// ---- the genesis choices ----

export {
  type CredentialStep,
  credentialStep,
  GENESIS_PATHS,
  type GenesisPath,
  MAX_GENESIS_CREDENTIALS,
  MIN_GENESIS_CREDENTIALS,
} from "../authority/genesis-words.js";

// ---- the readback (flow G step 8) ----

export interface ReadbackKey {
  readonly label: string | null;
  readonly key_class: KeeperCredential["key_class"];
  readonly class_words: string;
  readonly aaguid: string;
  readonly aaguid_proven: boolean;
  readonly fingerprint: string;
}

export type Readback =
  | {
      readonly ok: true;
      readonly install_sha256: string;
      readonly seal: string;
      readonly founder: string;
      readonly keys: readonly ReadbackKey[];
      readonly carried: readonly string[];
      readonly lines: readonly string[];
    }
  | { readonly ok: false; readonly why: string };

/** The readback of a verified fold. A fold that is not founded, or that degraded, has nothing to read back. */
export function genesisReadback(state: FoldState): Readback {
  if (state.degraded !== null) {
    return {
      ok: false,
      why: `The ledger did not verify (${state.degraded}), so nothing it says about the first signature can be read back.`,
    };
  }
  if (state.status !== "folded" || state.genesis === null || state.install === null) {
    return { ok: false, why: "There is no first signature yet: position 0 of the ledger bucket is empty." };
  }
  const founder = state.roster.keepers.find((k) => k.accept === null);
  if (founder === undefined) return { ok: false, why: "The first signature approver is missing from the roster." };
  const genesisCreds = founder.credentials.filter((c) => c.enrolled_seq === 0);
  const sealed = seal(state.install.genesis_hash);
  if (sealed === null) return { ok: false, why: "The first-signature hash is not a sha256." };
  const keys: ReadbackKey[] = genesisCreds.map((c) => ({
    label: c.label,
    key_class: c.key_class,
    class_words: KEY_CLASS_WORDS[c.key_class],
    aaguid: c.aaguid,
    aaguid_proven: c.aaguid_proven,
    fingerprint: c.spki_sha256,
  }));
  const facts = state.genesis;
  const carried = genesisChoiceLines(facts, state.install.hub_account_id);
  const lines = [
    `Install fingerprint: ${sealText(sealed)}`,
    `First approver: ${founder.display}`,
    ...keys.map(
      (k, i) =>
        `Passkey ${i + 1}${k.label === null ? "" : ` (${k.label})`}: ${k.class_words}; model ${k.aaguid}${k.aaguid_proven ? " (verified)" : " (as the key reports)"}; fingerprint ${k.fingerprint}`,
    ),
    "What this first signature carries:",
    ...carried.map((c) => `  ${c}`),
  ];
  return {
    ok: true,
    install_sha256: state.install.genesis_hash,
    seal: sealText(sealed),
    founder: founder.display,
    keys,
    carried,
    lines,
  };
}

export const NOT_YOUR_GENESIS =
  "A first signature exists that is not yours. Ask the account administrator to remove Warden and reinstall it. " +
  REINSTALL_RETENTION;

/**
 * The bench's own comparison: the keys at position 0 must be exactly the keys it created, by fingerprint. Order does
 * not matter; anything missing or extra refuses with the one sentence.
 */
export function compareReadback(
  readback: Readback,
  created: readonly string[],
): { readonly ok: true } | { readonly ok: false; readonly why: string } {
  if (!readback.ok) return { ok: false, why: readback.why };
  const atZero = [...readback.keys.map((k) => k.fingerprint)].sort();
  const mine = [...created].map((c) => c.toLowerCase()).sort();
  if (atZero.length !== mine.length || atZero.some((f, i) => f !== mine[i]))
    return { ok: false, why: NOT_YOUR_GENESIS };
  return { ok: true };
}

/** Only a verified fold for the install whose private words were issued can clear its local reminder. */
export function showFoundingReceipt(
  state: FoldState,
  expectedCommitment: string,
  bytes: Uint8Array,
  print: (s: string) => void,
  claim: () => boolean,
): boolean {
  if (state.genesis?.commitment !== expectedCommitment || state.install?.genesis_lm === undefined) return false;
  if (createHash("sha256").update(bytes).digest("hex") !== state.install.genesis_hash) return false;
  const parsed = parseEnvelope(bytes, { source: "hub", key: recordKey(0) });
  if (!parsed.ok) return false;
  const keys = foundRoster(
    { ...parsed.record, seq: 0, lm: fromLastModified(state.install.genesis_lm), signer: null },
    {
      party: { origin: state.genesis.signing_origin, rp_id: state.genesis.signing_rp_id },
      models: [],
      enrol_min: "synced",
    },
  );
  if (!keys.ok) return false;
  const receipt = genesisReadback({ ...state, roster: keys.roster });
  if (!receipt.ok) return false;
  if (claim())
    print(
      [
        `Founding record stored on ${new Date(state.install.genesis_lm).toISOString()}:`,
        ...receipt.lines,
        "If this is different from what you intended, ask the account administrator to remove Warden and reinstall it. " +
          REINSTALL_RETENTION,
      ].join("\n") + "\n",
    );
  return true;
}
