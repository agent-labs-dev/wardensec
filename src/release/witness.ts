import { createHash, createPublicKey, verify } from "node:crypto";
import { type IndexRecord, type IndexRelease, PUBLICATION_HOLD_MS, RELEASE_NAME } from "./index.js";
import { mlDsa87PublicKey, verifyMlDsa87 } from "./ml-dsa.js";
import { isIso, posInt, type RootRecord, recordLines, sha256Hex } from "./root.js";
import { verifySshsig } from "./sshsig.js";

const HEX = /^[0-9a-f]{64}$/;
const ED25519_SPKI = "302a300506032b6570032100";
const HISTORICAL_ROOT_SHA256 = "0738a5244a651946b3d66ab0fd179c09f6f96037700bf641124dfbf750eacb1a";
const HISTORICAL_RELEASE_SHA256 = "fe873d82a5227584d36c8bb813e78edfcf6d166100bf19613955ec95b99a2f5a";
const WITNESS_NAMESPACE = "wardensec-witness-v1";

export interface WitnessCheckpoint {
  readonly size: number;
  readonly head: string;
}

/** The bridge or the recovery authority supplies this independently of the release. */
export interface WitnessPin {
  readonly rootSha256: string;
  readonly checkpoint: WitnessCheckpoint;
  readonly previous?: WitnessCheckpoint;
}

/** The fixed genesis checkpoint is part of the verifier, never selected by the release server. */
export function witnessAnchor(root: RootRecord): WitnessPin {
  const head = createHash("sha256").update(Buffer.alloc(32)).update(`anchor ${HISTORICAL_ROOT_SHA256}\n`).digest("hex");
  return { rootSha256: root.sha256, checkpoint: { size: 1, head } };
}

export interface WitnessProof {
  readonly journal: Uint8Array;
  readonly logSignature: Uint8Array;
  readonly signatures: ReadonlyMap<string, Uint8Array>;
}

type Refusal = { ok: false; code: "WITNESS_REQUIRED"; detail: string };
export type WitnessVerdict =
  | { ok: true; checkpoint: WitnessCheckpoint; eligibleAt: number }
  | Refusal
  | { ok: false; code: "RELEASE_TOO_YOUNG"; eligibleAt: number };

const refused = (detail: string): Refusal => ({ ok: false, code: "WITNESS_REQUIRED", detail });

function validCheckpoint(checkpoint: WitnessCheckpoint): boolean {
  return Number.isSafeInteger(checkpoint.size) && checkpoint.size > 0 && HEX.test(checkpoint.head);
}

function readJournal(
  bytes: Uint8Array,
  floors: readonly WitnessCheckpoint[],
  entry: IndexRelease,
  index: Pick<IndexRecord, "serial" | "sha256">,
  now: number,
): { ok: true; checkpoint: WitnessCheckpoint; observedAt: number } | Refusal {
  const lines = recordLines(bytes);
  if (
    lines === null ||
    lines[0] !== "wardensec-witness-journal 1" ||
    lines[1] !== `anchor ${HISTORICAL_ROOT_SHA256}` ||
    lines.at(-1) !== "end"
  ) {
    return refused("journal format");
  }
  const rows = lines.slice(1, -1);
  if (floors.some((floor) => floor.size > rows.length)) return refused("checkpoint consistency");

  let head = Buffer.alloc(32).toString("hex");
  let seenAt = 0;
  let observedAt: number | null = null;
  let indexAt: number | null = null;
  const names = new Set<string>();
  const sequences = new Set<number>();
  let lastIndexSerial = 0;
  const entryHash = sha256Hex(Buffer.from(`${entry.line}\n`, "ascii"));
  for (const [offset, row] of rows.entries()) {
    head = createHash("sha256").update(head, "hex").update(`${row}\n`, "ascii").digest("hex");
    if (floors.some((floor) => floor.size === offset + 1 && floor.head !== head))
      return refused("checkpoint consistency");
    if (offset === 0) continue;
    const [kind, time, field, rest, digest, ...extra] = row.split(" ");
    if (!time || !isIso(time)) return refused("journal format");
    const at = Date.parse(time);
    if (at < seenAt || at > now) return refused("observation time");
    seenAt = at;
    if (kind === "release" && field && RELEASE_NAME.test(field) && digest && HEX.test(digest) && !extra.length) {
      const seq = posInt(rest);
      if (seq === null || sequences.has(seq) || names.has(field)) return refused("journal format");
      sequences.add(seq);
      names.add(field);
      if (field === entry.name && seq === entry.seq && digest === entryHash) observedAt = at;
    } else if (kind === "index" && rest && HEX.test(rest) && digest === undefined) {
      const serial = posInt(field);
      if (serial === null || serial <= lastIndexSerial) return refused("journal format");
      lastIndexSerial = serial;
      indexAt = serial === index.serial && rest === index.sha256 && observedAt !== null ? at : null;
    } else {
      return refused("journal format");
    }
  }
  if (observedAt === null) return refused("release inclusion");
  if (indexAt === null || indexAt < observedAt) return refused("index inclusion");
  return { ok: true, checkpoint: { size: rows.length, head }, observedAt };
}

function verifyCheckpoint(root: RootRecord, proof: WitnessProof, { size, head }: WitnessCheckpoint): boolean {
  const log = root.log;
  const witnesses = root.keys.filter((key) => key.role === "witness" && !root.distrust.has(key.kid));
  if (
    log === null ||
    log.key.length !== 44 ||
    log.key.subarray(0, 12).toString("hex") !== ED25519_SPKI ||
    root.keys.some((key) => key.key.raw.equals(log.key.subarray(12))) ||
    root.thresholds.witness !== 2 ||
    witnesses.length !== 2 ||
    proof.logSignature.length !== 64 ||
    proof.signatures.size !== witnesses.length + (root.pqWitnesses?.length ?? 0)
  ) {
    return false;
  }

  const message = Buffer.from(
    `wardensec-witness-checkpoint 1\nlog ${log.id}\nroot ${root.sha256}\nsize ${size}\nhead ${head}\nend\n`,
    "ascii",
  );
  const key = createPublicKey({ key: log.key, format: "der", type: "spki" });
  return (
    verify(null, message, key, proof.logSignature) &&
    (root.pqWitnesses ?? []).every(({ kid, der }) => {
      const sig = proof.signatures.get(kid);
      const pub = mlDsa87PublicKey(der);
      return !root.distrust.has(kid) && !!sig && !!pub && verifyMlDsa87(message, pub, sig);
    }) &&
    witnesses.every((witness) => {
      const sig = proof.signatures.get(witness.kid);
      return (
        sig !== undefined &&
        verifySshsig({
          message,
          sig,
          namespace: WITNESS_NAMESPACE,
          application: "",
          key: witness.key.blob,
        }).ok
      );
    })
  );
}

/** Call only with a verified root and the selected release's verified index placement. */
export function verifyReleaseWitness(
  root: RootRecord,
  entry: IndexRelease,
  index: Pick<IndexRecord, "serial" | "sha256">,
  proof: WitnessProof | null,
  pin: WitnessPin | undefined,
  timing: { readonly now: number; readonly publishedAt?: number; readonly earlyRelease?: string },
): WitnessVerdict {
  if (pin === undefined || root.sha256 !== pin.rootSha256 || !validCheckpoint(pin.checkpoint))
    return refused("trusted checkpoint missing or mismatched");
  if (pin.previous !== undefined && !validCheckpoint(pin.previous)) return refused("stored checkpoint invalid");
  if (proof === null) return refused("proof missing");
  const { now, publishedAt, earlyRelease } = timing;
  if (
    !Number.isFinite(now) ||
    (publishedAt !== undefined && (!Number.isFinite(publishedAt) || publishedAt < 0 || publishedAt > now))
  ) {
    return refused("observation time");
  }
  const floors = pin.previous === undefined ? [pin.checkpoint] : [pin.checkpoint, pin.previous];
  const journal = readJournal(proof.journal, floors, entry, index, now);
  if (!journal.ok) return journal;
  if (!verifyCheckpoint(root, proof, journal.checkpoint)) return refused("checkpoint signatures");
  const eligibleAt = Math.max(journal.observedAt, Date.parse(entry.date), publishedAt ?? 0) + PUBLICATION_HOLD_MS;
  if (now < eligibleAt && earlyRelease !== entry.name) return { ok: false, code: "RELEASE_TOO_YOUNG", eligibleAt };
  return { ok: true, checkpoint: journal.checkpoint, eligibleAt };
}

/** The existing installation supplies its verified root digest and authenticated adoption digest. */
export function isHistoricalWitnessUpgradeSource(source: {
  readonly verifiedRootSha256: string;
  readonly release: Uint8Array;
  readonly adoptedReleaseSha256: string;
}): boolean {
  return (
    source.verifiedRootSha256 === HISTORICAL_ROOT_SHA256 &&
    sha256Hex(source.release) === HISTORICAL_RELEASE_SHA256 &&
    source.adoptedReleaseSha256 === HISTORICAL_RELEASE_SHA256
  );
}
