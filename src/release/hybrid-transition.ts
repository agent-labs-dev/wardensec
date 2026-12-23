import { createHash, type KeyObject } from "node:crypto";
import { adoptable, type IndexFile, releaseInIndex, verifyIndexChain } from "./index.js";
import { mlDsa87PublicKey, verifyMlDsa87 } from "./ml-dsa.js";
import { countSignatures, type RootFile, recordLines, sha256Hex, thresholdMet, verifyRootChain } from "./root.js";
import { type SigFile, type VerifiedRelease, verifyRelease } from "./verify.js";
import {
  isHistoricalWitnessUpgradeSource,
  verifyReleaseWitness,
  type WitnessCheckpoint,
  type WitnessPin,
  type WitnessProof,
} from "./witness.js";

export const TRANSITION_NAMESPACE = "wardensec-transition-v1";
const HEX = /^[0-9a-f]{64}$/;
const CUSTODY = /^[a-z0-9][a-z0-9.-]{0,31}$/;
const ROLES = ["root", "release"] as const;
type Role = (typeof ROLES)[number];
type Subject = "transition" | "index" | "release";
type PqKey = { readonly kid: string; readonly custody: string; readonly key: KeyObject; readonly sha256: string };
/** A post-quantum key whose signature counted: its kid, custody and the SHA-256 of its full DER public key. */
export type VerifiedPqSigner = { readonly kid: string; readonly custody: string; readonly sha256: string };
type PqSignature = { readonly kid: string; readonly bytes: Uint8Array };

interface TransitionPin {
  // Obtained outside the release mirror. The floor is supplied by the installation or offline recovery authority.
  readonly transitionSha256: string;
  readonly verifierSha256: string;
  readonly minimumEpoch: number;
  readonly witness?: WitnessPin;
}

interface Transition {
  readonly epoch: number;
  readonly rootSerial: number;
  readonly predecessor: string;
  readonly root: string;
  readonly verifier: string;
  readonly rootKeys: readonly PqKey[];
  readonly releaseKeys: readonly PqKey[];
  readonly thresholds: Readonly<Record<Role, number>>;
}

function numberField(line: string | undefined, name: string, min: number): number | null {
  if (line === undefined || !line.startsWith(`${name} `)) return null;
  const value = line.slice(name.length + 1);
  return /^[1-9][0-9]{0,8}$/.test(value) && Number(value) >= min ? Number(value) : null;
}

function hashField(line: string | undefined, name: string): string | null {
  if (line === undefined || !line.startsWith(`${name} `)) return null;
  const value = line.slice(name.length + 1);
  return HEX.test(value) ? value : null;
}

function parseTransition(bytes: Uint8Array): Transition | null {
  const lines = recordLines(bytes);
  if (lines === null || lines[0] !== "wardensec-transition 1" || lines.at(-1) !== "end") return null;
  const epoch = numberField(lines[1], "epoch", 1);
  const rootSerial = numberField(lines[2], "serial", 2);
  const predecessor = hashField(lines[3], "predecessor");
  const root = hashField(lines[4], "root");
  const verifier = hashField(lines[5], "verifier");
  const rootThreshold = numberField(lines[6], "threshold root", 2);
  const releaseThreshold = numberField(lines[7], "threshold release", 2);
  if (
    epoch === null ||
    rootSerial === null ||
    !predecessor ||
    !root ||
    !verifier ||
    rootThreshold === null ||
    releaseThreshold === null
  )
    return null;
  const keys: Record<Role, PqKey[]> = { root: [], release: [] };
  const seen = new Set<string>();
  let previous = "";
  for (const line of lines.slice(8, -1)) {
    const [keyword, role, kid, custody, encoded, ...extra] = line.split(" ");
    if (
      keyword !== "key" ||
      (role !== "root" && role !== "release") ||
      !kid ||
      !custody ||
      !encoded ||
      extra.length ||
      !/^wdp-[0-9a-f]{16}$/.test(kid) ||
      !CUSTODY.test(custody)
    )
      return null;
    if (seen.has(kid) || `${role} ${kid}` <= previous || encoded.length > 3500) return null;
    const der = Buffer.from(encoded, "base64");
    if (der.toString("base64") !== encoded || kid !== `wdp-${sha256Hex(der).slice(0, 16)}`) return null;
    const key = mlDsa87PublicKey(der);
    if (key === null) return null;
    keys[role].push({ kid, custody, key, sha256: sha256Hex(der) });
    previous = `${role} ${kid}`;
    seen.add(kid);
  }
  const thresholds = { root: rootThreshold, release: releaseThreshold };
  for (const role of ROLES) {
    if (keys[role].length > 4 || new Set(keys[role].map((key) => key.custody)).size < thresholds[role]) return null;
  }
  return { epoch, rootSerial, predecessor, root, verifier, thresholds, rootKeys: keys.root, releaseKeys: keys.release };
}

export function transitionMessage(subject: Subject, transition: Uint8Array, artifact: Uint8Array): Buffer {
  const digest = createHash("sha512").update(artifact).digest("hex");
  return Buffer.from(`${TRANSITION_NAMESPACE}\n${subject}\n${sha256Hex(transition)}\n${digest}\n`, "ascii");
}

/** The signers that counted, sorted by kid, when every signature verifies and their custodies meet the threshold. */
function pqQuorum(
  keys: readonly PqKey[],
  signatures: readonly PqSignature[],
  threshold: number,
  message: Uint8Array,
): VerifiedPqSigner[] | null {
  if (signatures.length > 4) return null;
  const custodies = new Set<string>();
  const signers: VerifiedPqSigner[] = [];
  for (const signature of signatures) {
    const key = keys.find((k) => k.kid === signature.kid);
    if (
      key === undefined ||
      signers.some((s) => s.kid === key.kid) ||
      !verifyMlDsa87(message, key.key, signature.bytes)
    )
      return null;
    signers.push({ kid: key.kid, custody: key.custody, sha256: key.sha256 });
    custodies.add(key.custody);
  }
  return custodies.size >= threshold ? signers.sort((a, b) => (a.kid < b.kid ? -1 : 1)) : null;
}

interface CeremonyBundle {
  readonly builtInRoot: Uint8Array;
  readonly roots: readonly RootFile[];
  readonly index: readonly IndexFile[];
  readonly release: {
    readonly bytes: Uint8Array;
    readonly manifest: Uint8Array;
    readonly signatures: readonly SigFile[];
  };
  readonly transition: Uint8Array;
  readonly previousRootSignatures: RootFile["sigs"];
  readonly pq: Readonly<Record<Subject, readonly PqSignature[]>>;
  readonly witness?: WitnessProof;
}

type Refusal =
  | "TRANSITION_PIN"
  | "TRANSITION_ROOT"
  | "TRANSITION_CLASSICAL"
  | "TRANSITION_PQ"
  | "TRANSITION_INDEX"
  | "TRANSITION_RELEASE"
  | "TRANSITION_RELEASE_PQ"
  | "TRANSITION_INDEX_PQ"
  | "TRANSITION_UPGRADE_SOURCE"
  | "WITNESS_REQUIRED"
  | "RELEASE_TOO_YOUNG";

/**
 * What a passed transition verified, for a caller that must match identities against its own pins (the vendor
 * co-signer's release check): the post-quantum keys whose signatures counted on the index and on the release, and the
 * exact index that placed the release. Output only: no input or refusal depends on it.
 */
type TransitionVerified = {
  ok: true;
  epoch: number;
  release: VerifiedRelease;
  index: { serial: number; sha256: string };
  signers: { index: VerifiedPqSigner[]; release: VerifiedPqSigner[] };
  witness?: WitnessCheckpoint;
};

type TransitionResult = TransitionVerified | { ok: false; code: Refusal; eligibleAt?: number };

interface TransitionTiming {
  readonly publishedAt?: number;
  readonly earlyRelease?: string;
}

/** The bridge supplies the source release and digests from authenticated local installation state. */
export function verifyHistoricalWitnessUpgrade(
  bundle: CeremonyBundle,
  pin: TransitionPin & { witness: WitnessPin },
  now: number,
  source: Parameters<typeof isHistoricalWitnessUpgradeSource>[0],
  timing: TransitionTiming = {},
): TransitionResult {
  if (pin.witness === undefined) return { ok: false, code: "WITNESS_REQUIRED" };
  if (!isHistoricalWitnessUpgradeSource(source)) return { ok: false, code: "TRANSITION_UPGRADE_SOURCE" };
  return verifyHybridTransition(bundle, pin, now, timing);
}

// Offline ceremony verifier. The pin is mandatory even if all supplied signatures verify.
export function verifyHybridTransition(
  bundle: CeremonyBundle,
  pin: TransitionPin,
  now: number,
  timing: TransitionTiming = {},
): TransitionResult {
  if (
    !Number.isSafeInteger(pin.minimumEpoch) ||
    pin.minimumEpoch < 1 ||
    !Number.isFinite(now) ||
    bundle.transition.length > 65536 ||
    sha256Hex(bundle.transition) !== pin.transitionSha256
  )
    return { ok: false, code: "TRANSITION_PIN" };
  const transition = parseTransition(bundle.transition);
  if (transition === null || transition.epoch < pin.minimumEpoch || transition.verifier !== pin.verifierSha256)
    return { ok: false, code: "TRANSITION_PIN" };

  const chain = verifyRootChain(bundle.builtInRoot, bundle.roots);
  if (!chain.ok) return { ok: false, code: "TRANSITION_ROOT" };
  const current = chain.state.current;
  const predecessor = chain.state.roots.get(transition.rootSerial - 1);
  if (
    current.serial !== transition.rootSerial ||
    current.sha256 !== transition.root ||
    predecessor?.sha256 !== transition.predecessor
  )
    return { ok: false, code: "TRANSITION_ROOT" };

  const message = transitionMessage("transition", bundle.transition, current.bytes);
  const previousSignatures = countSignatures({
    message,
    sigs: bundle.previousRootSignatures,
    record: predecessor,
    role: "root",
    namespace: TRANSITION_NAMESPACE,
    distrusted: chain.state.distrusted,
    retired: chain.state.retired,
    retiredSoftware: chain.state.retiredSoftware,
  });
  if (thresholdMet(previousSignatures, predecessor, "root") !== "met")
    return { ok: false, code: "TRANSITION_CLASSICAL" };
  if (pqQuorum(transition.rootKeys, bundle.pq.transition, transition.thresholds.root, message) === null)
    return { ok: false, code: "TRANSITION_PQ" };

  const index = verifyIndexChain(null, bundle.index, chain.state, now);
  if (!index.ok || index.index.root !== current.serial) return { ok: false, code: "TRANSITION_INDEX" };
  const indexSigners = pqQuorum(
    transition.releaseKeys,
    bundle.pq.index,
    transition.thresholds.release,
    transitionMessage("index", bundle.transition, index.index.bytes),
  );
  if (indexSigners === null) return { ok: false, code: "TRANSITION_INDEX_PQ" };

  const release = verifyRelease(bundle.release.bytes, bundle.release.signatures, chain.state, bundle.release.manifest);
  if (!release.ok || release.release.root_serial !== current.serial || release.release.text.seq < index.index.minimum)
    return { ok: false, code: "TRANSITION_RELEASE" };
  const placement = releaseInIndex(index.index, release.release);
  if (!placement.ok || placement.revoked !== null) return { ok: false, code: "TRANSITION_RELEASE" };
  const releaseSigners = pqQuorum(
    transition.releaseKeys,
    bundle.pq.release,
    transition.thresholds.release,
    transitionMessage("release", bundle.transition, bundle.release.bytes),
  );
  if (releaseSigners === null) return { ok: false, code: "TRANSITION_RELEASE_PQ" };
  const verified = {
    ok: true as const,
    epoch: transition.epoch,
    release: release.release,
    index: { serial: index.index.serial, sha256: sha256Hex(index.index.bytes) },
    signers: { index: indexSigners, release: releaseSigners },
  };
  if (current.thresholds.witness > 0 || pin.witness !== undefined) {
    if (!adoptable(index.index, placement.entry, chain.state, now).ok) return { ok: false, code: "TRANSITION_RELEASE" };
    const verdict = verifyReleaseWitness(current, placement.entry, index.index, bundle.witness ?? null, pin.witness, {
      ...timing,
      now,
    });
    if (!verdict.ok) {
      return verdict.code === "RELEASE_TOO_YOUNG"
        ? { ok: false, code: verdict.code, eligibleAt: verdict.eligibleAt }
        : { ok: false, code: verdict.code };
    }
    return { ...verified, witness: verdict.checkpoint };
  }
  return verified;
}
