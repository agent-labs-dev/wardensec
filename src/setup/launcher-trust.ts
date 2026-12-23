import { createHash } from "node:crypto";
import { type ReleaseTrust as Posture, releaseTrustOf } from "../release/posture.js";
import { countSignatures, parseRoot, type RootRecord } from "../release/root.js";
import { parseReleaseText } from "../release/text.js";
import { RELEASE_NAMESPACE } from "../release/verify.js";
import { raiseSetupRefusal } from "./refusal.js";
import { trustCardLines } from "./trust-card.js";

// The trust the launcher verified, as the setup container receives it.

export const TRUST_MOUNT = "/trust";
export const RELEASE_DIR = "/release";
export const TRUST_ROOT_ENV = "WARDEN_TRUST_ROOT";

const PIN = /^([1-9][0-9]{0,2}):([0-9a-f]{64})$/;
const SIG_FILE = /^release\.txt\.(wd[rp]-[0-9a-f]{16})\.sig$/;
const sha256 = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

/** The newest root the launcher verified in this run. */
export interface VerifiedRoot {
  readonly serial: number;
  readonly sha256: string;
}

export type LauncherTrustCode =
  | "TRUST_PIN_MALFORMED"
  | "TRUST_NO_BUILT_IN_ROOT"
  | "TRUST_ROOT_NOT_BUILT_IN"
  | "TRUST_ROOT_MISSING"
  | "TRUST_ROOT_MISMATCH";

export type LauncherTrust =
  | { readonly kind: "none" }
  | { readonly kind: "verified"; readonly root: VerifiedRoot; readonly posture: Posture | null }
  | { readonly kind: "refused"; readonly code: LauncherTrustCode; readonly why: string };

/** The container's files as this reader needs them. `read` is null for an absent file; `list` is [] for none. */
export interface TrustIo {
  read(path: string): Uint8Array | null;
  list(dir: string): readonly string[];
}

const refused = (code: LauncherTrustCode, why: string): LauncherTrust => ({ kind: "refused", code, why });

/** The launcher's trust as mounted and pinned, checked against the root built into this image. */
export function readLauncherTrust(
  env: Readonly<Record<string, string | undefined>>,
  io: TrustIo,
  builtIn: Uint8Array | null,
): LauncherTrust {
  const raw = env[TRUST_ROOT_ENV];
  if (raw === undefined) return { kind: "none" };
  const m = PIN.exec(raw);
  if (m === null)
    return refused(
      raiseSetupRefusal("TRUST_PIN_MALFORMED", "APPROVED"),
      "the launcher's root pin is not <serial>:<sha256>.",
    );
  const serial = Number(m[1]);
  const pinned = m[2] as string;
  if (builtIn === null)
    return refused(
      raiseSetupRefusal("TRUST_NO_BUILT_IN_ROOT", "APPROVED"),
      "this image carries no built-in root to check against.",
    );
  const first = io.read(`${TRUST_MOUNT}/root-1.txt`);
  if (first === null || sha256(first) !== sha256(builtIn)) {
    return refused(
      raiseSetupRefusal("TRUST_ROOT_NOT_BUILT_IN", "APPROVED"),
      "the mounted root 1 is not the root built into this release.",
    );
  }
  const roots = new Map<number, RootRecord>();
  let newest: Uint8Array = first;
  for (let n = 1; n <= serial; n++) {
    const bytes = n === 1 ? first : io.read(`${TRUST_MOUNT}/root-${n}.txt`);
    const parsed = bytes === null ? null : parseRoot(bytes);
    if (bytes === null || parsed === null || !parsed.ok || parsed.root.serial !== n) {
      return refused(
        raiseSetupRefusal("TRUST_ROOT_MISSING", "APPROVED"),
        `the mounted trust does not hold root ${n} up to the root the launcher verified.`,
      );
    }
    roots.set(n, parsed.root);
    newest = bytes;
  }
  if (sha256(newest) !== pinned) {
    return refused(
      raiseSetupRefusal("TRUST_ROOT_MISMATCH", "APPROVED"),
      `the mounted root ${serial} is not the one the launcher verified for this run.`,
    );
  }
  return { kind: "verified", root: { serial, sha256: pinned }, posture: postureOf(io, roots) };
}

// The running release's posture: release.txt as the launcher stored it, its signatures counted against the root it
// names. Null when the release, its root or a counted signer cannot be read or shown, never a partial card.
function postureOf(io: TrustIo, roots: ReadonlyMap<number, RootRecord>): Posture | null {
  const text = io.read(`${RELEASE_DIR}/release.txt`);
  if (text === null) return null;
  const parsed = parseReleaseText(text);
  if (!parsed.ok) return null;
  const record = roots.get(parsed.text.root);
  const newest = roots.get(Math.max(...roots.keys()));
  if (record === undefined || newest === undefined) return null;
  const sigs: Uint8Array[] = [];
  for (const name of io.list(RELEASE_DIR)) {
    if (!SIG_FILE.test(name)) continue;
    const bytes = io.read(`${RELEASE_DIR}/${name}`);
    if (bytes !== null) sigs.push(bytes);
  }
  const counted = countSignatures({
    message: text,
    sigs,
    record,
    role: "release",
    namespace: RELEASE_NAMESPACE,
    distrusted: new Set(newest.distrust.keys()),
    retired: newest.retire,
    retiredSoftware: newest.retireSoftware,
    at: { release_seq: parsed.text.seq },
  });
  if (counted.length < record.thresholds.release) return null;
  return releaseTrustOf(record, counted, []);
}

/** The words setup prints for what the launcher handed it: the card block, or one sentence saying why there is none. */
export function launcherTrustLines(t: LauncherTrust): string[] {
  if (t.kind === "none")
    return ["Release trust: this run was not started by the launcher, so only the built-in root is used."];
  if (t.kind === "refused") return [`Release trust refused (${t.code}): ${t.why}`];
  if (t.posture === null)
    return [
      `Release trust: root ${t.root.serial} as the launcher verified it; the running release's signers could not be read.`,
    ];
  return trustCardLines(t.posture);
}
