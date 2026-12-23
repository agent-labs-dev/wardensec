import {
  createECDH,
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as cryptoSign,
  type KeyObject,
} from "node:crypto";
import { ED25519 } from "../sshsig.js";
import { testKey } from "./sshsig/keys.js";
import { signer, type TestSigner } from "./sshsig/sign.js";

// Root files in the full grammar for the release suites. Every security-key root and release key carries an `attest`
// line unless told otherwise, a production root carries witnesses and a `log` line, and the optional lines (test,
// require, distinct-custody, delay, custody, distrust, retire, reset) are passed in. A root holding a software root or
// release key carries the `test` line unless `test: false` says it stands for a production root under test (fixture
// roots are test roots by default). Never a real root.

export const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/** A witness's software key as the root lists it: kid `wdw-`, key type `ssh-ed25519`. */
export function witness(label: string): TestSigner & { wkid: string } {
  const s = signer(`witness ${label}`, ED25519);
  return { ...s, wkid: `wdw-${s.kid.slice(4)}` };
}

/** A transparency-log key: DER SPKI and its id, the SHA-256 of those bytes. */
export function logKey(label = "log"): { id: string; der: Buffer; line: string } {
  const der = Buffer.concat([ED25519_SPKI_PREFIX, testKey(`log ${label}`).raw]);
  const id = createHash("sha256").update(der).digest("hex");
  return { id, der, line: `log ${id} ${der.toString("base64")}` };
}

/** The hash an `attest` line names for a fixture key: the stand-in attestation file is `attestation <kid>`. */
export const attestHash = (kid: string) => createHash("sha256").update(`attestation ${kid}`).digest("hex");

export type RootSpec = {
  serial: number;
  root: TestSigner[];
  release: TestSigner[];
  /** Defaults to WITNESSES for a production root and none for a test root. */
  witnesses?: (TestSigner & { wkid: string })[];
  /** root, release, witness; witness defaults to 1 when there are witnesses, else 0. */
  thresholds?: [number, number, number?];
  /** Raw key lines placed after the release keys and before the witnesses, for refusal cases. */
  extraKeys?: string[];
  /** The `test` line. Defaults to true when any root or release key is a software key. */
  test?: boolean;
  require?: "security-key" | "attested-security-key";
  distinctCustody?: boolean;
  delay?: number;
  /** One custody label per root or release signer, by kid; emitted in key order. */
  custody?: Record<string, string>;
  /** Overrides the generated attest lines. */
  attest?: string[];
  /** Overrides the generated `log` line; [] drops it. */
  log?: string[];
  distrust?: string[];
  retire?: [string, number][];
  /** Software-key retire lines: kid, last index serial, last release seq. */
  retireSoftware?: [string, number, number][];
  reset?: [number, string];
  /** Advisory curator keys: SSH signers made with CURATOR_APPLICATION; kid shown as `wdc-`. */
  curators?: (TestSigner & { ckid: string })[];
  /** Advisory feed keys: `spki` lines; custody labels come from `custody` by wdf- kid. */
  feed?: FeedTestKey[];
  /** Feed-key retire lines: kid, last feed seq. */
  retireFeed?: [string, number][];
  /** Raw lines placed after the feed keys and before the attest lines, for refusal cases. */
  extraSpki?: string[];
};

/** A feed key for the suites: an Ed25519 or P-256 key pair, its DER SPKI, its `wdf-` kid and a raw signer. */
export type FeedTestKey = { kid: string; der: Buffer; line: string; sign(message: Uint8Array): Buffer };

export function feedKey(label: string, alg: "ed25519" | "p256" = "ed25519"): FeedTestKey {
  // The Ed25519 seed is testKey(`feed <label>`)'s, so a suite can make an SSH signer of the very same key.
  const seed = createHash("sha256").update(`wardensec test key feed ${label}`).digest();
  let priv: KeyObject;
  if (alg === "ed25519") {
    priv = createPrivateKey({ key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]), format: "der", type: "pkcs8" });
  } else {
    // A deterministic P-256 scalar from the label (any 32 bytes below the order; a SHA-256 almost surely is).
    const ecdh = createECDH("prime256v1");
    ecdh.setPrivateKey(seed);
    const pub = ecdh.getPublicKey();
    priv = createPrivateKey({
      key: { kty: "EC", crv: "P-256", d: b64u(seed), x: b64u(pub.subarray(1, 33)), y: b64u(pub.subarray(33)) },
      format: "jwk",
    });
  }
  const der = Buffer.from(createPublicKey(priv).export({ format: "der", type: "spki" }));
  const kid = `wdf-${createHash("sha256").update(der).digest("hex").slice(0, 16)}`;
  return {
    kid,
    der,
    line: `spki ${kid} feed ${der.toString("base64")}`,
    sign: (message) => cryptoSign(alg === "ed25519" ? null : "sha256", message, priv),
  };
}

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const b64u = (b: Buffer) => b.toString("base64url");

/** A curator signer: an SSH key whose security-key form carries CURATOR_APPLICATION, shown with its `wdc-` kid. */
export function curator(label: string, type?: TestSigner["type"]): TestSigner & { ckid: string } {
  const s = signer(`curator ${label}`, type, "ssh:wardensec-curator");
  return { ...s, ckid: `wdc-${s.kid.slice(4)}` };
}

/** Two witnesses every production fixture root lists unless told otherwise. */
export const WITNESSES = [witness("a"), witness("b")];

export function rootText(o: RootSpec): Buffer {
  const test = o.test ?? [...o.root, ...o.release].some((k) => k.type === ED25519);
  const witnesses = o.witnesses ?? (test ? [] : WITNESSES);
  const custody = o.custody ?? {};
  const [tr, tl, tw] = o.thresholds ?? [2, 2];
  const sk = [...o.root, ...o.release].filter((k) => k.type !== ED25519);
  return Buffer.from(
    [
      "wardensec-root 1",
      ...(test ? ["test"] : []),
      `serial ${o.serial}`,
      "issued 2027-01-01T00:00:00Z",
      `threshold root ${tr}`,
      `threshold release ${tl}`,
      `threshold witness ${tw ?? (witnesses.length > 0 ? 1 : 0)}`,
      ...(o.require ? [`require ${o.require}`] : []),
      ...(o.distinctCustody ? ["distinct-custody"] : []),
      ...(o.delay !== undefined ? [`delay ${o.delay}`] : []),
      ...o.root.map((k) => `key ${k.kid} root ${k.line}`),
      ...o.release.map((k) => `key ${k.kid} release ${k.line}`),
      ...(o.extraKeys ?? []),
      ...witnesses.map((k) => `key ${k.wkid} witness ${k.line}`),
      ...(o.curators ?? []).map((k) => `key ${k.ckid} curator ${k.line}`),
      ...(o.feed ?? []).map((k) => k.line),
      ...(o.extraSpki ?? []),
      ...(o.attest ?? sk.map((k) => `attest ${k.kid} sha256:${attestHash(k.kid)}`)),
      ...[...o.root, ...o.release].flatMap((k) => (custody[k.kid] ? [`custody ${k.kid} ${custody[k.kid]}`] : [])),
      ...(o.curators ?? []).flatMap((k) => (custody[k.ckid] ? [`custody ${k.ckid} ${custody[k.ckid]}`] : [])),
      ...(o.feed ?? []).flatMap((k) => (custody[k.kid] ? [`custody ${k.kid} ${custody[k.kid]}`] : [])),
      ...(o.log ?? (test ? [] : [logKey().line])),
      ...(o.distrust ?? []).map((kid) => `distrust ${kid} 2027-01-01T00:00:00Z`),
      ...(o.retire ?? []).map(([kid, n]) => `retire ${kid} ${n}`),
      ...(o.retireSoftware ?? []).map(([kid, n, m]) => `retire ${kid} serial ${n} seq ${m}`),
      ...(o.retireFeed ?? []).map(([kid, n]) => `retire ${kid} feed-seq ${n}`),
      ...(o.reset ? [`reset ${o.reset[0]} ${o.reset[1]}`] : []),
      "end",
      "",
    ].join("\n"),
  );
}
