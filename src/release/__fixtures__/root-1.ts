import { ED25519 } from "../sshsig.js";
import { signer, type TestSigner } from "./sshsig/sign.js";

// Root 1 for the suites: the `test` root the product shipped before the root ceremony, re-made from the labels its
// keys were made from. The suites sign roots 2 and later, releases and indexes under these keys, so they read this
// fixture and never src/release/data/root-1.txt, which the ceremony replaces with the real root (whose private keys no
// suite holds). src/release/root.test.ts pins these bytes by their SHA-256. Test keys only.

/** Root 1's three software root keys, threshold 2. */
export const R1_ROOT: TestSigner[] = ["a", "b", "c"].map((l) => signer(`root-1 root-${l}`, ED25519));
/** Root 1's three software release keys, threshold 2. */
export const R1_RELEASE: TestSigner[] = ["a", "b", "c"].map((l) => signer(`root-1 rel-${l}`, ED25519));

/** The SHA-256 of FIXTURE_ROOT_1: the test root's bytes as they shipped in src/release/data/root-1.txt. */
export const FIXTURE_ROOT_1_SHA256 = "167aa7118174c2870be504ce16d9e6e68d8ddeeaf41a2ab96182724bc28993b7";

/** The fixture root 1, byte for byte the test root that shipped before the ceremony. */
export const FIXTURE_ROOT_1: Buffer = Buffer.from(
  [
    "wardensec-root 1",
    "test",
    "serial 1",
    "issued 2026-10-05T00:00:00Z",
    "threshold root 2",
    "threshold release 2",
    "threshold witness 0",
    ...R1_ROOT.map((k) => `key ${k.kid} root ${k.line}`),
    ...R1_RELEASE.map((k) => `key ${k.kid} release ${k.line}`),
    "end",
    "",
  ].join("\n"),
  "latin1",
);
