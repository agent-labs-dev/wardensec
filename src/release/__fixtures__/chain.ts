import { ROOT_APPLICATION, ROOT_NAMESPACE } from "../root.js";
import { ED25519 } from "../sshsig.js";
import { rootText } from "./roots.js";
import { signer, type TestSigner } from "./sshsig/sign.js";

// A three-root chain for the suites that carry roots through a release: root 1 (the "built-in" root of these suites)
// then roots 2 and 3, every one a production-shaped root (no `test` line) of software keys under `distinct-custody`,
// threshold 2, so a signature set is counted by custody as well as by key. Each generation lists three root keys in
// the custodies vault-a, vault-a and kms-1, and three release keys in vault-a, kms-1 and kms-1. Test keys only; none
// is a key anyone holds.

export type Generation = {
  readonly root: readonly TestSigner[];
  readonly release: readonly TestSigner[];
  readonly custody: Readonly<Record<string, string>>;
};

export function generation(label: string): Generation {
  const root = [0, 1, 2].map((i) => signer(`chain ${label} root ${i}`, ED25519, ROOT_APPLICATION));
  const release = [0, 1, 2].map((i) => signer(`chain ${label} release ${i}`, ED25519));
  const custody: Record<string, string> = {};
  root.forEach((k, i) => {
    custody[k.kid] = i < 2 ? "vault-a" : "kms-1";
  });
  release.forEach((k, i) => {
    custody[k.kid] = i === 0 ? "vault-a" : "kms-1";
  });
  return { root, release, custody };
}

export const G1 = generation("one");
export const G2 = generation("two");
export const G3 = generation("three");

export function chainRoot(serial: number, g: Generation, o: { issued?: string } = {}): Buffer {
  const text = rootText({
    serial,
    root: [...g.root],
    release: [...g.release],
    witnesses: [],
    log: [],
    test: false,
    thresholds: [2, 2, 0],
    custody: g.custody,
    distinctCustody: true,
  }).toString("latin1");
  return Buffer.from(o.issued === undefined ? text : text.replace(/^issued .*$/m, `issued ${o.issued}`), "latin1");
}

/** Root 1 of these suites: the built-in root the image holds. */
export const CHAIN_ROOT1 = chainRoot(1, G1);
export const CHAIN_ROOT2 = chainRoot(2, G2);
export const CHAIN_ROOT3 = chainRoot(3, G3);

/** One signature per key over `bytes`, in the roots' namespace, as `<kid>` -> armoured text. */
export function rootSigs(bytes: Uint8Array, by: readonly TestSigner[]): { kid: string; bytes: Buffer }[] {
  return by.map((k) => ({ kid: k.kid, bytes: Buffer.from(k.sign(bytes, ROOT_NAMESPACE)) }));
}

/** Two keys of root N's root role from two custodies (vault-a and kms-1): a set that meets its threshold. */
export const distinctPair = (g: Generation): TestSigner[] => [g.root[0] as TestSigner, g.root[2] as TestSigner];
/** Two keys of root N's root role from ONE custody (both vault-a): a set the custody rule refuses. */
export const samePair = (g: Generation): TestSigner[] => [g.root[0] as TestSigner, g.root[1] as TestSigner];

/** Root 2 as the ceremony signs it: two of root 1's root keys (distinct custodies) and two of its own. */
export function root2Sigs(o: { prev?: readonly TestSigner[]; own?: readonly TestSigner[] } = {}) {
  return rootSigs(CHAIN_ROOT2, [...(o.prev ?? distinctPair(G1)), ...(o.own ?? distinctPair(G2))]);
}

/** Root 3 as the ceremony signs it: two of root 2's root keys and two of its own. */
export function root3Sigs(o: { prev?: readonly TestSigner[]; own?: readonly TestSigner[] } = {}) {
  return rootSigs(CHAIN_ROOT3, [...(o.prev ?? distinctPair(G2)), ...(o.own ?? distinctPair(G3))]);
}
