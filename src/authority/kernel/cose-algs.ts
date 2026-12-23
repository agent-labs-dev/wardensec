export const COSE_ED25519 = -8;
export const KEEPER_ALGS = Object.freeze([-7, COSE_ED25519, -257] as const);
export type KeeperAlg = (typeof KEEPER_ALGS)[number];

export function isKeeperAlg(alg: unknown): alg is KeeperAlg {
  return KEEPER_ALGS.some((allowed) => allowed === alg);
}
