import type { Deriver, EffectiveParam } from "../effective.js";

// The gate learns its genesis. Before genesis the gate stack's
// GenesisHash is empty and the gate is pre-genesis while the authority bucket shows no position 0. Once a genesis
// exists the bell plans the gate stack itself with GenesisHash set to position 0's record hash, through the same plan
// and apply as every other value: from then on an emptied or changed ledger degrades the gate (genesis.ts) instead of
// reading as "no genesis yet". Setting it is louder (it removes the gate's pre-genesis freedom), so it needs no record.
// It reads no policy row; the value is the fold's own hash of the record it verified at position 0.
export const GENESIS_HASH: Deriver = {
  rows: [],
  derive(_rows, ctx) {
    if (ctx.genesis_hash === null || !/^[0-9a-f]{64}$/.test(ctx.genesis_hash)) return [];
    const out: EffectiveParam[] = [{ stack: "gate", name: "GenesisHash", value: ctx.genesis_hash, rows: [] }];
    return out;
  },
};
