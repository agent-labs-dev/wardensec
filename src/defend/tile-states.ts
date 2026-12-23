/** The Defend Health tile's states and their sentence ids (the obs contract declares exactly these; /defend in src/console/pages/defend.ts draws them). */
export const DEFEND_TILE_STATES = Object.freeze({
  chosen: "defend.tile.chosen",
  off: "defend.tile.off",
  on: "defend.tile.on",
  paused: "defend.tile.paused",
  revert_overdue: "defend.tile.revert_overdue",
  silent: "defend.tile.silent",
  starting: "defend.tile.starting",
} as const);
export type DefendTileState = keyof typeof DEFEND_TILE_STATES;
