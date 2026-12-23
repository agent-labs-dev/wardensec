import type { CapabilityArea } from "./index.js";

// The Witness, from the hub's side: what the hub grants it and what it delivers.
export const WITNESS_AREA: CapabilityArea = {
  area: "witness",
  who: ["witness"],
  dial: [],
  rows: () => ({ write: [], dial: {}, receive: [] }),
};
