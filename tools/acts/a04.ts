import { type ActSpec, MINUTE } from "./spec.js";

export const A04: ActSpec = {
  id: "A04",
  title: "What Warden may do",
  kind: "local",
  purpose:
    "Read the capability manifest this release ships — what Warden may read, write, dial and receive — and check that every live stack was launched against that same hash.",
  needs: [],
  because: [],
  optional: false,
  verifiedBy: "R3",
  typicalMs: 5 * MINUTE,
};
