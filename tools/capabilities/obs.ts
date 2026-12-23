import type { CapabilityArea } from "./index.js";

// The metrics pod: what it reads and where it answers.
export const OBS_AREA: CapabilityArea = {
  area: "obs",
  who: ["obs"],
  dial: [],
  rows: () => ({ write: [], dial: {}, receive: [] }),
};
