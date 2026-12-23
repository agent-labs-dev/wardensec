import type { CapabilityArea } from "./index.js";

// The relay: the one place telemetry leaves for a collector the operator names.
export const RELAY_AREA: CapabilityArea = {
  area: "relay",
  who: ["relay"],
  dial: [],
  rows: () => ({ write: [], dial: {}, receive: [] }),
};
