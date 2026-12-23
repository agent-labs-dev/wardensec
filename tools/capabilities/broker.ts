import type { CapabilityArea } from "./index.js";

// The broker: the one client of the model path. It holds no cloud identity and no key, and dials only through the
// egress pod.
export const BROKER_AREA: CapabilityArea = {
  area: "broker",
  who: ["broker"],
  dial: [],
  rows: () => ({ write: [], dial: {}, receive: [] }),
};
