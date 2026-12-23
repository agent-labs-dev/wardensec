import type { CapabilityArea } from "./index.js";

// The checks function behind the console's read-only Check buttons.
export const CHECKS_AREA: CapabilityArea = {
  area: "checks",
  who: ["checks"],
  dial: [],
  rows: ({ facts }) => ({
    write: [{ who: "checks", where: `s3://${facts.stateBucket}/wardensec/${facts.instance}/checks/*` }],
    dial: {},
    receive: [],
  }),
};
