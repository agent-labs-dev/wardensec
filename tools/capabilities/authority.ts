import type { CapabilityArea } from "./index.js";

// The policy authority: its bucket, its notary and the signer function. The authority-and-license design writes its
// rows here.
export const AUTHORITY_AREA: CapabilityArea = {
  area: "authority",
  who: ["authority"],
  dial: [],
  rows: ({ facts }) => ({
    write: [
      {
        who: "authority",
        where: `s3://${facts.stateBucket.replace(/^wardensec-state-/, "wardensec-authority-")}-g*/r/*`,
      },
      {
        who: "authority",
        where: `s3://${facts.stateBucket.replace(/^wardensec-state-/, "wardensec-release-")}/door/*`,
      },
    ],
    dial: {},
    receive: [],
  }),
};
