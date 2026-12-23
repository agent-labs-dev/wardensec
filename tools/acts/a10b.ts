import { EDGE_DEFAULTED, EDGE_STACK } from "./defaulted.js";
import { type ActSpec, MINUTE } from "./spec.js";

export const A10b: ActSpec = {
  id: "A10b",
  title: "Protect the console load balancer",
  kind: "stack",
  purpose: "Enable deletion protection on the verified console load balancer and read the attribute back.",
  stack: {
    ...EDGE_STACK,
    fixed: { EdgeDeletionProtection: "on" },
    defaulted: Object.fromEntries(Object.entries(EDGE_DEFAULTED).filter(([name]) => name !== "EdgeDeletionProtection")),
    pricedBy: "A10",
  },
  actions: [
    ["s3", "PutObject"],
    ["signer", "DescribeSigningJob"],
    ["signer", "StartSigningJob"],
  ],
  needs: ["A10", "A02", "A01"],
  because: [
    "Only a successful edge create may be protected. A failed create must be able to roll back.",
    "A02 establishes the install ID that pins the load balancer.",
    "A01 verifies the release that supplies the load balancer template.",
  ],
  optional: false,
  verifiedBy: "R0e",
  typicalMs: MINUTE,
};
