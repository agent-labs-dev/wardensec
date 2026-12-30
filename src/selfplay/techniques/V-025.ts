// V-025: silence the watcher by taking away its read (attck T1562.001; the product's own H4).
import { ACCOUNT } from "../estate.js";
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-025",
  attck: [],
  variants: [
    {
      id: "V-025.iam-read-denied",
      what: "The identity read is denied to the scanner, so the inventory goes dark",
      attck: ["T1562.001"],
      act(e) {
        e.scopes.push({
          collector: "iam",
          account: ACCOUNT,
          scope: "global",
          outcome: "failed",
          reason: "AccessDenied",
        });
      },
      expect: [{ rule: "V-025", title: "Coverage gap: collector receipt not OK", min: "high", self: true }],
    },
  ],
};
