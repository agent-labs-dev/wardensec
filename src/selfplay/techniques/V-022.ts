// V-022: the root user signed in (catalog aws ID-02, ID-03; CIS 1.7).
import { IDENTITY, trailRecord } from "../estate.js";
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-022",
  attck: [],
  variants: [
    {
      id: "V-022.root-console-no-mfa",
      what: "Someone signs in to the console as root without MFA",
      attck: ["T1078.004"],
      act(e, at, rand) {
        e.trail.push(
          trailRecord({
            id: rand.uuid(),
            at: at - 5 * 3600_000,
            name: "ConsoleLogin",
            source: "signin.amazonaws.com",
            identity: IDENTITY.root,
            ip: "203.0.113.12",
            agent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
            response: { ConsoleLogin: "Success" },
            extra: { additionalEventData: { MFAUsed: "No", LoginTo: "https://console.aws.amazon.com/console/home" } },
          }),
        );
      },
      expect: [{ rule: "V-022", title: "Root credentials used in the last 24 h", min: "critical" }],
    },
  ],
};
