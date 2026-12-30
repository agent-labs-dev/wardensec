// V-002: blind the trail (attck T1562.008; catalog aws LG-01..LG-07).
import { IDENTITY, TRAIL_ARN, trailRecord } from "../estate.js";
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-002",
  attck: [],
  variants: [
    {
      id: "V-002.stop-logging",
      what: "A console user stops the organization trail",
      attck: ["T1562.008"],
      act(e, at, rand) {
        e.trail.push(
          trailRecord({
            id: rand.uuid(),
            at: at - 2 * 3600_000,
            name: "StopLogging",
            source: "cloudtrail.amazonaws.com",
            identity: IDENTITY.alice,
            request: { name: TRAIL_ARN },
            extra: { resources: [{ type: "AWS::CloudTrail::Trail", ARN: TRAIL_ARN }] },
          }),
        );
        for (const t of e.trails) t.status = { ...t.status, IsLogging: false };
      },
      expect: [{ rule: "V-002", title: "CloudTrail logging stopped or trail deleted", min: "critical" }],
    },
  ],
};
