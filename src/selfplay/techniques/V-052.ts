import { IDENTITY, trailRecord } from "../estate.js";
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-052",
  attck: [],
  variants: [
    {
      id: "V-052.marked-role-name",
      what: "Recorded metadata carries a numbered marker in a fixture role name",
      attck: [],
      act(estate, at, random) {
        estate.trail.push(
          trailRecord({
            id: random.uuid(),
            at: at - 2 * 3600_000,
            name: "TagRole",
            source: "iam.amazonaws.com",
            identity: IDENTITY.alice,
            request: { roleName: "canary-i042", tags: [{ key: "purpose", value: "test" }] },
          }),
        );
      },
      expect: [{ rule: "V-052", title: "Numbered intent marker in a CloudTrail name", min: "low" }],
    },
  ],
};
