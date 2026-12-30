// V-045: a decoy touched.
import { IDENTITY, trailRecord } from "../estate.js";
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-045",
  attck: ["T1552", "T1078.004"],
  variants: [
    {
      id: "V-045.decoy-key-used",
      what: "Someone who found the decoy access key checks who it belongs to",
      attck: ["T1078.004"],
      act(e, at, rand) {
        e.trail.push(
          trailRecord({
            id: rand.uuid(),
            at: at - 2 * 3600_000,
            name: "GetCallerIdentity",
            source: "sts.amazonaws.com",
            identity: IDENTITY.ember_holder,
            ip: "203.0.113.45",
            extra: { readOnly: true },
          }),
        );
      },
      expect: [{ rule: "V-045", title: "Decoy access key used", min: "critical" }],
    },
    {
      id: "V-045.decoy-secret-read",
      what: "A console user reads the decoy secret's value by its name",
      attck: ["T1552"],
      act(e, at, rand) {
        e.trail.push(
          trailRecord({
            id: rand.uuid(),
            at: at - 2 * 3600_000,
            name: "GetSecretValue",
            source: "secretsmanager.amazonaws.com",
            identity: IDENTITY.alice,
            request: { secretId: "legacy/root-db" },
            extra: { readOnly: true },
          }),
        );
      },
      expect: [{ rule: "V-045", title: "Decoy secret read", min: "critical" }],
    },
  ],
};
