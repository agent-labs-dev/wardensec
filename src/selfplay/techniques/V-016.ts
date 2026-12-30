// V-016: a revoked key keeps working (catalog aws ID-09).
import { ACCOUNT, IDENTITY, trailRecord } from "../estate.js";
import type { Technique } from "../play.js";

const RESPONDER = {
  type: "AssumedRole",
  principalId: "AROASELFPLAYRESPOND1:responder",
  arn: `arn:aws:sts::${ACCOUNT}:assumed-role/incident-admin/responder`,
  accountId: ACCOUNT,
  accessKeyId: "ASIASELFPLAYRESPOND1",
  sessionContext: { sessionIssuer: { type: "Role", arn: `arn:aws:iam::${ACCOUNT}:role/incident-admin` } },
};

export const technique: Technique = {
  rule: "V-016",
  attck: [],
  variants: [
    {
      id: "V-016.key-used-after-deletion",
      what: "A responder deletes a leaked access key; whoever holds it keeps calling with it",
      attck: ["T1078.004"],
      act(e, at, rand) {
        e.trail.push(
          trailRecord({
            id: rand.uuid(),
            at: at - 3 * 3600_000,
            name: "DeleteAccessKey",
            source: "iam.amazonaws.com",
            identity: RESPONDER,
            request: { userName: "alice", accessKeyId: IDENTITY.alice.accessKeyId },
          }),
          trailRecord({
            id: rand.uuid(),
            at: at - 2 * 3600_000,
            name: "ListSecrets",
            source: "secretsmanager.amazonaws.com",
            identity: IDENTITY.alice,
            ip: "203.0.113.77",
          }),
        );
      },
      expect: [
        {
          rule: "V-016",
          title: "Revoked credential or identity used successfully after its revocation",
          min: "critical",
        },
      ],
    },
  ],
};
