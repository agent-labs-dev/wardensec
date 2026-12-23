// sts:GetSessionToken is the MFA step itself (benign mechanic sts-get-session-token): CloudTrail records a write with
// no factor on it yet.
import { IDENTITY, trailRecord } from "../estate.js";
import type { BenignGenerator } from "../play.js";

export const generator: BenignGenerator = {
  id: "session-token",
  mechanics: ["sts-get-session-token"],
  variants: [
    {
      id: "session-token.mfa-step",
      what: "An operator exchanges a key and an MFA code for a session token, then reads with the session",
      act(e, at, rand) {
        const when = at - 2 * 3600_000;
        e.trail.push(
          trailRecord({
            id: rand.uuid(),
            at: when,
            name: "GetSessionToken",
            source: "sts.amazonaws.com",
            identity: IDENTITY.alice,
            request: { durationSeconds: 3600, serialNumber: "arn:aws:iam::123456789012:mfa/alice" },
          }),
          trailRecord({
            id: rand.uuid(),
            at: when + 60_000,
            name: "DescribeInstances",
            source: "ec2.amazonaws.com",
            identity: {
              ...IDENTITY.alice,
              accessKeyId: "ASIASELFPLAYALICES01",
              sessionContext: { attributes: { mfaAuthenticated: "true" } },
            },
            extra: { readOnly: true },
          }),
        );
      },
    },
  ],
};
