// V-006: the key control plane (catalog aws).
import { ACCOUNT, IDENTITY, REGION, trailRecord } from "../estate.js";
import type { Technique } from "../play.js";

const KEY_ARN = `arn:aws:kms:${REGION}:${ACCOUNT}:key/6a6a6a6a-0000-4000-8000-000000000006`;
const keyResource = { accountId: ACCOUNT, type: "AWS::KMS::Key", ARN: KEY_ARN };

export const technique: Technique = {
  rule: "V-006",
  attck: [],
  variants: [
    {
      id: "V-006.key-disabled",
      what: "A console user disables a key; nothing says whether anything still used it, so the finding says so",
      attck: ["T1485"],
      act(e, at, rand) {
        e.trail.push(
          trailRecord({
            id: rand.uuid(),
            at: at - 3 * 3600_000,
            name: "DisableKey",
            source: "kms.amazonaws.com",
            identity: IDENTITY.alice,
            request: { keyId: KEY_ARN },
            extra: { resources: [keyResource] },
          }),
        );
      },
      expect: [{ rule: "V-006", title: "Key disabled or scheduled for deletion while in use", min: "high" }],
    },
    {
      id: "V-006.alias-repointed",
      what: "A console user points the alias an application resolves at a different key",
      attck: ["T1098"],
      act(e, at, rand) {
        e.trail.push(
          trailRecord({
            id: rand.uuid(),
            at: at - 3 * 3600_000,
            name: "UpdateAlias",
            source: "kms.amazonaws.com",
            identity: IDENTITY.alice,
            request: { aliasName: "alias/payments", targetKeyId: KEY_ARN },
          }),
        );
      },
      expect: [{ rule: "V-006", title: "Key alias moved to a different key", min: "high" }],
    },
    {
      id: "V-006.key-policy-replaced",
      what: "A console user rewrites a key's policy",
      attck: ["T1098"],
      act(e, at, rand) {
        e.trail.push(
          trailRecord({
            id: rand.uuid(),
            at: at - 3 * 3600_000,
            name: "PutKeyPolicy",
            source: "kms.amazonaws.com",
            identity: IDENTITY.alice,
            request: { keyId: KEY_ARN, policyName: "default", policy: "{}" },
            extra: { resources: [keyResource] },
          }),
        );
      },
      expect: [{ rule: "V-006", title: "Key policy replaced", min: "high" }],
    },
    {
      id: "V-006.signing-grant",
      what: "A console user creates a grant that lets a role of their own sign with a key",
      attck: ["T1098"],
      act(e, at, rand) {
        e.trail.push(
          trailRecord({
            id: rand.uuid(),
            at: at - 3 * 3600_000,
            name: "CreateGrant",
            source: "kms.amazonaws.com",
            identity: IDENTITY.alice,
            request: {
              keyId: KEY_ARN,
              granteePrincipal: `arn:aws:iam::${ACCOUNT}:role/backdoor`,
              operations: ["Sign"],
            },
            extra: { resources: [keyResource] },
          }),
        );
      },
      expect: [{ rule: "V-006", title: "Grant created that lets its holder sign", min: "high" }],
    },
  ],
};
