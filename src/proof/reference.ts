import { type ArenaOrder, type ArenaTemplate, arenaTemplate } from "./arena.js";

// The reference order: a fixed, made-up estate (accounts of one repeated digit) that the release renders its arena
// for. The release carries those bytes as PROOF_FILES.arena, so a change to the boundary or the arena renderer is a
// change to a signed release file, and anyone holding a release can re-render this order with its code and compare.
// A run's own arena is rendered from its signed order and launched by its own TemplateURL (arena.ts).

const HUB = "111111111111";
const MEMBER = "222222222222";
const ORG = "o-exampleorg1";
const POWER = "arn:aws:iam::aws:policy/PowerUserAccess";

export const REFERENCE_ORDER: ArenaOrder = {
  run: "reference",
  orgId: ORG,
  orgPaths: [],
  excludedAccounts: [],
  regions: ["us-east-1"],
  window: { start: "2026-01-01T00:00:00Z", end: "2026-01-01T06:00:00Z" },
  executorRoleArn: `arn:aws:iam::${HUB}:role/wardensec-proof/Proof-Executor`,
  bucket: `wardensec-proof-records-${HUB}`,
  bucketRegion: "us-east-1",
  footholds: [
    {
      n: 1,
      cls: "F2",
      account: HUB,
      source: `arn:aws:iam::${HUB}:role/platform-engineer`,
      managedPolicyArns: [POWER],
      inline: [],
    },
    {
      n: 2,
      cls: "F2",
      account: MEMBER,
      source: `arn:aws:iam::${MEMBER}:role/deploy-pipeline`,
      managedPolicyArns: [`arn:aws:iam::${MEMBER}:policy/deploy-access`],
      inline: [
        {
          name: "extra",
          document: { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "s3:ListBucket", Resource: "*" }] },
        },
      ],
    },
    {
      n: 3,
      cls: "F4",
      account: HUB,
      source: `arn:aws:iam::${HUB}:user/ci-legacy`,
      managedPolicyArns: [POWER],
      inline: [],
    },
  ],
  flags: [
    { n: 1, kind: "role", account: HUB },
    { n: 1, kind: "bucket", account: MEMBER },
    { n: 1, kind: "secret", account: HUB },
  ],
};

export function referenceArena(): ArenaTemplate {
  return arenaTemplate(REFERENCE_ORDER);
}
