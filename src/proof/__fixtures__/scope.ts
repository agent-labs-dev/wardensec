import { type ArenaOrder, MAX_CLUSTERS, MAX_FOOTHOLDS } from "../arena.js";
import { PACK } from "../cluster/__fixtures__/pack.js";
import type { EscapeScope } from "../escapes.js";

// Fixture orders: a whole-organisation scope and a partial one (OU paths and the most excluded accounts an order may
// name). Accounts, ids and names are made up.

export const RUN = "r7k2m9q4";
export const ORG = "o-a1b2c3d4e5";
export const HUB = "111122223333";
export const MEMBER = "444455556666";
export const WINDOW = { start: "2026-11-02T09:00:00Z", end: "2026-11-02T15:00:00Z" };
export const INSIDE = "2026-11-02T12:00:00Z";

/** n 12-digit account ids, the hub first. */
export const accounts = (n: number): string[] =>
  Array.from({ length: n }, (_, i) => (i === 0 ? HUB : String(i).padStart(12, "0")));

export const WHOLE: EscapeScope = {
  run: RUN,
  orgId: ORG,
  orgPaths: [],
  excludedAccounts: [],
  regions: ["us-east-1", "eu-west-1"],
  account: HUB,
  accountPath: `${ORG}/r-ab12/ou-ab12-11111111/`,
  at: INSIDE,
  window: WINDOW,
};

/** Ten OU paths and eight excluded accounts: the largest scope an order can carry. */
export const PARTIAL: EscapeScope = {
  ...WHOLE,
  orgPaths: Array.from(
    { length: 10 },
    (_, i) => `${ORG}/r-ab12/ou-ab12-${String(11111111 + i * 1111111).slice(0, 8)}/`,
  ),
  // Left out of the scope, and none of them an account the fixture orders plant in.
  excludedAccounts: [..."2345678"].map((d) => d.repeat(12)).concat("210987654321"),
  accountPath: `${ORG}/r-ab12/ou-ab12-11111111/ou-ab12-99999999/`,
};

const managed = (account: string, n: number): string[] =>
  Array.from({ length: n }, (_, i) => `arn:aws:iam::${account}:policy/platform/team-access-${i + 1}`);

/** An order over n accounts: four footholds (seven distinct managed policies) and six flags over the first accounts. */
export function order(n: number, scope: EscapeScope = WHOLE): ArenaOrder {
  const acc = accounts(n);
  const at = (i: number): string => acc[i % acc.length] as string;
  return {
    ...scope,
    window: WINDOW,
    executorRoleArn: `arn:aws:iam::${HUB}:role/wardensec-proof/Proof-Executor`,
    bucket: "wardensec-proof-records-111122223333",
    bucketRegion: "us-east-1",
    footholds: [
      {
        n: 1,
        cls: "F2",
        account: at(0),
        source: `arn:aws:iam::${at(0)}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_PowerUser_0123456789abcdef`,
        managedPolicyArns: ["arn:aws:iam::aws:policy/PowerUserAccess", ...managed(at(0), 1)],
        inline: [
          {
            name: "extra",
            document: { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "s3:*", Resource: "*" }] },
          },
        ],
      },
      {
        n: 2,
        cls: "F2",
        account: at(1),
        source: `arn:aws:iam::${at(1)}:role/deploy-pipeline`,
        managedPolicyArns: managed(at(1), 2),
        inline: [],
      },
      {
        n: 3,
        cls: "F2",
        account: at(2),
        source: `arn:aws:iam::${at(2)}:role/data-engineer`,
        managedPolicyArns: ["arn:aws:iam::aws:policy/ReadOnlyAccess", ...managed(at(2), 1)],
        inline: [],
      },
      {
        n: 4,
        cls: "F4",
        account: at(0),
        source: `arn:aws:iam::${at(0)}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_PowerUser_0123456789abcdef`,
        managedPolicyArns: ["arn:aws:iam::aws:policy/PowerUserAccess"],
        inline: [],
      },
    ],
    flags: [
      { n: 1, kind: "role", account: at(0) },
      { n: 2, kind: "role", account: at(1) },
      { n: 1, kind: "bucket", account: at(0) },
      { n: 2, kind: "bucket", account: at(2) },
      { n: 1, kind: "secret", account: at(0) },
      { n: 2, kind: "secret", account: at(1) },
    ],
  };
}

/**
 * The order's maxima over n accounts: MAX_FOOTHOLDS account footholds and MAX_CLUSTERS cluster footholds, each with ten
 * managed policies (the most a role holds by default), so the size checks measure the real worst case.
 */
export function maxOrder(n: number, scope: EscapeScope = WHOLE): ArenaOrder {
  const acc = accounts(n);
  const at = (i: number): string => acc[i % acc.length] as string;
  const base = order(n, scope);
  const region = "us-east-1";
  return {
    ...base,
    regions: [...new Set([region, ...base.regions])],
    footholds: Array.from({ length: MAX_FOOTHOLDS }, (_, i) => ({
      n: i + 1,
      cls: i === MAX_FOOTHOLDS - 1 ? ("F4" as const) : ("F2" as const),
      account: at(i),
      source: `arn:aws:iam::${at(i)}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Team${i + 1}_0123456789abcdef`,
      managedPolicyArns: managed(at(i), 10).map((a) => `${a}-of-foothold-${i + 1}`),
      inline: [],
    })),
    clusters: Array.from({ length: MAX_CLUSTERS }, (_, k) => ({
      ...PACK,
      cluster: `prod-${k + 1}`,
      account: at(k),
      region,
      oidcIssuer: `oidc.eks.${region}.amazonaws.com/id/${String(k).padStart(32, "A")}`,
      executorRepositoryArn: `arn:aws:ecr:${region}:${at(k)}:repository/wardensec/executor`,
      foothold: {
        n: MAX_FOOTHOLDS + k + 1,
        source: `arn:aws:iam::${at(k)}:role/shop-web-irsa-${k + 1}`,
        managedPolicyArns: managed(at(k), 10).map((a) => `${a}-of-cluster-${k + 1}`),
        inline: [],
      },
    })),
  };
}
