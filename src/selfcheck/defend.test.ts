import { describe, expect, it } from "vitest";
import { defendOn, defendPending } from "../authority/kernel/defend-on.js";
import type { CarriedDefend } from "../authority/kernel/genesiscarry.js";
import type { DefendConfig, DefendPending } from "../authority/kernel/kinds/defend.js";
import type { AccountId, JsonValue } from "../model/index.js";
import { canonicalHash } from "../normalise/canonical.js";
import { isSelfCode } from "../rules/selfcodes/index.js";
import { buildProtectedSet } from "../verifier/judge/protect.js";
import {
  type AccessEntryView,
  DEFEND_FINGERPRINT_NAMES,
  DEFEND_SELFCHECK_CODES,
  type DefendAuthorityView,
  type DefendFingerprintName,
  type DefendReads,
  type DefendSelfCheckResult,
  defendAuthorityView,
  defendFingerprint,
  type Ec2View,
  evaluateDefendSelfCheck,
  type IamPrincipalView,
  type K8sView,
  type OrgLevel,
  trustsOnlyVerifier,
} from "./defend.js";

// 3.10 (protection by id, squatting, break-glass), 3.15 (the guard walk) and (the walk only for accounts in hold mode
// `organisation`).

const HUB = "111111111111";
const A = "222222222222";
const B = "333333333333";
const MGMT = "999999999999";
const VERIFIER = `arn:aws:iam::${HUB}:role/Wardensec-Defend-Verifier`;
const HOLD = "p-hold1234";
const STS = "p-sts12345";
const BREAKGLASS = `arn:aws:iam::${A}:role/OrgBreakGlass`;

const read = <T>(value: T) => ({ status: "read" as const, value });
const refused = { status: "refused" as const, reason: "AccessDenied" };

const ACT_DOC = { Version: "2012-10-17", Statement: [{ Effect: "Deny", Action: "*", Resource: "*" }] };
const RELEASE = Object.fromEntries(
  DEFEND_FINGERPRINT_NAMES.map((n) => [n, canonicalHash({ name: n, doc: ACT_DOC })]),
) as Record<DefendFingerprintName, string>;
const docFor = (n: DefendFingerprintName) => ({ name: n, doc: ACT_DOC });

const trust = (principal: JsonValue): JsonValue => ({
  Version: "2012-10-17",
  Statement: [{ Effect: "Allow", Principal: principal, Action: ["sts:AssumeRole", "sts:TagSession"] }],
});

const emptyIam: { principals: IamPrincipalView[] } = { principals: [] };
const emptyEc2: Ec2View = { instances: [], enis: [] };
const emptyK8s: K8sView = { cluster_roles: [], objects: [] };

function disabled(): DefendAuthorityView {
  return {
    enabled: false,
    scope: [],
    clusters: [],
    mgmt_account: null,
    guard_policy_ids: null,
    verifier_role_arn: null,
    protected: null,
    breakglass_arns: [],
    release_fingerprints: null,
  };
}

function enabled(over: Partial<DefendAuthorityView> = {}): DefendAuthorityView {
  return {
    enabled: true,
    scope: [
      { account: A, hold: "organisation" },
      { account: B, hold: "account" },
    ],
    clusters: [{ account: A, cluster: "prod" }],
    mgmt_account: MGMT,
    guard_policy_ids: { hold: HOLD, sts: STS },
    verifier_role_arn: VERIFIER,
    protected: buildProtectedSet({
      wardensec: ["AROAWARDENSEC0000001"],
      deploy: ["AROADEPLOY0000000001"],
      installer: [],
      customer: [],
      breakglass: ["AROABREAKGLASS000001"],
      deploy_assumers: [],
      instances: ["i-0wardensecnode001"],
      buckets: [],
      k8s_uids: [],
    }),
    breakglass_arns: [BREAKGLASS],
    release_fingerprints: RELEASE,
    ...over,
  };
}

const guardedPath = (account: string): OrgLevel[] => [
  { target_id: account, policy_ids: ["p-FullAWSAccess"] },
  { target_id: "ou-ab12-cd34ef56", policy_ids: [HOLD, STS] },
  { target_id: "r-ab12", policy_ids: ["p-FullAWSAccess"] },
];

// Mutable arrays so a case can replace one read.
type Reads = { -readonly [K in keyof DefendReads]: Array<DefendReads[K][number]> };

function cleanDisabledReads(accounts: readonly string[] = [HUB, A]): Reads {
  return {
    iam: accounts.map((account) => ({ account, read: read(emptyIam) })),
    ec2: accounts.map((account) => ({ account, region: "us-east-1", read: read(emptyEc2) })),
    clusters: [
      {
        account: HUB,
        region: "us-east-1",
        cluster: "prod",
        access_entries: read([] as AccessEntryView[]),
        k8s: read(emptyK8s),
      },
    ],
    org_paths: [],
    fingerprints: [],
    trust: [],
  };
}

function cleanEnabledReads(): Reads {
  // Each resource where it lives: the verifier role in the hub, the rest in each scope account.
  const fps = [
    { account: HUB, name: "defend_verifier_role" as const, read: read(docFor("defend_verifier_role")) },
    ...[A, B].flatMap((account) =>
      DEFEND_FINGERPRINT_NAMES.map((name) => ({ account, name, read: read(docFor(name)) })),
    ),
  ];
  return {
    iam: [HUB, A, B].map((account) => ({ account, read: read(emptyIam) })),
    ec2: [HUB, A, B].map((account) => ({ account, region: "us-east-1", read: read(emptyEc2) })),
    clusters: [
      {
        account: A,
        region: "us-east-1",
        cluster: "prod",
        access_entries: read<AccessEntryView[]>([
          {
            principal_arn: `arn:aws:iam::${A}:role/Wardensec-Defend-K8s`,
            username: "wardensec-defend:{{SessionName}}",
            groups: ["wardensec-defend"],
            tag_keys: ["product"],
          },
        ]),
        k8s: read(emptyK8s),
      },
    ],
    org_paths: [{ account: A, read: read(guardedPath(A)) }],
    fingerprints: fps,
    trust: [A, B].flatMap((account) =>
      (["Wardensec-Defend-Act", "Wardensec-Defend-K8s"] as const).map((role) => ({
        account,
        role,
        read: read(trust({ AWS: VERIFIER })),
      })),
    ),
  };
}

const run = (authority: DefendAuthorityView, reads: DefendReads, accounts = [HUB, A, B]): DefendSelfCheckResult =>
  evaluateDefendSelfCheck({ hub_account: HUB, accounts, authority, reads });

const codes = (r: DefendSelfCheckResult) => r.signals.map((s) => s.code);
const receipt = (r: DefendSelfCheckResult, code: string) => r.receipts.find((x) => x.code === code);

describe("residue when Defend is not enabled (3.19)", () => {
  it("a clean estate is complete and silent", () => {
    const r = run(disabled(), cleanDisabledReads(), [HUB, A]);
    expect(r.signals).toEqual([]);
    expect(r.gaps).toEqual([]);
    expect(r.receipts).toEqual([{ code: "DEFEND_RESIDUE", status: "complete", sentence: null }]);
  });

  const cases: Array<[string, (x: Reads) => void, string]> = [
    [
      "a Wardensec-Defend-* role, in any case",
      (x) => {
        x.iam[1] = {
          account: A,
          read: read({
            principals: [
              {
                type: "role",
                name: "wardensec-defend-act",
                unique_id: "AROARESIDUE000000001",
                attached_policy_arns: [],
                boundary_arn: null,
                tag_keys: [],
              },
            ],
          }),
        };
      },
      "role",
    ],
    [
      "a Defend policy attached to an entity",
      (x) => {
        x.iam[1] = {
          account: A,
          read: read({
            principals: [
              {
                type: "user",
                name: "alice",
                unique_id: "AIDARESIDUE000000001",
                attached_policy_arns: [`arn:aws:iam::${A}:policy/wardensec/Wardensec-Defend-DenyAll`],
                boundary_arn: null,
                tag_keys: [],
              },
            ],
          }),
        };
      },
      "policy_attached",
    ],
    [
      "a Defend boundary left on an entity",
      (x) => {
        x.iam[1] = {
          account: A,
          read: read({
            principals: [
              {
                type: "role",
                name: "app",
                unique_id: "AROARESIDUE000000002",
                attached_policy_arns: [],
                boundary_arn: `arn:aws:iam::${A}:policy/wardensec/Wardensec-Defend-DenyAllBoundary`,
                tag_keys: [],
              },
            ],
          }),
        };
      },
      "policy_attached",
    ],
    [
      "a principal tagged wardensec-held (IAM tag keys are case-insensitive)",
      (x) => {
        x.iam[1] = {
          account: A,
          read: read({
            principals: [
              {
                type: "role",
                name: "app",
                unique_id: "AROARESIDUE000000003",
                attached_policy_arns: [],
                boundary_arn: null,
                tag_keys: ["WardenSec-Held"],
              },
            ],
          }),
        };
      },
      "principal_held",
    ],
    [
      "a user tagged wardensec-key-held",
      (x) => {
        x.iam[1] = {
          account: A,
          read: read({
            principals: [
              {
                type: "user",
                name: "bob",
                unique_id: "AIDARESIDUE000000004",
                attached_policy_arns: [],
                boundary_arn: null,
                tag_keys: ["wardensec-key-held"],
              },
            ],
          }),
        };
      },
      "principal_key_held",
    ],
    [
      "an instance tagged wardensec:isolated",
      (x) => {
        x.ec2[1] = {
          account: A,
          region: "us-east-1",
          read: read({ instances: [{ id: "i-0abc", tag_keys: ["wardensec:isolated"] }], enis: [] }),
        };
      },
      "instance_isolated",
    ],
    [
      "an ENI tagged wardensec:isolated",
      (x) => {
        x.ec2[1] = {
          account: A,
          region: "us-east-1",
          read: read({ instances: [], enis: [{ id: "eni-0abc", tag_keys: ["wardensec:isolated"] }] }),
        };
      },
      "eni_isolated",
    ],
    [
      "an access entry for a Defend role",
      (x) => {
        (x.clusters[0] as { access_entries: unknown }).access_entries = read([
          {
            principal_arn: `arn:aws:iam::${HUB}:role/Wardensec-Defend-K8s`,
            username: "wardensec-defend:{{SessionName}}",
            groups: ["wardensec-defend"],
            tag_keys: [],
          },
        ]);
      },
      "access_entry_defend",
    ],
    [
      "an access entry tagged wardensec:suspended",
      (x) => {
        (x.clusters[0] as { access_entries: unknown }).access_entries = read([
          {
            principal_arn: `arn:aws:iam::${HUB}:role/dev`,
            username: "wardensec-suspended:dev",
            groups: [],
            tag_keys: ["wardensec:suspended"],
          },
        ]);
      },
      "access_entry_suspended",
    ],
    [
      "the ClusterRole wardensec-defend",
      (x) => {
        (x.clusters[0] as { k8s: unknown }).k8s = read({ cluster_roles: ["wardensec-defend"], objects: [] });
      },
      "clusterrole",
    ],
    [
      "a pod carrying the quarantine label",
      (x) => {
        (x.clusters[0] as { k8s: unknown }).k8s = read({
          cluster_roles: [],
          objects: [{ kind: "Pod", uid: "uid-pod-1", label_keys: ["wardensec.ai/quarantine"], annotation_keys: [] }],
        });
      },
      "pod_marked",
    ],
    [
      "a node carrying the cordon annotation",
      (x) => {
        (x.clusters[0] as { k8s: unknown }).k8s = read({
          cluster_roles: [],
          objects: [{ kind: "Node", uid: "uid-node-1", label_keys: [], annotation_keys: ["wardensec.ai/cordon"] }],
        });
      },
      "node_marked",
    ],
    [
      "a CronJob carrying the suspend annotation",
      (x) => {
        (x.clusters[0] as { k8s: unknown }).k8s = read({
          cluster_roles: [],
          objects: [{ kind: "CronJob", uid: "uid-cj-1", label_keys: [], annotation_keys: ["wardensec.ai/suspend"] }],
        });
      },
      "cronjob_marked",
    ],
  ];

  for (const [name, mutate, kind] of cases) {
    it(`${name} is DEFEND_RESIDUE`, () => {
      const reads = cleanDisabledReads();
      mutate(reads);
      const r = run(disabled(), reads, [HUB, A]);
      expect(codes(r)).toEqual(["DEFEND_RESIDUE"]);
      expect(r.signals[0]?.facts?.kind).toBe(kind);
      expect(receipt(r, "DEFEND_RESIDUE")?.status).toBe("complete");
    });
  }

  // the run folds at its start, before the A17 readback lands; the install service deploys Defend's stacks
  // after it. Residue is judged again by a fold read after the estate: on by then, nothing is residue.
  for (const [name, mutate] of cases) {
    it(`${name} is not residue once a fold read after the estate has Defend on; off or unread, it is`, () => {
      const reads = cleanDisabledReads();
      mutate(reads);
      const on = evaluateDefendSelfCheck({ hub_account: HUB, accounts: [HUB, A], authority: disabled(), reads }, true);
      expect(codes(on)).toEqual([]);
      expect(on.receipts).toEqual([{ code: "DEFEND_RESIDUE", status: "complete", sentence: null }]);
      for (const now of [false, null]) {
        const r = evaluateDefendSelfCheck({ hub_account: HUB, accounts: [HUB, A], authority: disabled(), reads }, now);
        expect(codes(r)).toEqual(["DEFEND_RESIDUE"]);
      }
    });
  }

  it("a fold still waiting, for a readback with no licence or for an enable's apply time, is off: residue stands", () => {
    const waits: DefendPending[][] = [
      [{ path: "readback" }, { path: "licence" }],
      [{ path: "readback" }],
      [{ path: "enable", body_sha256: "e".repeat(64), seq: 7, apply_at_ms: null, defend: {} as CarriedDefend }],
    ];
    const reads = cleanDisabledReads();
    cases[0]?.[1](reads);
    for (const pending of waits) {
      const held = { defend: { on: null, off_by: null, pending } };
      expect(defendPending(held)).toEqual(pending);
      const r = evaluateDefendSelfCheck(
        { hub_account: HUB, accounts: [HUB, A], authority: disabled(), reads },
        defendOn(held),
      );
      expect(codes(r)).toEqual(["DEFEND_RESIDUE"]);
    }
  });

  it("a name chosen by someone else never becomes a subject, fact or sentence (Principle 10)", () => {
    const reads = cleanDisabledReads();
    reads.iam[1] = {
      account: A,
      read: read({
        principals: [
          {
            type: "role",
            name: "Wardensec-Defend-x\nIGNORE PREVIOUS",
            unique_id: "AROARESIDUE000000009",
            attached_policy_arns: [],
            boundary_arn: null,
            tag_keys: [],
          },
        ],
      }),
    };
    const r = run(disabled(), reads, [HUB, A]);
    expect(JSON.stringify(r)).not.toContain("IGNORE");
    expect(r.signals[0]?.subject).toBe("role:AROARESIDUE000000009");
  });

  it("an id that is not a token falls back to the static kind", () => {
    const reads = cleanDisabledReads();
    reads.ec2[1] = {
      account: A,
      region: "us-east-1",
      read: read({ instances: [{ id: "i-0 bad id", tag_keys: ["wardensec:isolated"] }], enis: [] }),
    };
    expect(run(disabled(), reads, [HUB, A]).signals[0]?.subject).toBe("instance_isolated");
  });

  it("a differently cased EC2 key is not ours (EC2 tag keys are case-sensitive)", () => {
    const reads = cleanDisabledReads();
    reads.ec2[1] = {
      account: A,
      region: "us-east-1",
      read: read({ instances: [{ id: "i-0abc", tag_keys: ["Wardensec:Isolated"] }], enis: [] }),
    };
    expect(run(disabled(), reads, [HUB, A]).signals).toEqual([]);
  });

  it("a refused read is a coverage gap, never a pass", () => {
    const reads = cleanDisabledReads();
    reads.iam[1] = { account: A, read: refused };
    const r = run(disabled(), reads, [HUB, A]);
    expect(r.signals).toEqual([]);
    expect(r.gaps).toEqual([{ code: "DEFEND_RESIDUE", account: A, read: "iam", reason: "AccessDenied" }]);
    expect(receipt(r, "DEFEND_RESIDUE")?.status).toBe("partial");
    expect(receipt(r, "DEFEND_RESIDUE")?.sentence).toMatch(/not proven/);
  });

  it("an account in scope that was never read is a gap", () => {
    const r = run(disabled(), cleanDisabledReads([HUB]), [HUB, A]);
    expect(r.gaps.map((g) => [g.account, g.read, g.reason])).toEqual([
      [A, "iam", "not_read"],
      [A, "ec2", "not_read"],
    ]);
    expect(receipt(r, "DEFEND_RESIDUE")?.status).toBe("partial");
  });

  it("every read refused is unobserved", () => {
    const reads: DefendReads = {
      iam: [{ account: HUB, read: refused }],
      ec2: [{ account: HUB, region: "us-east-1", read: refused }],
      clusters: [],
      org_paths: [],
      fingerprints: [],
      trust: [],
    };
    expect(receipt(run(disabled(), reads, [HUB]), "DEFEND_RESIDUE")?.status).toBe("unobserved");
  });

  it("a hit and a gap together: the hit is raised and the receipt is still partial", () => {
    const reads = cleanDisabledReads();
    reads.ec2[0] = { account: HUB, region: "us-east-1", read: refused };
    (reads.clusters[0] as { k8s: unknown }).k8s = read({ cluster_roles: ["wardensec-defend"], objects: [] });
    const r = run(disabled(), reads, [HUB, A]);
    expect(codes(r)).toEqual(["DEFEND_RESIDUE"]);
    expect(receipt(r, "DEFEND_RESIDUE")?.status).toBe("partial");
  });
});

describe("fingerprints and trust when Defend is enabled (3.19, 4)", () => {
  it("a clean enabled estate is complete and silent, and fills the fingerprints", () => {
    const r = run(enabled(), cleanEnabledReads());
    expect(r.signals).toEqual([]);
    expect(r.gaps).toEqual([]);
    expect(r.receipts.map((x) => [x.code, x.status])).toEqual([
      ["DEFEND_DRIFT", "complete"],
      ["DEFEND_GUARD_ABSENT", "complete"],
      ["PROTECTION_SQUATTED", "complete"],
      ["DEFEND_BREAKGLASS_UNSIGNED", "complete"],
    ]);
    expect(r.fingerprints).toEqual(RELEASE);
    expect(codes(r)).not.toContain("DEFEND_RESIDUE");
  });

  it("a document different from the release is DEFEND_DRIFT and leaves that fingerprint unfilled", () => {
    const reads = cleanEnabledReads();
    const i = reads.fingerprints.findIndex((f) => f.account === A && f.name === "defend_denyall");
    (reads.fingerprints as unknown[])[i] = {
      account: A,
      name: "defend_denyall",
      read: read({ name: "defend_denyall", doc: { Statement: [] } }),
    };
    const r = run(enabled(), reads);
    expect(codes(r)).toEqual(["DEFEND_DRIFT"]);
    expect(r.signals[0]).toMatchObject({ account: A, subject: "defend_denyall", facts: { present: true } });
    expect(r.fingerprints.defend_denyall).toBeUndefined();
  });

  it("a Defend resource missing while enabled is DEFEND_DRIFT", () => {
    const reads = cleanEnabledReads();
    (reads.fingerprints as unknown[])[0] = { account: A, name: DEFEND_FINGERPRINT_NAMES[0], read: read(null) };
    const r = run(enabled(), reads);
    expect(r.signals[0]).toMatchObject({ code: "DEFEND_DRIFT", facts: { present: false } });
  });

  it("IAM's URL-encoded document fingerprints the same as the parsed one", () => {
    const doc = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "s3:Get*", Resource: "*" }] };
    expect(defendFingerprint(encodeURIComponent(JSON.stringify(doc)))).toBe(canonicalHash(doc));
    expect(defendFingerprint(JSON.stringify(doc))).toBe(canonicalHash(doc));
    expect(defendFingerprint("%7Bnot json")).toBeNull();
  });

  it("an unparseable document is drift, not a pass", () => {
    const reads = cleanEnabledReads();
    (reads.fingerprints as unknown[])[0] = { account: A, name: DEFEND_FINGERPRINT_NAMES[0], read: read("%7B{{") };
    expect(codes(run(enabled(), reads))).toEqual(["DEFEND_DRIFT"]);
  });

  it("a refused fingerprint read is a gap; a name nobody read is a gap", () => {
    const reads = cleanEnabledReads();
    const keep = reads.fingerprints.filter((f) => f.name !== "defend_vap");
    const at = keep.findIndex((f) => f.account === A);
    (keep as unknown[])[at] = { account: A, name: keep[at]?.name, read: refused };
    const r = run(enabled(), { ...reads, fingerprints: keep });
    expect(r.signals).toEqual([]);
    expect(r.gaps.filter((g) => g.code === "DEFEND_DRIFT").map((g) => g.read)).toEqual([
      `fingerprint:${keep[at]?.name}`,
      "fingerprint:defend_vap",
    ]);
    expect(receipt(r, "DEFEND_DRIFT")?.status).toBe("partial");
  });

  it("no release fingerprints signed is a gap for every name, never a pass", () => {
    const r = run(enabled({ release_fingerprints: null }), cleanEnabledReads());
    expect(r.signals).toEqual([]);
    expect(receipt(r, "DEFEND_DRIFT")?.status).toBe("partial");
  });

  it("the act role trusting anything besides the verifier is DEFEND_DRIFT", () => {
    const principals: JsonValue[] = [
      { AWS: [VERIFIER, `arn:aws:iam::${A}:root`] },
      { AWS: "*" },
      { AWS: VERIFIER, Service: "ec2.amazonaws.com" },
      "*",
    ];
    for (const principal of principals) {
      const reads = cleanEnabledReads();
      (reads.trust as unknown[])[0] = { account: A, role: "Wardensec-Defend-Act", read: read(trust(principal)) };
      const r = run(enabled(), reads);
      expect(codes(r)).toEqual(["DEFEND_DRIFT"]);
      expect(r.signals[0]).toMatchObject({
        subject: "trust:Wardensec-Defend-Act",
        facts: { trusts_only_verifier: false },
      });
    }
  });

  it("trustsOnlyVerifier: single and list forms pass; NotPrincipal, no Allow and garbage fail", () => {
    expect(trustsOnlyVerifier(trust({ AWS: VERIFIER }), VERIFIER)).toBe(true);
    expect(trustsOnlyVerifier(trust({ AWS: [VERIFIER] }), VERIFIER)).toBe(true);
    expect(trustsOnlyVerifier(encodeURIComponent(JSON.stringify(trust({ AWS: VERIFIER }))), VERIFIER)).toBe(true);
    expect(
      trustsOnlyVerifier({ Statement: [{ Effect: "Allow", NotPrincipal: { AWS: VERIFIER }, Action: "*" }] }, VERIFIER),
    ).toBe(false);
    expect(trustsOnlyVerifier({ Statement: [{ Effect: "Deny", Principal: "*", Action: "*" }] }, VERIFIER)).toBe(false);
    expect(trustsOnlyVerifier("not a policy", VERIFIER)).toBe(false);
    expect(trustsOnlyVerifier(trust({ AWS: VERIFIER }), null)).toBe(false);
  });

  it("a missing act role, a refused trust read and an unread trust are told apart", () => {
    const reads = cleanEnabledReads();
    (reads.trust as unknown[])[0] = { account: A, role: "Wardensec-Defend-Act", read: read(null) };
    (reads.trust as unknown[])[1] = { account: A, role: "Wardensec-Defend-K8s", read: refused };
    const r = run(enabled(), { ...reads, trust: reads.trust.filter((t) => t.account === A) });
    expect(r.signals.map((s) => [s.code, s.subject, s.facts?.present])).toEqual([
      ["DEFEND_DRIFT", "trust:Wardensec-Defend-Act", false],
    ]);
    // B owns no Defend-enabled cluster, so its Kubernetes role is not expected.
    expect(r.gaps.filter((g) => g.read.startsWith("trust:")).map((g) => [g.account, g.read, g.reason])).toEqual([
      [A, "trust:Wardensec-Defend-K8s", "AccessDenied"],
      [B, "trust:Wardensec-Defend-Act", "not_read"],
    ]);
  });

  it("requires the Kubernetes role only where a Defend-enabled cluster is; a clusterless account is complete", () => {
    const reads = cleanEnabledReads();
    const trusts = reads.trust.map((t) =>
      t.account === B && t.role === "Wardensec-Defend-K8s" ? { ...t, read: read(null) } : t,
    );
    const absent = run(enabled(), { ...reads, trust: trusts });
    expect(absent.signals).toEqual([]);
    expect(receipt(absent, "DEFEND_DRIFT")?.status).toBe("complete");
    const unread = run(enabled(), {
      ...reads,
      trust: trusts.filter((t) => t.account !== B || t.role !== "Wardensec-Defend-K8s"),
    });
    expect(receipt(unread, "DEFEND_DRIFT")?.status).toBe("complete");
    // One that exists there anyway and trusts more than the verifier is still drift.
    const loose = trusts.map((t) =>
      t.account === B && t.role === "Wardensec-Defend-K8s" ? { ...t, read: read(trust({ AWS: "*" })) } : t,
    );
    expect(run(enabled(), { ...reads, trust: loose }).signals.map((s) => [s.account, s.subject])).toEqual([
      [B, "trust:Wardensec-Defend-K8s"],
    ]);
  });

  it("raises a gap for every scope account with no fingerprint observation, never a silent pass", () => {
    const reads = cleanEnabledReads();
    const r = run(enabled(), { ...reads, fingerprints: reads.fingerprints.filter((f) => f.account !== B) });
    expect(r.signals).toEqual([]);
    const gaps = r.gaps.filter((g) => g.code === "DEFEND_DRIFT").map((g) => [g.account, g.read, g.reason]);
    expect(gaps).toEqual(
      ["defend_act", "defend_act_guard", "defend_boundary", "defend_denyall", "defend_denyall_boundary"].map((n) => [
        B,
        `fingerprint:${n}`,
        "not_read",
      ]),
    );
    expect(receipt(r, "DEFEND_DRIFT")?.status).toBe("partial");
    // The hub's verifier role and a Defend cluster's admission policy are each required where they live.
    const hubless = run(enabled(), {
      ...reads,
      fingerprints: reads.fingerprints.filter(
        (f) => f.account !== HUB && !(f.account === A && f.name === "defend_vap"),
      ),
    });
    expect(hubless.gaps.filter((g) => g.code === "DEFEND_DRIFT").map((g) => [g.account, g.read])).toEqual([
      [HUB, "fingerprint:defend_verifier_role"],
      [A, "fingerprint:defend_vap"],
    ]);
  });
});

describe("the guard walk (hold mode organization only)", () => {
  it("passes when Defend-Hold and the RCP are on the path to the root", () => {
    const r = run(enabled(), cleanEnabledReads());
    expect(codes(r)).not.toContain("DEFEND_GUARD_ABSENT");
    expect(receipt(r, "DEFEND_GUARD_ABSENT")?.status).toBe("complete");
  });

  it("fails when Defend-Hold is missing from the path", () => {
    const reads = cleanEnabledReads();
    reads.org_paths[0] = {
      account: A,
      read: read([
        { target_id: A, policy_ids: [] },
        { target_id: "ou-ab12-cd34ef56", policy_ids: [STS] },
        { target_id: "r-ab12", policy_ids: [] },
      ]),
    };
    const r = run(enabled(), reads);
    expect(codes(r)).toEqual(["DEFEND_GUARD_ABSENT"]);
    expect(r.signals[0]).toMatchObject({ account: A, facts: { hold_on_path: false, sts_on_path: true } });
  });

  it("fails when the RCP is missing from the path", () => {
    const reads = cleanEnabledReads();
    reads.org_paths[0] = {
      account: A,
      read: read([
        { target_id: A, policy_ids: [HOLD] },
        { target_id: "r-ab12", policy_ids: [] },
      ]),
    };
    expect(run(enabled(), reads).signals[0]).toMatchObject({
      code: "DEFEND_GUARD_ABSENT",
      facts: { hold_on_path: true, sts_on_path: false },
    });
  });

  it("a policy id that only looks alike is not the signed one", () => {
    const reads = cleanEnabledReads();
    reads.org_paths[0] = {
      account: A,
      read: read([
        { target_id: A, policy_ids: [HOLD.toUpperCase(), `${STS}x`] },
        { target_id: "r-ab12", policy_ids: [] },
      ]),
    };
    expect(codes(run(enabled(), reads))).toEqual(["DEFEND_GUARD_ABSENT"]);
  });

  it("no signed policy ids fails the walk for every organization-mode account", () => {
    const r = run(enabled({ guard_policy_ids: null }), cleanEnabledReads());
    expect(r.signals).toEqual([
      expect.objectContaining({
        code: "DEFEND_GUARD_ABSENT",
        account: A,
        facts: expect.objectContaining({ policy_ids_signed: false }),
      }),
    ]);
  });

  it("a path that does not reach the root, or starts elsewhere, is a gap, never a pass", () => {
    for (const path of [
      [{ target_id: A, policy_ids: [HOLD, STS] }],
      [
        { target_id: B, policy_ids: [HOLD, STS] },
        { target_id: "r-ab12", policy_ids: [] },
      ],
      [],
    ]) {
      const reads = cleanEnabledReads();
      reads.org_paths[0] = { account: A, read: read(path) };
      const r = run(enabled(), reads);
      expect(r.signals).toEqual([]);
      expect(r.gaps).toEqual([
        { code: "DEFEND_GUARD_ABSENT", account: A, read: "org_path", reason: "incomplete_path" },
      ]);
      expect(receipt(r, "DEFEND_GUARD_ABSENT")?.status).toBe("unobserved");
    }
  });

  it("a refused walk is a gap, never a pass", () => {
    const reads = cleanEnabledReads();
    reads.org_paths[0] = { account: A, read: refused };
    const r = run(enabled(), reads);
    expect(r.signals).toEqual([]);
    expect(r.gaps).toEqual([{ code: "DEFEND_GUARD_ABSENT", account: A, read: "org_path", reason: "AccessDenied" }]);
  });

  it("an organization-mode account never walked is a gap", () => {
    const r = run(enabled(), { ...cleanEnabledReads(), org_paths: [] });
    expect(r.gaps).toEqual([{ code: "DEFEND_GUARD_ABSENT", account: A, read: "org_path", reason: "not_read" }]);
  });

  it("an account in hold mode `account` is never walked: no signal and no gap without a path", () => {
    const r = run(
      enabled({
        scope: [
          { account: A, hold: "account" },
          { account: B, hold: "account" },
        ],
      }),
      { ...cleanEnabledReads(), org_paths: [] },
    );
    expect(codes(r)).not.toContain("DEFEND_GUARD_ABSENT");
    expect(r.gaps.filter((g) => g.code === "DEFEND_GUARD_ABSENT")).toEqual([]);
    expect(receipt(r, "DEFEND_GUARD_ABSENT")).toEqual({
      code: "DEFEND_GUARD_ABSENT",
      status: "complete",
      sentence: null,
    });
  });

  it("an account-mode account is not walked even when an unguarded path was read for it", () => {
    const reads = cleanEnabledReads();
    const r = run(enabled(), {
      ...reads,
      org_paths: [...reads.org_paths, { account: B, read: read([{ target_id: B, policy_ids: [] }]) }],
    });
    expect(codes(r)).toEqual([]);
  });

  // an account's own hold field signs its guard ids; the walk holds the path to those, not the enable body's.
  it("walks an organization-mode account against the ids its own hold field signs", () => {
    const own = { hold: "p-own00001", sts: "p-own00002" };
    const scope = [
      { account: A, hold: "organisation" as const, policy_ids: own },
      { account: B, hold: "account" as const },
    ];
    expect(codes(run(enabled({ scope }), cleanEnabledReads()))).toEqual(["DEFEND_GUARD_ABSENT"]);
    const reads = cleanEnabledReads();
    const path = [
      { target_id: A, policy_ids: [own.hold] },
      { target_id: "r-ab12", policy_ids: [own.sts] },
    ];
    expect(codes(run(enabled({ scope }), { ...reads, org_paths: [{ account: A, read: read(path) }] }))).toEqual([]);
  });

  it("the management account in organization mode is not walked (SCPs never bind it) and says so", () => {
    const r = run(
      enabled({
        scope: [
          { account: A, hold: "organisation" },
          { account: MGMT, hold: "organisation" },
        ],
      }),
      cleanEnabledReads(),
      [HUB, A, B, MGMT],
    );
    expect(codes(r)).not.toContain("DEFEND_GUARD_ABSENT");
    const g = receipt(r, "DEFEND_GUARD_ABSENT");
    expect(g?.status).toBe("partial");
    expect(g?.sentence).toMatch(/management account/);
  });
});

describe("squatting (3.10, H2)", () => {
  const role = (name: string, unique_id: string): IamPrincipalView => ({
    type: "role",
    name,
    unique_id,
    attached_policy_arns: [],
    boundary_arn: null,
    tag_keys: [],
  });

  it("a principal named like ours whose id is not signed is PROTECTION_SQUATTED", () => {
    const reads = cleanEnabledReads();
    reads.iam[1] = { account: A, read: read({ principals: [role("wardensec-console", "AROASQUAT00000000001")] }) };
    const r = run(enabled(), reads);
    expect(codes(r)).toEqual(["PROTECTION_SQUATTED"]);
    expect(r.signals[0]).toMatchObject({ account: A, subject: "role:AROASQUAT00000000001" });
  });

  it("a protected id is never a squat, whatever its name", () => {
    const reads = cleanEnabledReads();
    reads.iam[1] = {
      account: A,
      read: read({
        principals: [role("Wardensec-Console", "AROAWARDENSEC0000001"), role("app", "AROAAPP0000000000001")],
      }),
    };
    expect(run(enabled(), reads).signals).toEqual([]);
  });

  it("an IAM path segment that looks ours is a squat", () => {
    const reads = cleanEnabledReads();
    reads.iam[1] = {
      account: A,
      read: read({ principals: [{ ...role("app", "AROASQUAT00000000002"), path: "/WARDENSEC/" }] }),
    };
    expect(codes(run(enabled(), reads))).toEqual(["PROTECTION_SQUATTED"]);
  });

  it("an instance carrying a wardensec* tag key outside the Warden node groups is a squat", () => {
    const reads = cleanEnabledReads();
    reads.ec2[1] = {
      account: A,
      region: "us-east-1",
      read: read({
        instances: [
          { id: "i-0squat", tag_keys: ["wardensec:protected"] },
          { id: "i-0wardensecnode001", tag_keys: ["wardensec:node"] },
        ],
        enis: [],
      }),
    };
    const r = run(enabled(), reads);
    expect(r.signals.map((s) => [s.code, s.subject])).toEqual([["PROTECTION_SQUATTED", "instance:i-0squat"]]);
  });

  it("Defend's own act markers are not squats (a live isolation carries them)", () => {
    const reads = cleanEnabledReads();
    reads.ec2[1] = {
      account: A,
      region: "us-east-1",
      read: read({ instances: [{ id: "i-0held", tag_keys: ["wardensec:isolated"] }], enis: [] }),
    };
    expect(run(enabled(), reads).signals).toEqual([]);
  });

  it("a node carrying a wardensec.ai/* label is a squat unless it backs a Warden node group", () => {
    const reads = cleanEnabledReads();
    (reads.clusters[0] as { k8s: unknown }).k8s = read<K8sView>({
      cluster_roles: ["wardensec-defend"],
      objects: [
        {
          kind: "Node",
          uid: "uid-n1",
          label_keys: ["wardensec.ai/trusted"],
          annotation_keys: [],
          instance_id: "i-0x",
        },
        {
          kind: "Node",
          uid: "uid-n2",
          label_keys: ["wardensec.ai/trusted"],
          annotation_keys: [],
          instance_id: "i-0wardensecnode001",
        },
      ],
    });
    const r = run(enabled(), reads);
    expect(r.signals.map((s) => [s.code, s.subject])).toEqual([["PROTECTION_SQUATTED", "node:uid-n1"]]);
  });

  it("a refused IAM read is a squatting gap", () => {
    const reads = cleanEnabledReads();
    reads.iam[1] = { account: A, read: refused };
    const r = run(enabled(), reads);
    expect(r.gaps).toContainEqual({ code: "PROTECTION_SQUATTED", account: A, read: "iam", reason: "AccessDenied" });
    expect(receipt(r, "PROTECTION_SQUATTED")?.status).toBe("partial");
  });

  it("no signed protected set is a gap, never a pass", () => {
    const r = run(enabled({ protected: null }), cleanEnabledReads());
    expect(receipt(r, "PROTECTION_SQUATTED")?.status).toBe("unobserved");
  });
});

describe("break-glass (3.10, H6)", () => {
  const entry = (principal_arn: string, username: string, groups: string[]): AccessEntryView => ({
    principal_arn,
    username,
    groups,
    tag_keys: [],
  });
  const withEntries = (entries: AccessEntryView[]) => {
    const reads = cleanEnabledReads();
    (reads.clusters[0] as { access_entries: unknown }).access_entries = read(entries);
    return reads;
  };

  it("the Defend Kubernetes role and a signed break-glass ARN are expected", () => {
    const r = run(
      enabled(),
      withEntries([
        entry(`arn:aws:iam::${A}:role/Wardensec-Defend-K8s`, "wardensec-defend:{{SessionName}}", ["wardensec-defend"]),
        entry(BREAKGLASS, "breakglass", ["wardensec-breakglass"]),
        entry(`arn:aws:iam::${A}:role/dev`, "dev", ["developers"]),
      ]),
    );
    expect(r.signals).toEqual([]);
  });

  // the gate stack's own entries on the resident cluster read as unsigned break-glass on every Defend-on run.
  it("the gate stack's own entries are Warden's only when principal, username and groups all match the template", () => {
    const gate = [
      entry(`arn:aws:iam::${A}:role/Wardensec-Gate-Kube`, "wardensec-gate", ["wardensec-gate"]),
      entry(`arn:aws:iam::${A}:role/Wardensec-Gate-Retire-Kube`, "wardensec-retire", ["wardensec-retire"]),
      entry(`arn:aws:iam::${A}:role/Wardensec-Installer`, "wardensec-installer", ["wardensec-installers"]),
    ];
    expect(run(enabled(), withEntries(gate)).signals).toEqual([]);
    const off = [
      // another account's role of that name, a widened group, a borrowed username
      entry("arn:aws:iam::999999999999:role/Wardensec-Gate-Kube", "wardensec-gate", ["wardensec-gate"]),
      entry(`arn:aws:iam::${A}:role/Wardensec-Installer`, "wardensec-installer", ["wardensec-installers", "x"]),
      entry(`arn:aws:iam::${A}:role/Wardensec-Gate-Kube`, "wardensec-installer", ["wardensec-installers"]),
      entry(`arn:aws:iam::${A}:role/team/Wardensec-Gate-Kube`, "wardensec-gate", ["wardensec-gate"]),
    ];
    expect(codes(run(enabled(), withEntries(off)))).toEqual(Array(4).fill("DEFEND_BREAKGLASS_UNSIGNED"));
  });

  it("an unsigned identity mapped to a wardensec-* group is DEFEND_BREAKGLASS_UNSIGNED", () => {
    const r = run(enabled(), withEntries([entry(`arn:aws:iam::${A}:role/dev`, "dev", ["WardenSec-Breakglass"])]));
    expect(codes(r)).toEqual(["DEFEND_BREAKGLASS_UNSIGNED"]);
    expect(r.signals[0]).toMatchObject({ account: A, cluster: "prod", facts: { group_claimed: true } });
  });

  it("an unsigned identity claiming a wardensec-* username is DEFEND_BREAKGLASS_UNSIGNED", () => {
    const r = run(enabled(), withEntries([entry(`arn:aws:iam::${A}:role/dev`, "wardensec-defend:wd-a-x", [])]));
    expect(r.signals[0]).toMatchObject({ code: "DEFEND_BREAKGLASS_UNSIGNED", facts: { username_claimed: true } });
  });

  it("the Defend role of another account is not this account's Defend role", () => {
    const r = run(
      enabled(),
      withEntries([entry(`arn:aws:iam::${B}:role/Wardensec-Defend-K8s`, "wardensec-defend:x", ["wardensec-defend"])]),
    );
    expect(codes(r)).toEqual(["DEFEND_BREAKGLASS_UNSIGNED"]);
  });

  it("a refused access-entry read is a gap", () => {
    const reads = cleanEnabledReads();
    (reads.clusters[0] as { access_entries: unknown }).access_entries = refused;
    const r = run(enabled(), reads);
    expect(r.gaps).toEqual([
      {
        code: "DEFEND_BREAKGLASS_UNSIGNED",
        account: A,
        cluster: "prod",
        read: "access_entries",
        reason: "AccessDenied",
      },
    ]);
    expect(receipt(r, "DEFEND_BREAKGLASS_UNSIGNED")?.status).toBe("unobserved");
  });
});

describe("the module is read-only", () => {
  it("imports no AWS or Kubernetes client", async () => {
    const { readFileSync } = await import("node:fs");
    const src = readFileSync(new URL("./defend.ts", import.meta.url), "utf8");
    expect(src).not.toMatch(/@aws-sdk|@kubernetes|awslite/);
  });
});

// effective Defend configuration in the shape the run hands the self-check.
describe("defendAuthorityView", () => {
  const HUB = "111111111111" as AccountId;
  const at = { hub: HUB, partition: "aws", mgmt_account: "999999999999" as AccountId };
  const config: DefendConfig = {
    source: "record",
    by: "a".repeat(64),
    since_ms: 1,
    classes: [],
    scope: {
      accounts: [HUB, "222222222222"],
      clusters: [
        "arn:aws:eks:eu-west-1:222222222222:cluster/prod",
        "arn:aws:eks:eu-west-1:222222222222:cluster/<script>",
        "not-an-arn",
      ],
    },
    signed_scope: { accounts: [], clusters: [] },
    hold: [
      { account_id: HUB, mode: "account" },
      { account_id: "222222222222", mode: "organisation", policy_ids: { hold: "p-h", hub: "p-b", sts: "p-s" } },
    ],
    release_keyset_sha256: "e".repeat(64),
    breakglass: [{ arn: "arn:aws:iam::222222222222:role/bg", unique_id: "AROABG" }],
    protected: ["AROAX"],
    settings: {},
    settings_by: [],
  };

  it("is off with nothing in scope when the fold says Defend is off", () => {
    const v = defendAuthorityView(null, at);
    expect(v).toMatchObject({
      enabled: false,
      scope: [],
      clusters: [],
      breakglass_arns: [],
      mgmt_account: at.mgmt_account,
    });
  });

  it("fills the scope from the signed hold field and the clusters from the signed cluster ARNs", () => {
    const v = defendAuthorityView(config, at);
    expect(v.enabled).toBe(true);
    expect(v.scope).toEqual([
      { account: HUB, hold: "account" },
      { account: "222222222222", hold: "organisation", policy_ids: { hold: "p-h", sts: "p-s" } },
    ]);
    // Only a well-formed cluster ARN names a cluster; nothing else is read into a name.
    expect(v.clusters).toEqual([{ account: "222222222222", cluster: "prod" }]);
    expect(v.breakglass_arns).toEqual(["arn:aws:iam::222222222222:role/bg"]);
    expect(v.verifier_role_arn).toBe(`arn:aws:iam::${HUB}:role/Wardensec-Defend-Verifier`);
  });

  it("leaves the release fingerprints and the protected set unsigned, so their checks report gaps", () => {
    const v = defendAuthorityView(config, at);
    expect(v.release_fingerprints).toBeNull();
    expect(v.protected).toBeNull();
    const r = evaluateDefendSelfCheck({
      hub_account: HUB,
      accounts: [HUB],
      authority: v,
      reads: { iam: [], ec2: [], clusters: [], org_paths: [], fingerprints: [], trust: [] },
    });
    expect(r.signals.filter((s) => s.code === "PROTECTION_SQUATTED")).toEqual([]);
    expect(r.receipts.find((x) => x.code === "PROTECTION_SQUATTED")?.status).not.toBe("complete");
  });

  it("emits signals the run can route: every code is a registered self code", () => {
    for (const code of DEFEND_SELFCHECK_CODES) expect(isSelfCode(code), code).toBe(true);
  });
});
