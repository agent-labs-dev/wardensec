import { AccountClient, ListRegionsCommand } from "@aws-sdk/client-account";
import { DescribeClusterCommand, EKSClient, ListClustersCommand } from "@aws-sdk/client-eks";
import { OrganizationsClient } from "@aws-sdk/client-organizations";
import { AssumeRoleCommand, GetCallerIdentityCommand, STSClient } from "@aws-sdk/client-sts";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { ClientFactory } from "../../aws/clients.js";
import { CredentialBroker, type HubSession } from "../../aws/identity.js";
import { createObsLogger } from "../../log.js";
import { RUN_ID } from "../../model/__fixtures__/samples.js";
import { WardenConfig } from "../../model/config.js";
import { eidFor } from "../../model/evidence.js";
import { type ClusterRef, chainHash, clusterObservation, SnapshotManifest } from "../../model/manifest.js";
import {
  CLUSTER_REASONS,
  type CollectorReceipt,
  EXPECTED_PARTIAL,
  EXPECTED_SKIP,
  expectedSkip,
} from "../../model/receipt.js";
import { createRequestHandler } from "../../net/http.js";
import { allReceiptsClean, estateUnread } from "../../render/layouts.js";
import { unobservedFromBaseline } from "../../rules/engine.js";
import { clusterRosterDelta, declaredDelta } from "../analyse.js";
import { planScope, STATIC_REGIONS } from "../scope.js";
import { coverageOf } from "../stages.js";

// Multi-cluster coverage acceptance, tested where it can be broken. Every assertion here is about
// one sentence — a cluster can be dark, but it can never be absent, and a clean day can never be said over one
// nobody read. Treat a failure as a release blocker, not as a test to update.
//
// The estate under test is this one: four clusters in one account, the scanner in ops-main (eu-west-1) and
// three production clusters in eu-central-1 that no in-cluster reader reaches.

const HUB = "123456789012";
const HOME = "eu-west-1";
const AWAY = "eu-central-1";
const HOME_CLUSTER = "ops-main";
const AWAY_CLUSTERS = ["batch", "reports", "web"];
const HUB_ARN = `arn:aws:sts::${HUB}:assumed-role/Wardensec-Hub-ReadOnly/eks-ops-main-wardensec-abc123`;
const ISSUER = "https://oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE";

const sts = mockClient(STSClient);
const orgs = mockClient(OrganizationsClient);
const account = mockClient(AccountClient);
const eks = mockClient(EKSClient);
const log = createObsLogger({ level: "silent" });

const BASE = {
  state: { bucket: `wardensec-state-${HUB}-abcdefgh` },
  admission: { managers: ["system:serviceaccount:gitops:application-controller"] },
  org: { mode: "none" as const },
  accounts: [{ id: HUB }],
  regions: [HOME, AWAY, "us-east-1"],
};

function config(kubernetes: Record<string, unknown> = {}, regions: unknown = BASE.regions) {
  return WardenConfig.parse({ ...BASE, regions, kubernetes });
}

// The run's observation time, so a cluster that WAS read from inside carries when.
const OBSERVED_AT = "2026-09-12T04:12:00.000Z";

function hub(): HubSession {
  return {
    kind: "hub",
    account: HUB,
    partition: "aws",
    arn: HUB_ARN,
    role_arn: `arn:aws:iam::${HUB}:role/Wardensec-Hub-ReadOnly`,
    session_name: "eks-ops-main-wardensec-abc123",
    identity_mode: "pod-identity",
    sts_region: HOME,
    credentials: undefined,
  };
}

// The four-cluster estate, read-only: one cluster in eu-west-1 (this pod's) and three in eu-central-1.
function fourClusters() {
  sts.on(GetCallerIdentityCommand).resolves({ Arn: HUB_ARN });
  sts.on(AssumeRoleCommand).resolves({
    Credentials: {
      AccessKeyId: "ASIAX",
      SecretAccessKey: "s",
      SessionToken: "t",
      Expiration: new Date(Date.now() + 3_540_000),
    },
  });
  account.on(ListRegionsCommand).resolves({
    Regions: STATIC_REGIONS.map((r) => ({ RegionName: r, RegionOptStatus: "ENABLED_BY_DEFAULT" as const })),
  });
  eks.on(ListClustersCommand).callsFake((_input, getClient) => {
    const region = getClient().config.region();
    return Promise.resolve(region).then((r) => ({
      clusters: r === HOME ? [HOME_CLUSTER] : r === AWAY ? [...AWAY_CLUSTERS] : [],
    }));
  });
  // The issuer is per cluster, not per name: a same-named cluster in another region has its own, so the
  // resident match cannot depend on which region the planner happens to describe first.
  eks.on(DescribeClusterCommand).callsFake((input: { name?: string }, getClient) =>
    Promise.resolve(getClient().config.region()).then((r) => ({
      cluster: {
        name: input.name,
        identity: {
          oidc: {
            issuer: input.name === HOME_CLUSTER && r === HOME ? ISSUER : `https://oidc.eks.${r}.amazonaws.com/id/OTHER`,
          },
        },
      },
    })),
  );
}

function plan(kubernetes: Record<string, unknown> = {}, regions: unknown = BASE.regions) {
  const cfg = config(kubernetes, regions);
  const clients = new ClientFactory({ runId: RUN_ID, requestHandler: createRequestHandler({}) });
  const broker = new CredentialBroker({
    runId: RUN_ID,
    partition: "aws",
    stsRegion: HOME,
    spokeRoleName: cfg.spoke_role_name,
    externalId: "6f1c2b3a-4d5e-4f60-8a9b-0c1d2e3f4a5b",
    clients,
    log,
    env: { AWS_CONTAINER_CREDENTIAL_FULL_URI: "http://169.254.170.23/v1/credentials" },
  });
  return planScope({ run_id: RUN_ID, config: cfg, hub: hub(), broker, clients, resident: { issuer: ISSUER }, log });
}

// A collector receipt with the fields none of these assertions turn on.
function receipt(over: Partial<CollectorReceipt> & Pick<CollectorReceipt, "collector">): CollectorReceipt {
  return {
    account: HUB,
    status: "OK",
    pages: 1,
    next_token_exhausted: true,
    items: 3,
    bytes: 128,
    api_calls: 1,
    duration_ms: 10,
    errors: [],
    controls: [],
    expected_actions_denied: [],
    ...over,
  } as CollectorReceipt;
}

beforeEach(() => {
  for (const m of [sts, orgs, account, eks]) m.reset();
  fourClusters();
});
afterEach(() => {
  for (const m of [sts, orgs, account, eks]) m.reset();
});

describe("the reason vocabulary is locked open", () => {
  it("no cluster reason is an expected skip or an expected partial, and the expected set is exactly three", () => {
    // Enumerated, not spot-checked: this fails the day someone quiets the board by widening a set. ByProfile is the
    // `log` run profile's own decision not to dial a collector, never a cluster's.
    expect([...EXPECTED_SKIP].sort()).toEqual(["ByPolicy", "ByProfile", "NoOrganization"]);
    for (const reason of CLUSTER_REASONS) {
      expect(EXPECTED_SKIP.has(reason), `${reason} must not be an expected skip`).toBe(false);
      expect(EXPECTED_PARTIAL.has(reason), `${reason} must not be an expected partial`).toBe(false);
    }
    // `NoInClusterReader` is a skip, and it is the one the whole reversal turns on.
    expect(expectedSkip({ status: "SKIPPED", reason: "NoInClusterReader" })).toBe(false);
  });
});

describe("four clusters, three of them read by nobody", () => {
  it("counts every discovered cluster, names it, and says how it was read", async () => {
    const p = await plan();
    expect(p.clusters.map((c) => c.name).sort()).toEqual([...AWAY_CLUSTERS, HOME_CLUSTER].sort());
    expect(p.clusters).toHaveLength(4);
    expect(p.watched.map((c) => c.name).sort()).toEqual([...AWAY_CLUSTERS].sort());
    expect(p.resident?.name).toBe(HOME_CLUSTER);

    // One in-process cell, three receipts. Every cluster has exactly one or the other: none is silent.
    const cells = p.cells.filter((c) => c.collector === "k8s");
    expect(cells).toEqual([
      { collector: "k8s", account: HUB, region: HOME, cluster: HOME_CLUSTER, session: "hub", via: "in_process" },
    ]);
    const skips = p.receipts.filter((r) => r.collector === "k8s");
    expect(skips.map((r) => [r.cluster, r.status, r.reason]).sort()).toEqual(
      AWAY_CLUSTERS.map((name) => [name, "SKIPPED", "NoInClusterReader"]).sort(),
    );
    const covered = new Set([...cells.map((c) => c.cluster), ...skips.map((r) => r.cluster)]);
    expect(covered.size).toBe(p.clusters.length);

    // The manifest's own row per cluster: the denominator is what discovery returned, never what was read.
    const reads = [
      receipt({ collector: "k8s", cluster: HOME_CLUSTER, items: 41 }),
      receipt({ collector: "eks", region: HOME }),
      receipt({ collector: "eks", region: AWAY }),
    ];
    const cov = coverageOf(p, reads, []);
    // Keyed by <account>/<region>/<cluster>: two accounts may hold clusters of the same name, and so may two
    // regions of one account, and either of them dropping out of this record would be exactly the silent absence
    // the register exists to prevent.
    expect(Object.keys(cov.cluster_reads).sort()).toEqual(
      [`${HUB}/${HOME}/${HOME_CLUSTER}`, ...AWAY_CLUSTERS.map((n) => `${HUB}/${AWAY}/${n}`)].sort(),
    );
    expect(cov.cluster_reads[`${HUB}/${HOME}/${HOME_CLUSTER}`]).toEqual({ via: "in_process", items: 41 });
    for (const name of AWAY_CLUSTERS) expect(cov.cluster_reads[`${HUB}/${AWAY}/${name}`]).toEqual({ via: "none" });
    const inside = Object.values(cov.cluster_reads).filter((r) => r.via !== "none").length;
    expect([inside, cov.clusters.length]).toEqual([1, 4]);

    // Observed from AWS, read from inside: two ratios over the same denominator, said in the same breath.
    expect(cov.clusters.filter((c) => c.observed_from_aws === true)).toHaveLength(4);
    for (const c of cov.clusters.filter((c) => !c.resident)) {
      expect(clusterObservation(c)).toBe("aws");
      expect(c.inside_reason).toBe("NoInClusterReader");
    }
    expect(cov.clusters.find((c) => c.resident)?.inside_reason).toBeUndefined();
  });

  it("plans the three-mode table: in process, AWS-side only, excluded", async () => {
    const p = await plan({
      clusters: [
        { account: HUB, region: HOME, name: HOME_CLUSTER, mode: "resident" },
        { account: HUB, region: AWAY, name: "reports", mode: "aws" },
        { account: HUB, region: AWAY, name: "batch", mode: "excluded", reason: "retired" },
      ],
    });
    const modes = Object.fromEntries(p.clusters.map((c) => [c.name, c.observation]));
    expect(modes).toEqual({
      [HOME_CLUSTER]: "resident",
      reports: "aws",
      batch: "excluded",
      web: "aws",
    });
    const cells = p.cells.filter((c) => c.collector === "k8s");
    // The home cluster's cell carries its own region; every other cluster is read from AWS only.
    expect(cells.map((c) => [c.cluster, c.region, c.via])).toEqual([[HOME_CLUSTER, HOME, "in_process"]]);
    const byCluster = Object.fromEntries(
      p.receipts.filter((r) => r.collector === "k8s" && r.cluster !== undefined).map((r) => [r.cluster, r.reason]),
    );
    expect(byCluster).toEqual({
      batch: "ByPolicy",
      reports: "NoInClusterReader",
      web: "NoInClusterReader",
    });
    // One estate-scoped receipt beside them carries the excluded SET, because a declared gap is diffed by the
    // receipt's scope: riding each excluded cluster's own receipt, the diff had no previous run to compare
    // against whenever the membership moved, and a whole-set swap at a constant count said nothing anywhere.
    const estate = p.receipts.filter((r) => r.collector === "k8s" && r.cluster === undefined);
    expect(estate.map((r) => [r.account, r.region, r.status, r.reason])).toEqual([
      [HUB, "global", "SKIPPED", "ByPolicy"],
    ]);
    expect(estate[0]?.declared?.[0]).toMatchObject({ code: "ExcludedByRegister", counted: 1, total: 1 });
    // A registered cluster that discovery does not return adds nothing to the count: the register is an overlay.
    expect(p.clusters).toHaveLength(4);
  });

  it("refuses at boot when the register names a resident cluster this pod does not run in", async () => {
    await expect(
      plan({ clusters: [{ account: HUB, region: AWAY, name: "reports", mode: "resident" }] }),
    ).rejects.toMatchObject({ code: "CONFIG_INVALID", exitCode: 65 });
    await expect(
      plan({ clusters: [{ account: "210987654321", region: AWAY, name: "reports", mode: "aws" }] }),
    ).rejects.toMatchObject({ code: "CONFIG_INVALID", exitCode: 65 });
  });

  it("diffs the excluded set: one more cluster written off is COVERAGE_SCOPE_GREW", async () => {
    const one = await plan({
      clusters: [{ account: HUB, region: AWAY, name: "batch", mode: "excluded", reason: "retired" }],
    });
    const two = await plan({
      clusters: [
        { account: HUB, region: AWAY, name: "batch", mode: "excluded", reason: "retired" },
        { account: HUB, region: AWAY, name: "reports", mode: "excluded", reason: "retired" },
      ],
    });
    // The set is declared once, on the estate-scoped receipt, so the diff key never moves.
    const gapOf = (receipts: readonly CollectorReceipt[]) =>
      receipts.find((r) => r.collector === "k8s" && r.cluster === undefined)?.declared?.[0];
    expect(gapOf(one.receipts)).toMatchObject({
      code: "ExcludedByRegister",
      subject: "excluded_clusters",
      counted: 1,
      total: 1,
    });
    // Same day, same set: nothing to say.
    expect(declaredDelta(one.receipts, one.receipts)).toEqual([]);
    // One more cluster excluded: the unread scope grew, and that is the cheapest place in an estate to hide.
    const grew = declaredDelta(two.receipts, one.receipts);
    expect(grew.map((s) => [s.code, s.region, s.facts?.was, s.facts?.now])).toEqual([
      ["COVERAGE_SCOPE_GREW", "global", 1, 2],
    ]);
    // A swap at a constant count is the same alarm: the hash is over the members, not the cardinality — and it
    // is only sayable because the gap hangs on a scope that exists in both runs. Attached to the excluded
    // clusters' own receipts, moving an exclusion off a quiet cluster onto the one you want dark was silent on
    // the board, in the diff and in the digest.
    const swapped = await plan({
      clusters: [{ account: HUB, region: AWAY, name: "reports", mode: "excluded", reason: "retired" }],
    });
    expect(gapOf(swapped.receipts)?.members_hash).not.toEqual(gapOf(one.receipts)?.members_hash);
    const moved = declaredDelta(swapped.receipts, one.receipts);
    expect(moved.map((s) => [s.code, s.facts?.membership_changed, s.facts?.was, s.facts?.now])).toEqual([
      ["COVERAGE_SCOPE_GREW", true, 1, 1],
    ]);
    // And the two-cluster whole-set swap, which is the shape an attacker would actually use.
    const twoSwapped = await plan({
      clusters: [
        { account: HUB, region: AWAY, name: "batch", mode: "excluded", reason: "retired" },
        { account: HUB, region: AWAY, name: "web", mode: "excluded", reason: "retired" },
      ],
    });
    expect(declaredDelta(twoSwapped.receipts, two.receipts).map((s) => s.facts?.membership_changed)).toEqual([true]);
  });
});

// The denominator comes from a call, and a call can fail. Every way that call can come back short — a throttle,
// a credential-scope miss, a region the config excluded, a name that collides — must not shrink coverage with
// nothing anywhere to mark it. These are the receipts and the signals that make each of them sayable.
describe("the denominator cannot shrink in silence", () => {
  it("names a failed cluster listing: an issue, a FAILED receipt, and every baseline cluster it did not list", async () => {
    // eu-central-1 throttles. Three production clusters cannot be listed, and before this that was a fully clean day.
    eks.on(ListClustersCommand).callsFake((_input, getClient) =>
      Promise.resolve(getClient().config.region()).then((r) => {
        if (r === AWAY) {
          return Promise.reject(Object.assign(new Error("rate exceeded"), { name: "ThrottlingException" }));
        }
        return { clusters: r === HOME ? [HOME_CLUSTER] : [] };
      }),
    );
    const p = await plan();
    expect(p.clusters).toHaveLength(1);
    // The listing failure itself, which `ClusterListing.errors` carried and nothing read.
    expect(p.issues.filter((i) => i.region === AWAY).map((i) => [i.code, i.detail])).toEqual([
      ["COVERAGE_GAP", "eks:ListClusters:ThrottlingException"],
    ]);
    const failed = p.receipts.filter((r) => r.region === AWAY);
    expect(failed.map((r) => [r.collector, r.status, r.reason])).toEqual([["eks", "FAILED", "Throttled"]]);
    // And the decisive half: the baseline held four clusters, so the three that went unlisted are named gaps.
    const baseline: ClusterRef[] = [
      { account: HUB, region: HOME, name: HOME_CLUSTER, resident: true },
      ...AWAY_CLUSTERS.map((name) => ({ account: HUB, region: AWAY, name, resident: false })),
    ];
    const delta = clusterRosterDelta(p.clusters, baseline);
    expect(delta.map((x) => [x.code, x.cluster, x.subject]).sort()).toEqual(
      AWAY_CLUSTERS.map((n) => ["COVERAGE_GAP", n, "cluster_not_listed"]).sort(),
    );
    // A first run has no baseline and files nothing: the same discipline declaredDelta applies.
    expect(clusterRosterDelta(p.clusters, undefined)).toEqual([]);
    // Nothing is filed for a cluster that is still listed.
    expect(clusterRosterDelta(baseline, baseline)).toEqual([]);
  });

  it("names the clusters a narrowed config.regions never enumerated, and does not call it an expected skip", async () => {
    // `regions` is one line of config and the first thing an operator narrows to cut cost. Every collector but
    // `eks` gets the quiet ByPolicy skip; `eks` is the one whose API enumerates clusters, so its skip is the
    // fact that nobody knows what is in that region.
    const p = await plan({}, [HOME, "us-east-1"]);
    expect(p.clusters.map((c) => c.name)).toEqual([HOME_CLUSTER]);
    const unenumerated = p.receipts.filter((r) => r.reason === "ClustersNotEnumerated");
    expect(unenumerated.every((r) => r.collector === "eks" && r.status === "SKIPPED")).toBe(true);
    expect(unenumerated.some((r) => r.region === AWAY)).toBe(true);
    expect(unenumerated.every((r) => !expectedSkip(r))).toBe(true);
    expect(EXPECTED_SKIP.has("ClustersNotEnumerated")).toBe(false);
  });

  it("keeps one read row per cluster when two clusters of one account share a name, and says the names collide", async () => {
    // EKS cluster names are unique per region, not per account: `reports` in eu-central-1 and `reports` in
    // us-east-1 are two clusters. A two-segment read key collapsed them — five clusters, four read rows.
    eks.on(ListClustersCommand).callsFake((_input, getClient) =>
      Promise.resolve(getClient().config.region()).then((r) => ({
        clusters: r === HOME ? [HOME_CLUSTER] : r === AWAY ? [...AWAY_CLUSTERS] : r === "us-east-1" ? ["reports"] : [],
      })),
    );
    const p = await plan();
    const cov = coverageOf(p, [receipt({ collector: "k8s", cluster: HOME_CLUSTER, items: 41 })], [], OBSERVED_AT);
    expect(cov.clusters).toHaveLength(5);
    expect(Object.keys(cov.cluster_reads)).toHaveLength(cov.clusters.length);
    expect(cov.cluster_reads[`${HUB}/us-east-1/reports`]).toEqual({ via: "none" });
    // The receipt scope is still <account>/<cluster> — it is finding identity and does not move — so the
    // ambiguity that remains there is named rather than silently collapsed.
    expect(p.issues.map((i) => i.detail).filter((d) => d?.startsWith("cluster_name_collision"))).toEqual([
      "cluster_name_collision:reports",
    ]);
  });

  it("does not let an impostor of the home cluster name shadow the read that actually happened", async () => {
    eks.on(ListClustersCommand).callsFake((_input, getClient) =>
      Promise.resolve(getClient().config.region()).then((r) => ({
        clusters: r === HOME ? [HOME_CLUSTER] : r === AWAY ? [...AWAY_CLUSTERS, HOME_CLUSTER] : [],
      })),
    );
    const p = await plan();
    const cov = coverageOf(p, [receipt({ collector: "k8s", cluster: HOME_CLUSTER, items: 41 })], [], OBSERVED_AT);
    const home = cov.clusters.find((c) => c.resident);
    expect(home?.inside_reason).toBeUndefined();
    expect(home?.inside_read_at).toBe(OBSERVED_AT);
    expect(cov.cluster_reads[`${HUB}/${HOME}/${HOME_CLUSTER}`]).toEqual({ via: "in_process", items: 41 });
    expect(Object.keys(cov.cluster_reads)).toHaveLength(5);
  });
});

describe("a clean day cannot be said over a cluster nobody read", () => {
  it("holds the account's cluster-less findings and refuses the quiet estate", async () => {
    const p = await plan();
    const cov = coverageOf(
      p,
      [
        receipt({ collector: "k8s", cluster: HOME_CLUSTER }),
        receipt({ collector: "eks", region: HOME }),
        receipt({ collector: "eks", region: AWAY }),
      ],
      [],
    );
    // Every receipt but the three cluster skips is OK, and the estate still did not read whole.
    expect(estateUnread(cov)).toBe(true);

    // A cluster whose control plane the run read from AWS is looked at: its skip stops counting against the day.
    // One cluster whose audit stream did not come back clean is enough to keep the estate unread, and a capped
    // stream is a read.
    // This plan also narrows its regions, whose unlisted clusters are a gap of their own; set aside here so the
    // assertions below are about the cluster skips alone.
    const listed = { ...cov, receipts: cov.receipts.filter((r) => r.reason !== "ClustersNotEnumerated") };
    const dark = listed.receipts.filter((r) => r.collector === "k8s" && r.reason === "NoInClusterReader");
    expect(dark).toHaveLength(3);
    const watch = (over: (i: number) => Partial<CollectorReceipt>) =>
      dark.map((r, i) =>
        receipt({ collector: "eks-audit", account: r.account, cluster: r.cluster as string, ...over(i) }),
      );
    const watched = { ...listed, receipts: [...listed.receipts, ...watch(() => ({}))] };
    expect(allReceiptsClean(watched)).toBe(true);
    const capped = {
      ...listed,
      receipts: [
        ...listed.receipts,
        ...watch((i) => (i === 0 ? { status: "PARTIAL" as const, reason: "HighVolumeSkipped" as const } : {})),
      ],
    };
    expect(allReceiptsClean(capped)).toBe(true);
    const silent = {
      ...listed,
      receipts: [
        ...listed.receipts,
        ...watch((i) => (i === 0 ? { status: "SUSPECT_ZERO" as const, reason: "StreamSilent" as const } : {})),
      ],
    };
    expect(allReceiptsClean(silent)).toBe(false);
    const unwatched = { ...listed, receipts: [...listed.receipts, ...watch(() => ({})).slice(1)] };
    expect(allReceiptsClean(unwatched)).toBe(false);
    expect(allReceiptsClean(listed)).toBe(false);

    // The same fact one layer down: a baseline finding of a rule that reads the cluster cannot resolve while a
    // cluster of its account went unread from inside. `unobserved` is what the engine derived from the receipts.
    const unobserved = cov.receipts
      .filter((r) => r.collector === "k8s" && r.status !== "OK")
      .map((r) => ({
        rule_id: "V-001" as const,
        need: "k8s.workload" as const,
        scope: { account: r.account, cluster: r.cluster as string },
        status: r.status,
        ...(r.reason === undefined ? {} : { reason: r.reason }),
      }));
    expect(unobserved).toHaveLength(3);
    const accountWide = {
      rule_id: "V-001",
      finding_id: "f/2222222222",
      fingerprint: "b".repeat(64),
      account: HUB,
      state: "PERSISTING",
    } as never;
    expect(unobservedFromBaseline([accountWide], [], unobserved)).toHaveLength(1);
  });
});

describe("nothing that already exists moves", () => {
  it("keys k8s evidence exactly as it did: the cluster is in the key twice and neither copy moved", () => {
    // The register changed which clusters are counted, never how one is keyed. The literal is the baseline's
    // identity: a change in the keying orphans every k8s finding in the estate on the day it ships. Its four
    // inputs are written out here rather than taken from the constants above, so renaming a fixture cluster
    // cannot move the pin quietly — it is a pin on the function, not on this file's cast.
    expect(eidFor("k8s.pod", "123456789012", "eu-west-1", "ops-main:ops-main/Pod/prod/api-7d9")).toBe("e/3G6V9nZLsBXA");
    // The same object under another cluster's name is another record, which is what makes a second cluster safe.
    expect(eidFor("k8s.pod", "123456789012", "eu-central-1", "reports:reports/Pod/prod/api-7d9")).toBe(
      "e/6fZRBx7oynwE",
    );
  });

  it("loads a manifest written before the register, with its retired reason and no cluster rows", () => {
    // A legacy snapshot, exactly as the baseline loader receives it: `NotResident` receipts, clusters with no
    // observation, no cluster_reads. If this stops parsing, every install loses its baseline on upgrade day.
    const old = {
      run_id: RUN_ID,
      instance_id: "wardensec",
      started: "2026-09-08T06:00:00.000Z",
      finished: "2026-09-08T06:20:00.000Z",
      state: "COMPLETE",
      schema_version: "1.0",
      rulepack_version: "v1.4",
      packs: ["core"],
      image_digest: `sha256:${"a".repeat(64)}`,
      git_sha: "c0ffee1234567",
      policy_git_sha: "c0ffee1234567",
      config_hash: "a".repeat(64),
      suppressions_hash: "a".repeat(64),
      allowlists_hash: "a".repeat(64),
      fingerprint_key_id: "0123456789abcdef",
      hub_session_name: "eks-ops-main-wardensec-abc123",
      sts_region: HOME,
      coverage: {
        accounts: [HUB],
        regions_by_account: { [HUB]: [HOME, AWAY] },
        clusters: [
          { account: HUB, region: HOME, name: HOME_CLUSTER, resident: true },
          { account: HUB, region: AWAY, name: "reports", resident: false },
        ],
        receipts: [
          receipt({ collector: "k8s", cluster: HOME_CLUSTER }),
          {
            ...receipt({ collector: "k8s", cluster: "reports" }),
            status: "SKIPPED",
            reason: "NotResident",
            next_token_exhausted: false,
          },
        ],
        controls: { pass: 11, fail: 0, na: 0 },
        org_mode: "none",
        planned_collectors: ["iam", "k8s"],
      },
      evidence_index: {},
      event_window: { from: "2026-09-07T06:00:00.000Z", to: "2026-09-08T06:00:00.000Z", reached_from_by_scope: {} },
      event_count: 0,
      event_ids_sha256: "a".repeat(64),
      aggregates_ref: "wardensec/wardensec/aggregates/current.json",
      baseline_run_id: null,
      baseline_status: "NONE",
      repost_next: false,
      prev_chain_hash: "0".repeat(64),
      report_hash: "b".repeat(64),
      chain_hash: "",
    };
    const parsed = SnapshotManifest.safeParse({
      ...old,
      chain_hash: chainHash(old.prev_chain_hash, old.report_hash, old.run_id),
    });
    expect(parsed.success, parsed.success ? "" : JSON.stringify(parsed.error.issues.slice(0, 3))).toBe(true);
    if (!parsed.success) return;
    const cov = parsed.data.coverage;
    // The new rows read as absent, not as wrong: the home cluster is still the one that was read from inside.
    expect(cov.cluster_reads).toEqual({});
    expect(cov.clusters.map((c) => clusterObservation(c))).toEqual(["resident", "aws"]);
    expect(cov.clusters.every((c) => c.observation === undefined)).toBe(true);
    expect(cov.receipts.some((r) => r.reason === "NotResident")).toBe(true);
  });
});
