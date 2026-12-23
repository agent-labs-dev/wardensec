import { describe, expect, it } from "vitest";
import {
  controlPlaneNetwork,
  type DefendEstateFacts,
  type DefendEstateReads,
  defendDerive,
  enclaveCidr,
  READ,
  type StackRead,
} from "./defend-estate.js";
import type { DefendStackPlan } from "./derived/defend.js";

// the gate's own reads of the Defend stacks' facts. The production composition is held by head-wiring.test.ts over the
// recorded estate; these are the rules a read must keep.

const A = "111122223333";
const ZIP = "c".repeat(64);
const PREFIX = `signed/wardensec-verifier/${ZIP}/`;
const T = (n: number) => ({
  routeTableId: `rtb-0aaaaaaaaaaaaaaa${n}`,
  associations: [] as { subnetId: string | null; main: boolean }[],
});

const facts: DefendEstateFacts = {
  account: A,
  region: "eu-west-1",
  installId: "abcd2345",
  releaseBucket: `wardensec-release-${A}-abcd2345`,
  release: { name: "v1.0.0", verifierSha256: ZIP, fenceWriterSha256: "d".repeat(64) },
  genesisSha256: "e".repeat(64),
  ownClusterArn: `arn:aws:eks:eu-west-1:${A}:cluster/prod-eks`,
  signingHost: "sign.wd.example.test",
};
const plan: DefendStackPlan = {
  kind: "defend",
  stack_name: "wardensec-defend",
  file: "wardensec-defend.yaml",
  account: A,
  region: "eu-west-1",
  create: true,
  params: {},
};

function reads(over: Partial<DefendEstateReads> & { signed?: string[]; carried?: string; bucket?: string } = {}) {
  const got: string[] = [];
  const r: DefendEstateReads = {
    stack: (name) =>
      Promise.resolve<StackRead | null>(
        name === "wardensec-hub"
          ? { params: {}, outputs: { SignedCodeBucketName: over.bucket ?? `wardensec-signed-${A}-abcd2345` } }
          : name === "wardensec-defend" && over.carried !== undefined
            ? { params: { VerifierSignedKey: over.carried }, outputs: {} }
            : null,
      ),
    cluster: () => Promise.resolve({ vpcId: "vpc-0123456789abcdef0", subnetIds: ["subnet-0aaaaaaaaaaaaaaa1"] }),
    subnetCidrs: () => Promise.resolve(new Map([["subnet-0aaaaaaaaaaaaaaa1", "10.0.1.0/24"]])),
    routeTables: () => Promise.resolve([{ ...T(1), associations: [{ subnetId: null, main: true }] }]),
    natAddresses: () => Promise.resolve([]),
    ownRuntimeVersionArn: () => Promise.resolve(`arn:aws:lambda:eu-west-1::runtime:${"9".repeat(64)}`),
    listSigned: () =>
      Promise.resolve(
        (over.signed ?? []).map((k, n) => ({ key: k, lastModified: new Date(Date.UTC(2026, 9, 1 + n)) })),
      ),
    getSigned: (_b, key) => {
      got.push(key);
      return Promise.resolve({ body: new TextEncoder().encode(key), versionId: "signed-version" });
    },
    ...over,
  };
  return { r, got };
}

describe("the control plane's network (A17's rule, read by the gate)", () => {
  it("keeps EKS's subnet order and each subnet's own table, else the main one, and refuses more than four", () => {
    const tables = [
      { ...T(1), associations: [{ subnetId: "subnet-b", main: false }] },
      { ...T(9), associations: [{ subnetId: null, main: true }] },
    ];
    const cidrs = new Map([
      ["subnet-a", "10.0.1.0/24"],
      ["subnet-b", "10.0.2.0/24"],
    ]);
    expect(controlPlaneNetwork(["subnet-a", "subnet-b"], cidrs, tables)).toEqual({
      cidrs: ["10.0.1.0/24", "10.0.2.0/24"],
      tables: ["rtb-0aaaaaaaaaaaaaaa9", "rtb-0aaaaaaaaaaaaaaa1"],
    });
    expect(controlPlaneNetwork(["a", "b", "c", "d", "e"], cidrs, tables)).toHaveProperty("notRead");
    expect(controlPlaneNetwork([], cidrs, tables)).toHaveProperty("notRead");
    expect(controlPlaneNetwork(["subnet-a", "subnet-x"], cidrs, tables)).toHaveProperty("notRead");
    expect(controlPlaneNetwork(["subnet-a"], cidrs, [])).toHaveProperty("notRead");
    expect(controlPlaneNetwork(["subnet-a", "subnet-a"], cidrs, tables)).toHaveProperty("notRead");
    for (const id of ["subnet-a", "subnet-b"])
      expect(controlPlaneNetwork([id], cidrs, [...tables, ...tables])).toHaveProperty("notRead");
  });
});

describe("the enclave's /24", () => {
  const table = (...routes: [string, boolean][]) => [
    { ...T(1), routes: routes.map(([destination, local]) => ({ destination, local })) },
  ];
  it("takes the first 10.255.N.0/24 nothing routes, else one that is no part of the VPC and holds no route of it", () => {
    expect(enclaveCidr(table(["10.0.0.0/16", true]))).toBe("10.255.0.0/24");
    expect(enclaveCidr(table(["10.255.0.0/20", true]))).toBe("10.255.16.0/24");
    expect(enclaveCidr(table(["10.0.0.0/16", true], ["10.255.0.0/24", false]))).toBe("10.255.1.0/24");
    // A wide route elsewhere (a transit gateway's 10.0.0.0/8) leaves the first /24 the VPC itself does not hold.
    expect(enclaveCidr(table(["10.255.0.0/24", true], ["10.0.0.0/8", false]))).toBe("10.255.1.0/24");
    expect(enclaveCidr(table(["10.255.0.0/16", true]))).toBeNull();
    expect(enclaveCidr(table(["0.0.0.0/0", false], ["10.255.0.0/20", false]))).toBe("10.255.16.0/24");
  });

  it("keeps the Defend stack's own enclave, whatever the routes now hold", async () => {
    const r = reads({
      stack: (name) =>
        Promise.resolve<StackRead | null>(
          name === "wardensec-defend" ? { params: { EnclaveCidr: "10.255.7.0/24" }, outputs: {} } : null,
        ),
    });
    expect((await defendDerive(plan, facts, r.r)).derive("EnclaveCidr")).toEqual({ ok: true, value: "10.255.7.0/24" });
  });
});

describe("the signed verifier zip", () => {
  it("keeps the key the Defend stack runs while it is listed, else takes the newest, and hashes what it read", async () => {
    const keys = [`${PREFIX}job-old`, `${PREFIX}job-new`];
    const kept = reads({ signed: keys, carried: `${PREFIX}job-old` });
    const d = await defendDerive(plan, facts, kept.r);
    expect(d.derive("VerifierSignedKey")).toEqual({ ok: true, value: `${PREFIX}job-old` });
    expect(kept.got).toEqual([`${PREFIX}job-old`]);
    const fresh = await defendDerive(plan, facts, reads({ signed: keys }).r);
    expect(fresh.derive("VerifierSignedKey")).toEqual({ ok: true, value: `${PREFIX}job-new` });
    expect(fresh.derive("VerifierCodeSha256")).toMatchObject({ ok: true, value: expect.stringMatching(/=$/) });
  });

  it("reads nothing from a bucket that is not the hub's own, and nothing signed for another release", async () => {
    const elsewhere = await defendDerive(plan, facts, reads({ signed: [`${PREFIX}j`], bucket: "attacker-bucket" }).r);
    expect(elsewhere.derive("VerifierSignedKey")).toMatchObject({ ok: false });
    const other = `signed/wardensec-verifier/${"f".repeat(64)}/job`;
    const stale = await defendDerive(plan, facts, reads({ signed: [other] }).r);
    expect(stale.derive("VerifierSignedKey")).toMatchObject({ ok: false, notRead: expect.stringContaining("A17") });
    expect(stale.derive("VerifierCodeSha256")).toMatchObject({ ok: false });
  });

  it("drains the adopted verifier before replacing an installed fence writer", async () => {
    const member = {
      ...plan,
      kind: "member-defend" as const,
      stack_name: "wardensec-member-defend",
      create: false,
      params: { DefendEnabled: "yes" },
    };
    const writerKey = `signed/wardensec-fence-writer/${facts.release.fenceWriterSha256}/job-new`;
    const r = reads({ signed: [writerKey] }).r;
    let drained = false;
    let verifier = "signed/wardensec-verifier/prior/job-old";
    const wiring = {
      ...r,
      stack: (name: string, read: "params" | "outputs") => {
        if (name === member.stack_name)
          return Promise.resolve({
            params: { DefendEnabled: "yes", FenceWriterSignedKey: "prior-writer" },
            outputs: {},
          });
        if (name === "wardensec-defend")
          return Promise.resolve({
            params: { VerifierSignedKey: verifier },
            outputs: {},
            status: "UPDATE_COMPLETE",
            changedAt: 1000,
          });
        return r.stack(name, read);
      },
      verifierSettled: (changedAt: number) => Promise.resolve(drained && changedAt === 1000),
    };
    const derive = async () => (await defendDerive(member, facts, wiring)).derive("FenceWriterSignedKey");
    expect(await derive()).toMatchObject({ ok: false, notRead: expect.stringContaining("admission drain") });
    verifier = `${PREFIX}job-current`;
    expect(await derive()).toMatchObject({ ok: false, notRead: expect.stringContaining("admission drain") });
    drained = true;
    expect(await derive()).toEqual({ ok: true, value: writerKey });
  });

  it("refuses every value it could not read, never a default: no cluster, no runtime, no genesis", async () => {
    const d = await defendDerive(
      plan,
      { ...facts, ownClusterArn: null, genesisSha256: null },
      reads({ ownRuntimeVersionArn: () => Promise.reject(new Error("denied")) }).r,
    );
    for (const name of ["HubVpcId", "ClusterSubnetCidr1", "VerifierRuntimeVersionArn", "GenesisSha256"]) {
      expect(d.derive(name), name).toMatchObject({ ok: false });
    }
    // The cluster stack's other parameters are not Defend's to derive.
    const cluster = await defendDerive({ ...plan, kind: "cluster", params: { DefendEnabled: "no" } }, facts, reads().r);
    expect(cluster.owns("DefendEnabled")).toBe(true);
    expect(cluster.owns("ClusterName")).toBe(false);
  });

  // a founded install's genesis carries no hub facts; the gate took no cluster and read no network at all.
  it("reads the control plane from the install's own cluster, and names the read that failed", async () => {
    const asked: string[] = [];
    const named = await defendDerive(
      plan,
      facts,
      reads({
        cluster: (name) => {
          asked.push(name);
          return Promise.resolve({ vpcId: "vpc-0123456789abcdef0", subnetIds: ["subnet-0aaaaaaaaaaaaaaa1"] });
        },
      }).r,
    );
    expect(asked).toEqual(["prod-eks"]);
    expect(named.derive("ClusterSubnetCidr1")).toEqual({ ok: true, value: "10.0.1.0/24" });
    expect(named.derive("ClusterRouteTable1")).toEqual({ ok: true, value: "rtb-0aaaaaaaaaaaaaaa1" });

    const none = await defendDerive(plan, { ...facts, ownClusterArn: null }, reads().r);
    for (const name of ["HubVpcId", "ClusterSubnetCidr1", "ClusterRouteTable1", "EnclaveCidr"])
      expect(none.derive(name), name).toEqual({ ok: false, notRead: `not read: ${READ.noCluster}` });

    const denied = () => Promise.reject(new Error("denied"));
    const subnets = await defendDerive(plan, facts, reads({ subnetCidrs: denied }).r);
    expect(subnets.derive("ClusterSubnetCidr1")).toEqual({ ok: false, notRead: `not read: ${READ.subnets}` });
    const tables = await defendDerive(plan, facts, reads({ routeTables: denied }).r);
    expect(tables.derive("ClusterRouteTable1")).toEqual({ ok: false, notRead: `not read: ${READ.routeTables}` });
    const eks = await defendDerive(plan, facts, reads({ cluster: denied }).r);
    expect(eks.derive("HubVpcId")).toEqual({ ok: false, notRead: `not read: ${READ.cluster}` });
  });
});
