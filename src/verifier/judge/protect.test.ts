import { describe, expect, it } from "vitest";
import type { Json } from "../../authority/kernel/strictjson.js";
import { type DefendTarget, readTarget } from "../parse.js";
import {
  buildProtectedSet,
  identityPins,
  identityProtected,
  judgeProtection,
  PROTECTED_SOURCES,
  type ProtectedSources,
} from "./protect.js";

// (H6, H13). The judge refuses `protected_target` only by an AWS-written id; a name, tag or label that looks like ours
// on an id outside the signed set is `squatted_name`. The protected set includes the root user and every role that may
// assume the deploy role.

const ACCT = "444455556666";
const role = (name: string, id: string): DefendTarget =>
  readTarget({
    cloud: "aws",
    account: ACCT,
    region: "global",
    type: "iam.role",
    arn: `arn:aws:iam::${ACCT}:role/${name}`,
    unique_id: id,
  });
const user = (name: string, id: string): DefendTarget =>
  readTarget({
    cloud: "aws",
    account: ACCT,
    region: "global",
    type: "iam.user",
    arn: `arn:aws:iam::${ACCT}:user/${name}`,
    unique_id: id,
  });
const instance = (id: string): DefendTarget =>
  readTarget({
    cloud: "aws",
    account: ACCT,
    region: "eu-central-1",
    type: "ec2.instance",
    arn: `arn:aws:ec2:eu-central-1:${ACCT}:instance/${id}`,
    instance_id: id,
  });
const entry = (principal: string): DefendTarget =>
  readTarget({
    cloud: "aws",
    account: ACCT,
    region: "eu-central-1",
    type: "eks.access_entry",
    arn: `arn:aws:eks:eu-central-1:${ACCT}:access-entry/prod/role/${ACCT}/x/1`,
    cluster: "prod",
    principal_arn: principal,
  });
const pod = (o: Record<string, Json> = {}): DefendTarget =>
  readTarget({
    cloud: "k8s",
    cluster_arn: `arn:aws:eks:eu-central-1:${ACCT}:cluster/prod`,
    kind: "Pod",
    namespace: "shop",
    name: "web-1",
    uid: "6f1c2a9e-1b2c-4d3e-8f9a-0b1c2d3e4f50",
    ...o,
  });

const SOURCES: ProtectedSources = {
  wardensec: ["AROAWARDENSECROLE00001", "AIDAWARDENSECUSER00001"],
  deploy: ["AROADEPLOYROLE0000001"],
  installer: ["AROAINSTALLERROLE0001"],
  customer: ["AROACUSTOMERPROTECT01"],
  breakglass: ["AROABREAKGLASSROLE001"],
  deploy_assumers: ["AROAADMINCANDEPLOY001"],
  instances: ["i-0123456789abcdef0"],
  buckets: ["wardensec-state-444455556666-prod"],
  k8s_uids: ["11111111-2222-4333-8444-555555555555"],
};
const SET = buildProtectedSet(SOURCES);

describe("the protected set", () => {
  it("protects an instance and bucket by id or ARN and a cluster object by UID", () => {
    const host = instance("i-0123456789abcdef0");
    const bucket = readTarget({
      cloud: "aws",
      type: "s3.bucket",
      account: ACCT,
      region: "global",
      bucket: "shop-assets",
      arn: "arn:aws:s3:::shop-assets",
    });
    const object = pod();
    for (const [target, ids] of [
      [host, [String(host.instance_id), String(host.arn)]],
      [bucket, [String(bucket.bucket), String(bucket.arn)]],
      [object, [String(object.uid)]],
    ] as const) {
      expect(identityPins(target)).toEqual(ids);
      for (const id of ids) expect(identityProtected(target, new Set([id]))).toBe(true);
      expect(identityProtected(target, new Set(["other"]))).toBe(false);
    }
  });
  it("protects the principal behind a cluster access entry even when only its ARN was signed", () => {
    const principal = `arn:aws:iam::${ACCT}:role/cluster-recovery`;
    const set = buildProtectedSet({ ...SOURCES, breakglass: [principal] });
    expect(judgeProtection(entry(principal), set, { principal_unique_id: "AROAOTHERADMIN000000" })).toBe(
      "protected_target",
    );
  });

  it("protects the principal behind a cluster access entry when only its unique id was signed", () => {
    const target = entry(`arn:aws:iam::${ACCT}:role/plain-name`);
    const ids = new Set(["AROAPROTECTED0000000"]);
    expect(identityProtected(target, ids, "AROAPROTECTED0000000")).toBe(true);
    expect(identityProtected(target, ids, "AROAOTHERADMIN000000")).toBe(false);
  });

  it("names every source, the deploy role's assumers among them", () => {
    expect([...PROTECTED_SOURCES].sort()).toEqual(Object.keys(SOURCES).sort());
  });

  it("refuses every protected principal by its unique id, whatever its name", () => {
    for (const id of [
      ...SOURCES.wardensec,
      ...SOURCES.deploy,
      ...SOURCES.installer,
      ...SOURCES.customer,
      ...SOURCES.breakglass,
      ...SOURCES.deploy_assumers,
    ]) {
      const t = id.startsWith("AROA") ? role("plain-name", id) : user("plain-name", id);
      expect(judgeProtection(t, SET, {})).toBe("protected_target");
    }
    expect(judgeProtection(role("ci-deployer", "AROAEXAMPLEROLEID0001"), SET, {})).toBeNull();
  });

  it("protects the root user and the access entries of protected principals", () => {
    expect(judgeProtection(entry(`arn:aws:iam::${ACCT}:root`), SET, {})).toBe("protected_target");
    expect(
      judgeProtection(entry(`arn:aws:iam::${ACCT}:role/admin`), SET, { principal_unique_id: "AROAADMINCANDEPLOY001" }),
    ).toBe("protected_target");
    expect(
      judgeProtection(entry(`arn:aws:iam::${ACCT}:role/app`), SET, { principal_unique_id: "AROAAPPROLE000000001" }),
    ).toBeNull();
    // An entry whose principal could not be resolved to an id cannot be shown unprotected.
    expect(judgeProtection(entry(`arn:aws:iam::${ACCT}:role/app`), SET, {})).toBe("protected_target");
  });

  it("protects Warden's instances, buckets, Kubernetes objects and the nodes they run on", () => {
    expect(judgeProtection(instance("i-0123456789abcdef0"), SET, {})).toBe("protected_target");
    expect(judgeProtection(instance("i-0fedcba9876543210"), SET, {})).toBeNull();
    const bucket = readTarget({
      cloud: "aws",
      account: ACCT,
      region: "global",
      type: "s3.bucket",
      arn: "arn:aws:s3:::wardensec-state-444455556666-prod",
      bucket: "wardensec-state-444455556666-prod",
    });
    expect(judgeProtection(bucket, SET, {})).toBe("protected_target");
    expect(judgeProtection(pod({ uid: "11111111-2222-4333-8444-555555555555" }), SET, {})).toBe("protected_target");
    const node = readTarget({
      cloud: "k8s",
      cluster_arn: `arn:aws:eks:eu-central-1:${ACCT}:cluster/prod`,
      kind: "Node",
      name: "ip-10-0-0-1",
      uid: "22222222-2222-4333-8444-555555555555",
    });
    expect(judgeProtection(node, SET, { node_instance_id: "i-0123456789abcdef0" })).toBe("protected_target");
    expect(judgeProtection(node, SET, { node_instance_id: "i-0fedcba9876543210" })).toBeNull();
  });
});

describe("squatting", () => {
  it("refuses a name that looks like ours on an id outside the signed set", () => {
    for (const name of ["Wardensec-Deploy", "wardensec-console", "WARDENSEC-x", "path/wardensec-reader"]) {
      expect(judgeProtection(role(name, "AROASQUATTER00000001"), SET, {})).toBe("squatted_name");
    }
    expect(judgeProtection(user("wardensec-ops", "AIDASQUATTER00000001"), SET, {})).toBe("squatted_name");
  });

  it("refuses a tag, label or annotation key that looks like ours, and a look-alike namespace", () => {
    expect(judgeProtection(instance("i-0fedcba9876543210"), SET, { marker_keys: ["Name", "wardensec-held"] })).toBe(
      "squatted_name",
    );
    expect(judgeProtection(instance("i-0fedcba9876543210"), SET, { marker_keys: ["WardenSec:owner"] })).toBe(
      "squatted_name",
    );
    expect(judgeProtection(pod(), SET, { marker_keys: ["app", "wardensec.example/quarantine"] })).toBe("squatted_name");
    expect(judgeProtection(pod({ namespace: "wardensec" }), SET, {})).toBe("squatted_name");
    expect(judgeProtection(pod(), SET, { marker_keys: ["app", "team"] })).toBeNull();
  });

  it("decides protection by id before looks, so a protected id is never reported as a squat", () => {
    expect(judgeProtection(role("Wardensec-Deploy", "AROADEPLOYROLE0000001"), SET, {})).toBe("protected_target");
  });
});
