import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { WindowWorld } from "../../src/install/__fixtures__/deploy-window.js";
import { bootstrapEstate, ESTATE_ACCOUNT } from "../../src/setup/__fixtures__/bootstrap-estate.js";
import { clientShaped } from "../../src/setup/__fixtures__/client-shaped.js";
import { gateChangesFor } from "../../src/setup/__fixtures__/gate-changes.js";
import { verifiedWith } from "../../src/setup/__fixtures__/verified.js";
import { readGateHubRow, runA06c, walkA06c } from "../../src/setup/a06c.js";
import { type Act, type ActId, type ActState, cursorFor, GATE_HUB_ROW } from "../../src/setup/act.js";
import { ACT, recordEntry } from "../../src/setup/act-record.js";
import { type A02Input, runA02 } from "../../src/setup/bootstrap/index.js";
import type { GateClient, GateResponse } from "../../src/setup/gate-client.js";
import { stateOf, verifyAct } from "../../src/setup/verify.js";
import { loadTemplate } from "../policy-docs.js";
import { A06c } from "./a06c.js";
import { buildCatalogue, catalogueIssues } from "./index.js";

// (wiring audit 2, B2 and B12): A02 creates wardensec-gate with AuthorityBucket empty and both bootstrap stacks with
// NodeRoleArn empty, and nothing else set them, so the gate stayed pre-genesis for good. On the fake estate A02 runs,
// then the hub and the cluster exist, then A06c sets the gate's two values and R0d reads them back. After genesis the
// act refuses: the gate carries the values itself.
//
// This suite's subject changed: the installer's session holds no stack write, so A06c asks the install gate, in its
// bootstrap window, to plan and apply its own stack (the gate's side is proven over its real handler in
// src/setup/walk.bootstrap.test.ts; here a recording gate applies what it was asked). The base is the account
// administrator's stack, which neither the gate nor the installer may change: A06c only reads that it names the role lent.

const enc = (s: string) => new TextEncoder().encode(s);
const BASE = enc("AWSTemplateFormatVersion: '2010-09-09'\nDescription: base\nResources: {}\n");
const GATE = readFileSync("infra/cloudformation/wardensec-gate.yaml");
const DEPLOY = enc("AWSTemplateFormatVersion: '2010-09-09'\nDescription: base deploy\nResources: {}\n");
const STORE = enc("AWSTemplateFormatVersion: '2010-09-09'\nDescription: release store\nResources: {}\n");
const SIGN_IN = enc("AWSTemplateFormatVersion: '2010-09-09'\nDescription: sign-in\nResources: {}\n");
const BOUNDARIES = enc("AWSTemplateFormatVersion: '2010-09-09'\nDescription: boundaries\nResources: {}\n");
const ZIP = enc("PK gate zip bytes");
const release = verifiedWith({
  "wardensec-base-sign-in.yaml": { bytes: SIGN_IN, delivery: ["inline"] },
  "wardensec-boundaries.yaml": { bytes: BOUNDARIES, delivery: ["inline"] },
  "wardensec-base.yaml": { bytes: BASE, delivery: ["inline"] },
  "wardensec-base-deploy.yaml": { bytes: DEPLOY, delivery: ["inline"] },
  "wardensec-release.yaml": { bytes: STORE, delivery: ["inline"] },
  "wardensec-gate.yaml": { bytes: GATE, delivery: ["bucket"] },
  "wardensec-gate.zip": { bytes: ZIP },
});
const FILES: Record<string, Uint8Array> = {
  "wardensec-base-sign-in.yaml": SIGN_IN,
  "wardensec-boundaries.yaml": BOUNDARIES,
  "wardensec-base.yaml": BASE,
  "wardensec-base-deploy.yaml": DEPLOY,
  "wardensec-release.yaml": STORE,
  "wardensec-gate.yaml": GATE,
  "wardensec-gate.zip": ZIP,
};
const ADMIN = `arn:aws:iam::${ESTATE_ACCOUNT}:role/Admin`;
const A02: A02Input = {
  release,
  read: (name) => FILES[name] ?? null,
  account: ESTATE_ACCOUNT,
  principalArn: ADMIN,
  base: {
    ConsoleHostname: "console.example.com",
    SigningHostname: "sign.example.com",
    InstallerTrust: "iam-role",
    InstallerPrincipals: ADMIN,
    NodeRoleArn: "",
  },
  gate: {
    ClusterName: "demo",
    ClusterSecurityGroupId: "sg-0123456789abcdef0",
    VpcId: "vpc-0123456789abcdef0",
    PrivateSubnetIds: "subnet-0123456789abcdef0",
    S3PrefixListId: "pl-6ea54007",
    OwnerEmail: "owner@example.com",
    NodeRoleArn: "",
  },
  drawInstallId: () => "abcd2345",
};
const BUCKET = `wardensec-authority-${ESTATE_ACCOUNT}-abcd2345-g01`;
const cluster = loadTemplate({
  name: "cluster",
  file: "infra/cloudformation/wardensec-cluster.yaml",
  map: { refs: {}, getAtts: {}, conditions: {} },
}) as {
  Parameters: Record<string, { Default?: string }>;
  Resources: Record<string, { Properties: { RoleName?: string } }>;
};
const NODE_ROLE = `arn:aws:iam::${ESTATE_ACCOUNT}:role/${cluster.Resources.NodeRole?.Properties.RoleName}`;
const BORROWED = `arn:aws:iam::${ESTATE_ACCOUNT}:role/platform-nodes`;

// Generate the release fixture before timing the install-service assertions.
const catalogue = buildCatalogue({ release: "v0.0.0-test" });

/** A02 has run, lending `lent` (or no) node role; A05 and A06 have made the cluster and the hub. */
async function afterA06(lent = "", clusterGiven = lent) {
  const e = bootstrapEstate();
  const a02 = await runA02(
    {
      aws: e.aws,
      window: new WindowWorld().port(),
      region: "us-east-1",
      confirm: async () => true,
      sleep: () => Promise.resolve(),
    },
    { ...A02, base: { ...A02.base, NodeRoleArn: lent }, gate: { ...A02.gate, NodeRoleArn: lent } },
  );
  expect(a02.state, JSON.stringify(a02)).toBe("done");
  e.stacks.set("wardensec-hub", {
    status: "CREATE_COMPLETE",
    parameters: {},
    outputs: { AuthorityBucketName: BUCKET },
  });
  e.stacks.set("wardensec-cluster", {
    status: "CREATE_COMPLETE",
    parameters: { NodeRoleArn: clusterGiven || (cluster.Parameters.NodeRoleArn?.Default ?? "") },
    outputs: { NodeInstanceRoleArn: clusterGiven || NODE_ROLE },
  });
  return e;
}

/** A gate that plans what it is asked and, on apply, sets the stack to exactly those values. */
function recordingGate(e: ReturnType<typeof bootstrapEstate>) {
  const sent: Record<string, unknown>[] = [];
  let asked: { stack: string; keeper_params: Record<string, string> } | null = null;
  const client: GateClient = clientShaped({
    executor: "gate",
    send(request): Promise<GateResponse> {
      return Promise.resolve(answer(request));
    },
  });
  function answer(request: unknown): GateResponse {
    const r = request as Record<string, unknown>;
    sent.push(r);
    if (r.op === "plan") {
      asked = { stack: String(r.stack), keeper_params: r.keeper_params as Record<string, string> };
      return {
        ok: true,
        op: "plan",
        plan: {
          v: 1,
          executor: "gate",
          plan_sha256: "a".repeat(64),
          stack: String(r.stack),
          change_set_arn: "arn:aws:cloudformation:eu-central-1:123456789012:changeSet/wd-gate-x/1",
          release_sha256: String(r.release_sha256),
          template: { file: `${String(r.stack)}.yaml`, raw_sha256: "b".repeat(64), matched: "raw" },
          params: [],
          changes_sha256: "c".repeat(64),
          changes: gateChangesFor(["AuthorityBucket", "NodeRoleArn"]).map(({ ResourceChange: c }) => ({
            action: c.Action,
            logical_id: c.LogicalResourceId,
            resource_type: c.ResourceType,
            replacement: c.Replacement,
          })),
          refusals: [],
        },
      };
    }
    if (r.op === "apply" && asked !== null) {
      const st = e.stacks.get(asked.stack);
      // The facts no request carries are the gate's own reads: the hub's bucket among them.
      const facts = { AuthorityBucket: e.stacks.get("wardensec-hub")?.outputs.AuthorityBucketName ?? "" };
      if (st !== undefined) st.parameters = { ...st.parameters, ...asked.keeper_params, ...facts };
      return { ok: true, op: "apply", change_set_arn: "arn", stack: asked.stack };
    }
    return { ok: false, code: "GATE_REQUEST_INVALID", detail: "no" };
  }
  return { sent, client };
}

const deps = (
  e: ReturnType<typeof bootstrapEstate>,
  typed = "A06c",
  ledger: "pre_genesis" | "genesis" = "pre_genesis",
) => {
  const said: string[] = [];
  const gate = recordingGate(e);
  return {
    said,
    sent: gate.sent,
    d: {
      aws: e.aws,
      gate: ledger === "pre_genesis" ? gate.client : null,
      releaseSha256: release.release_sha256,
      ask: async () => typed,
      say: (l: readonly string[]) => said.push(...l),
      sleep: () => Promise.resolve(),
    },
  };
};

describe("step A06c, the install service learns the hub", () => {
  it("sets the install service's AuthorityBucket and NodeRoleArn through the install service; the base lent no role and keeps none", async () => {
    const e = await afterA06();
    expect(await readGateHubRow(e.aws, new Date(0))).toMatchObject({ id: GATE_HUB_ROW, status: "needs_you" });
    const { d, said, sent } = deps(e);
    const callsBefore = e.aws.calls.length;
    const out = await walkA06c(d);
    expect(out).toMatchObject({
      state: "done",
      steps: [
        { stack: "wardensec-gate", state: "updated", set: ["AuthorityBucket", "NodeRoleArn"] },
        { stack: "wardensec-base", state: "already", set: ["NodeRoleArn"] },
      ],
    });
    expect(e.stacks.get("wardensec-gate")?.parameters).toMatchObject({
      AuthorityBucket: BUCKET,
      NodeRoleArn: NODE_ROLE,
    });
    // The base is not changed from here, and R0d reads it done: the walk moves on to A07.
    expect(e.stacks.get("wardensec-base")?.parameters.NodeRoleArn ?? "").toBe("");
    const r0d = await readGateHubRow(e.aws, new Date(0));
    expect(r0d).toMatchObject({ id: GATE_HUB_ROW, status: "done" });
    const acts = catalogue.acts as unknown as Act[];
    const before = new Set(
      acts
        .slice(
          0,
          acts.findIndex((a) => a.id === "A06c"),
        )
        .map((a) => a.id),
    );
    const state = new Map(acts.map((a): [ActId, ActState] => [a.id, before.has(a.id) ? "verified" : "pending"]));
    expect(cursorFor(acts, state).next).toBe("A06c");
    state.set("A06c", stateOf(await verifyAct(acts.find((a) => a.id === "A06c") as Act, async () => r0d)));
    expect(cursorFor(acts, state).next).toBe("A07");
    // Every other value is carried exactly as A02 set it, named explicitly in the plan request.
    expect(e.stacks.get("wardensec-gate")?.parameters).toMatchObject({ GateBootstrap: "yes", ClusterName: "demo" });
    expect(said.join("\n")).toContain(`wardensec-gate takes AuthorityBucket = ${BUCKET}`);
    expect(sent.map((r) => [r.op, r.stack ?? null])).toEqual([
      ["plan", "wardensec-gate"],
      ["apply", null],
    ]);
    expect(sent[0]?.release_sha256).toBe(release.release_sha256);
    expect(JSON.stringify(sent)).not.toContain("UsePreviousValue");
    // The facts are the gate's to read: the request carries none of them.
    expect(Object.keys(sent[0]?.keeper_params as object)).not.toContain("AuthorityBucket");
    expect(sent[0]?.keeper_params).toMatchObject({ NodeRoleArn: NODE_ROLE, ClusterName: "demo" });
    // The installer's session made no change set.
    expect(e.aws.calls.slice(callsBefore).filter((c) => !c.action.startsWith("Describe"))).toEqual([]);
  });

  it("resumes: a second run finds the install service's values in place and writes nothing", async () => {
    const e = await afterA06();
    await walkA06c(deps(e).d);
    const before = e.aws.calls.length;
    const second = deps(e);
    const again = await runA06c({ ...second.d, confirm: async () => true });
    expect(again).toMatchObject({
      state: "done",
      steps: [
        { stack: "wardensec-gate", state: "already", set: ["AuthorityBucket", "NodeRoleArn"] },
        { stack: "wardensec-base", state: "already", set: ["NodeRoleArn"] },
      ],
    });
    expect(second.sent).toEqual([]);
    expect(e.aws.calls.slice(before).filter((c) => !c.action.startsWith("Describe"))).toEqual([]);
  });

  it("holds the base to a borrowed role, and stops at the administrator's base when it does not name it", async () => {
    const lent = await afterA06(BORROWED);
    expect(await walkA06c(deps(lent).d)).toMatchObject({ state: "done" });
    expect(await readGateHubRow(lent.aws, new Date(0))).toMatchObject({ status: "done" });
    const unlent = await afterA06("", BORROWED);
    const out = await walkA06c(deps(unlent).d);
    expect(out).toMatchObject({ state: "refused", detail: expect.stringContaining("account administrator") });
    expect(unlent.stacks.get("wardensec-base")?.parameters.NodeRoleArn ?? "").toBe("");
    expect(await readGateHubRow(unlent.aws, new Date(0))).toMatchObject({ status: "needs_you" });
  });

  it("executes nothing on any other answer, and nothing before the hub and the cluster exist", async () => {
    const e = await afterA06();
    const no = deps(e, "yes");
    expect(await walkA06c(no.d)).toMatchObject({ state: "not_executed", stack: "wardensec-gate" });
    expect(no.sent.map((r) => r.op)).toEqual(["plan"]);
    const early = bootstrapEstate();
    expect(await walkA06c(deps(early).d)).toMatchObject({ state: "refused", detail: expect.stringContaining("A06") });
  });

  it("refuses after the first signature: the install service carries the values, and setup applies nothing from here", async () => {
    const e = await afterA06();
    const after = deps(e, "A06c", "genesis");
    const out = await walkA06c(after.d);
    expect(out).toMatchObject({ state: "refused", detail: expect.stringContaining("first signature") });
    expect(e.stacks.get("wardensec-gate")?.parameters.AuthorityBucket ?? "").toBe("");
    expect(after.sent).toEqual([]);
  });

  it("is in the catalog of record after A06b, verified by R0d, after the cluster and the hub", () => {
    expect(ACT.gateLearnsHub).toBe("A06c");
    expect(recordEntry("A06c")).toMatchObject({ status: "act", title: A06c.title });
    const ids = catalogue.acts.map((a) => a.id);
    expect(ids.indexOf("A06c")).toBe(ids.indexOf("A06b") + 1);
    expect(catalogue.acts.find((a) => a.id === "A06c")).toMatchObject({ verifiedBy: "R0d", kind: "local" });
    expect(catalogueIssues(catalogue).filter((i) => i.includes("A06c"))).toEqual([]);
  });
});
