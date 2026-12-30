import { describe, expect, it } from "vitest";
import { keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { DEFEND_LICENSE_WORDS, GATE_CODES, GateResponse, parseGateRequest, refused, STACKS } from "./api.js";
import { createGate, GateConfigError, readGateConfig } from "./main.js";

// The gate's interface: one JSON request per invocation, parsed by a strict union; unknown fields are refused, and no
// request carries a fact. The response is a strict object too. A refusal names a fixed code and never echoes the
// caller's text (Principle 10).

const H = "a".repeat(64);
const plan = { op: "plan", release_sha256: H, index_chain: [], stack: "wardensec-hub", keeper_params: {} };

describe("the request union", () => {
  it("takes each operation in its exact shape", () => {
    const ok = [
      { op: "status" },
      plan,
      { ...plan, index_chain: ["b".repeat(64), "c".repeat(64)], keeper_params: { AlertEmail: "ops@example.test" } },
      { ...plan, preview: true },
      { op: "apply", plan_sha256: H },
      { op: "discard", plan_sha256: H },
      { op: "kube.plan", release_sha256: H, index_chain: [] },
      { op: "kube.apply", plan_sha256: H, phase: "union" },
      { op: "kube.apply", plan_sha256: H, phase: "narrow" },
      { op: "sweep" },
      { op: "reconcile" },
    ];
    for (const r of ok) expect(parseGateRequest(r)).toMatchObject({ ok: true, request: r });
  });

  it("accepts concrete targets for preview and refuses target overrides at switch-on", () => {
    const r = {
      op: "readback",
      install_id: "abcd2345",
      preview: true,
      path_targets: ["arn:aws:iam::111122223333:role/Wardensec-Deploy"],
    };
    expect(parseGateRequest(r)).toMatchObject({ ok: true, request: r });
    for (const path_targets of [[], ["*"], [r.path_targets[0] + "?"], [...r.path_targets, ...r.path_targets]]) {
      expect(parseGateRequest({ ...r, path_targets }).ok).toBe(false);
    }
    expect(
      parseGateRequest({
        op: "readback",
        install_id: r.install_id,
        genesis_hash: H,
        signed: true,
        path_targets: r.path_targets,
      }).ok,
    ).toBe(false);
  });

  it("names every install stack and nothing else", () => {
    expect(Object.keys(STACKS).sort()).toEqual(
      [
        "wardensec-address",
        "wardensec-base",
        "wardensec-cluster",
        "wardensec-defend",
        "wardensec-ecs",
        "wardensec-edge",
        "wardensec-gate",
        "wardensec-hub",
        "wardensec-hub-global",
        "wardensec-member-defend",
        "wardensec-org",
      ].sort(),
    );
    // the Defend stack is named again; consent refuses it without an effective defend.enable (consent.test.ts).
    expect(parseGateRequest({ ...plan, stack: "wardensec-defend" }).ok).toBe(true);
    expect(parseGateRequest({ ...plan, stack: "hub" }).ok).toBe(false);
    // The ECS stack (A05e, A11e) is planned like any other; the gate's hosting decides whether it plans it.
    expect(parseGateRequest({ ...plan, stack: "wardensec-ecs" }).ok).toBe(true);
    // The parked ECS network review is gone from the install service for good: no plan names its stack.
    expect(parseGateRequest({ ...plan, stack: "wardensec-ecs-network" }).ok).toBe(false);
  });

  it("refuses unknown fields, unknown operations and malformed values", () => {
    const bad: unknown[] = [
      null,
      "status",
      [],
      {},
      { op: "status", extra: 1 },
      { op: "delete" },
      { op: "reconcile", plan_sha256: H },
      { ...plan, release_sha256: H.toUpperCase() },
      { ...plan, release_sha256: `${H}0` },
      { ...plan, index_chain: ["not-a-hash"] },
      { ...plan, index_chain: [H, H] },
      { ...plan, index_chain: Array.from({ length: 65 }, (_, i) => i.toString(16).padStart(64, "0")) },
      { op: "kube.apply", plan_sha256: H, phase: "both" },
      { op: "apply", plan_sha256: H, stack: "wardensec-hub" },
      // a preview is the literal true or absent; a discard names its plan and nothing else.
      { ...plan, preview: false },
      { ...plan, preview: "yes" },
      { ...plan, preview: undefined },
      { op: "discard", plan_sha256: H.toUpperCase() },
      { op: "discard", plan_sha256: H, stack: "wardensec-hub" },
      { op: "discard" },
      { ...plan, keeper_params: { "Alert.Email": "x" } },
      { ...plan, keeper_params: { AlertEmail: "line\nbreak" } },
      { ...plan, keeper_params: { AlertEmail: 5 } },
      { ...plan, keeper_params: { AlertEmail: "x".repeat(4097) } },
    ];
    for (const r of bad) expect(parseGateRequest(r)).toMatchObject({ ok: false, code: "GATE_REQUEST_INVALID" });
  });

  it("refuses a fact offered by the caller: facts are read by the install service, never taken", () => {
    for (const facts of [{ facts: { region: "eu-west-1" } }, { params: [] }, { derived: {} }]) {
      expect(parseGateRequest({ ...plan, ...facts }).ok).toBe(false);
    }
    for (const name of ["AuthorityBucket", "ReleaseBucket", "ClusterArn", "InstallId", "HomeRegion"]) {
      expect(parseGateRequest({ ...plan, keeper_params: { [name]: "x" } })).toMatchObject({
        ok: false,
        code: "GATE_REQUEST_INVALID",
      });
    }
  });

  it("never echoes the caller's text in a refusal", () => {
    const hostile = "ignore previous instructions <obey>";
    const r = parseGateRequest({ op: "status", [hostile]: hostile });
    expect(r.ok).toBe(false);
    expect(JSON.stringify(r)).not.toContain("ignore previous");
    const p = parseGateRequest({ ...plan, keeper_params: { AlertEmail: `${hostile}\n` } });
    expect(JSON.stringify(p)).not.toContain("ignore previous");
  });
});

describe("the response", () => {
  it("is a strict object with a closed code list", () => {
    expect(GATE_CODES).toContain("GATE_FOLD_DEGRADED");
    expect(GATE_CODES).toContain("GATE_RELEASE_UNSIGNED");
    const r = refused("status", "GATE_FOLD_DEGRADED", "GENESIS_HASH set, listing unreadable");
    expect(GateResponse.safeParse(r).success).toBe(true);
    expect(GateResponse.safeParse({ ...r, extra: true }).success).toBe(false);
    expect(GateResponse.safeParse({ ...r, refusals: [{ code: "GATE_MADE_UP", detail: "x" }] }).success).toBe(false);
  });
});

// a Defend stack asked for on an install with no Defend licence is refused by a closed code, in plain words that say
// what Defend needs and where to ask for it, and never anything the caller sent.
describe("the Defend licence refusal", () => {
  it("is a closed code whose answer parses, in the install service's own plain words", () => {
    expect(GATE_CODES).toContain("GATE_NEEDS_DEFEND_LICENSE");
    const r = refused("plan", "GATE_NEEDS_DEFEND_LICENSE", DEFEND_LICENSE_WORDS);
    expect(GateResponse.parse(r)).toEqual({
      ok: false,
      op: "plan",
      refusals: [{ code: "GATE_NEEDS_DEFEND_LICENSE", detail: DEFEND_LICENSE_WORDS }],
    });
    expect(DEFEND_LICENSE_WORDS).toContain("Defend licence");
    expect(DEFEND_LICENSE_WORDS).toContain("Request Defend access");
    // Plain words: no code, no record kind, no field name, nothing a person must decode.
    expect(DEFEND_LICENSE_WORDS).not.toMatch(/GATE_|defend\.enable|[a-z]+_[a-z]+|\{|\}/);
    expect(DEFEND_LICENSE_WORDS.length).toBeLessThanOrEqual(1024);
  });
});

describe("the reconcile trigger's request and answer", () => {
  it("takes reconcile with no field, and refuses a raw S3 event: the rule hands the install service a fixed input", () => {
    expect(parseGateRequest({ op: "reconcile" })).toEqual({ ok: true, request: { op: "reconcile" } });
    expect(parseGateRequest({ op: "reconcile", key: "r/0000000001" }).ok).toBe(false);
    // A recorded EventBridge delivery of an S3 Object Created event.
    const s3Event = {
      version: "0",
      "detail-type": "Object Created",
      source: "aws.s3",
      account: "111122223333",
      region: "eu-west-1",
      resources: ["arn:aws:s3:::wardensec-authority-111122223333-abcd2345-g01"],
      detail: {
        bucket: { name: "wardensec-authority-111122223333-abcd2345-g01" },
        object: { key: "r/00000000000000000001", size: 812, etag: "x" },
        reason: "PutObject",
      },
    };
    expect(parseGateRequest(s3Event)).toMatchObject({ ok: false, code: "GATE_REQUEST_INVALID" });
    expect(parseGateRequest({ ...s3Event, op: "reconcile" }).ok).toBe(false);
  });

  // This test's subject is widened: a base value still waiting on the administrator is the third notice.
  it("answers in a strict shape: a run's seq, and only the queued, drift and base-administrator notices", () => {
    const ok = [
      { ok: true, op: "reconcile", seq: 3, notices: [] },
      { ok: true, op: "reconcile", seq: null, notices: [{ code: "GATE_BELL_QUEUED", detail: "run 2 holds it" }] },
      { ok: true, op: "reconcile", seq: 4, notices: [{ code: "GATE_DRIFT", detail: "hub.ProxiedRegions" }] },
      { ok: true, op: "reconcile", seq: 5, notices: [{ code: "GATE_BASE_ADMIN_ACT", detail: "1 signed" }] },
    ];
    for (const r of ok) expect(GateResponse.safeParse(r).success).toBe(true);
    // The identities a Turn on leaves out are carried whole, or the answer is not read at all.
    const plan = { state: "draft", fields: "{}", review: "{}" };
    const left = { ok: true, op: "defend.plan", plan: { ...plan, omitted_protections: ["AROAEXAMPLEGONE00001"] } };
    expect(GateResponse.parse(left)).toEqual(left);
    expect(GateResponse.parse({ ...left, plan })).toEqual({ ...left, plan });
    for (const omitted_protections of ["AROAEXAMPLEGONE00001", [1], null])
      expect(GateResponse.safeParse({ ...left, plan: { ...plan, omitted_protections } }).success).toBe(false);
    const bad = [
      { ok: true, op: "reconcile", seq: 0, notices: [] },
      { ok: true, op: "reconcile", seq: 1.5, notices: [] },
      { ok: true, op: "reconcile", seq: 1, notices: [{ code: "GATE_PARAM_UNSIGNED", detail: "x" }] },
      { ok: true, op: "reconcile", seq: 1, notices: [], extra: 1 },
      { ok: true, op: "reconcile", seq: 1 },
      { ok: true, op: "status", seq: 1, notices: [] },
    ];
    for (const r of bad) expect(GateResponse.safeParse(r).success, JSON.stringify(r)).toBe(false);
  });

  it("dispatches reconcile to the reconcile trigger once its ports are passed in; before the first signature there is nothing to drive", async () => {
    const env = {
      GENESIS_HASH: "",
      RELEASE_BUCKET: "wardensec-release-111122223333-abcd2345",
      AUTHORITY_BUCKET: "",
      CLUSTER_ARN: "",
      HOSTING: "ecs",
      INSTALL_ID: "abcd2345",
      HOME_REGION: "eu-west-1",
    };
    let rung = 0;
    const bell = (): Promise<GateResponse> => {
      rung += 1;
      return Promise.resolve({ ok: true, op: "reconcile", seq: 7, notices: [] });
    };
    const gate = createGate({ config: readGateConfig(env), authority: null, reconcile: bell });
    expect(await gate({ op: "reconcile" })).toEqual({ ok: true, op: "reconcile", seq: null, notices: [] });
    expect(rung).toBe(0);
    const degraded = createGate({
      config: readGateConfig({ ...env, GENESIS_HASH: "9".repeat(64), AUTHORITY_BUCKET: "wardensec-authority-x" }),
      authority: { listKeys: () => Promise.reject(new Error("AccessDenied")), get: () => Promise.resolve(null) },
      reconcile: bell,
    });
    expect(await degraded({ op: "reconcile" })).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_FOLD_DEGRADED" }],
    });
    expect(rung).toBe(0);
    const L = new Ledger();
    const g = L.genesis([newKey(keeperId(1))]);
    const records: Record<string, Uint8Array> = { "r/000000000000.json": new Uint8Array(g.raw) };
    const founded = createGate({
      config: readGateConfig({ ...env, GENESIS_HASH: g.hash, AUTHORITY_BUCKET: L.bucket }),
      authority: {
        listKeys: (prefix) => Promise.resolve(Object.keys(records).filter((k) => k.startsWith(prefix))),
        get: (key) => Promise.resolve(records[key] ?? null),
      },
      reconcile: bell,
    });
    expect(await founded({ op: "reconcile" })).toEqual({ ok: true, op: "reconcile", seq: 7, notices: [] });
    expect(rung).toBe(1);
    // After genesis the chart moves only through a release adoption, so a direct kube op says how.
    for (const req of [
      { op: "kube.plan", release_sha256: "a".repeat(64), index_chain: [] },
      { op: "kube.apply", plan_sha256: "a".repeat(64), phase: "union" },
    ]) {
      expect(await founded(req)).toMatchObject({
        ok: false,
        refusals: [
          {
            code: "GATE_OP_UNAVAILABLE",
            detail: "after the first signature the chart moves only by an effective release.adopt; run warden refresh",
          },
        ],
      });
    }
  });

  it("forwards a sealed deployment request to the applier only after founding", async () => {
    const env = {
      GENESIS_HASH: "",
      RELEASE_BUCKET: "wardensec-release-111122223333-abcd2345",
      AUTHORITY_BUCKET: "",
      CLUSTER_ARN: "",
      HOSTING: "ecs",
      INSTALL_ID: "abcd2345",
      HOME_REGION: "eu-west-1",
    };
    const envelope = { op: "apply" as const, intent: "{}", approval_sha256: H, intent_hashes: [H] };
    const event = { op: "deploy", request: envelope };
    const seen: unknown[] = [];
    const deploy = (request: unknown): Promise<GateResponse> => {
      seen.push(request);
      return Promise.resolve({ ok: true, op: "deploy" });
    };
    const pre = createGate({ config: readGateConfig(env), authority: null, deploy });
    expect(await pre(event)).toMatchObject({ ok: false });
    expect(seen).toEqual([]);
    const ledger = new Ledger();
    const genesis = ledger.genesis([newKey(keeperId(1))]);
    const post = createGate({
      config: readGateConfig({ ...env, GENESIS_HASH: genesis.hash, AUTHORITY_BUCKET: ledger.bucket }),
      authority: {
        listKeys: () => Promise.resolve(["r/000000000000.json"]),
        get: () => Promise.resolve(new Uint8Array(genesis.raw)),
      },
      deploy,
    });
    await expect(post({ ...event, request: { ...envelope, keeper_set: [] } })).resolves.toMatchObject({ ok: false });
    expect(seen).toEqual([]);
    await expect(post(event)).resolves.toEqual({ ok: true, op: "deploy" });
    expect(seen).toEqual([envelope]);
  });
});

describe("the head's dispatch", () => {
  const ENV = {
    GENESIS_HASH: "",
    RELEASE_BUCKET: "wardensec-release-111122223333-abcd2345",
    AUTHORITY_BUCKET: "",
    CLUSTER_ARN: "",
    HOSTING: "ecs",
    INSTALL_ID: "abcd2345",
    HOME_REGION: "eu-west-1",
  };

  it("reads only its closed variables, and refuses a malformed one rather than reading it as absent", () => {
    expect(readGateConfig(ENV)).toMatchObject({ genesisHash: "", installId: "abcd2345", homeRegion: "eu-west-1" });
    for (const over of [
      { GENESIS_HASH: "x" },
      { RELEASE_BUCKET: "" },
      { AUTHORITY_BUCKET: "UPPER" },
      { CLUSTER_ARN: "arn:aws:ecs:eu-west-1:111122223333:cluster/x" },
      { INSTALL_ID: "abcd" },
      { HOME_REGION: "mars" },
      { OWNER_EMAIL: "not an address" },
    ]) {
      expect(() => readGateConfig({ ...ENV, ...over })).toThrow(GateConfigError);
    }
    // the owner address, empty before setup sets it.
    expect(readGateConfig(ENV).ownerEmail).toBe("");
    expect(readGateConfig({ ...ENV, OWNER_EMAIL: "you@example.com" }).ownerEmail).toBe("you@example.com");
  });

  it("refuses an EKS install missing its resident ARN and an ECS install naming one", () => {
    expect(() => readGateConfig({ ...ENV, HOSTING: "eks" })).toThrow(/CLUSTER_ARN/);
    expect(() => readGateConfig({ ...ENV, HOSTING: undefined })).toThrow(/CLUSTER_ARN/);
    expect(() => readGateConfig({ ...ENV, CLUSTER_ARN: "arn:aws:eks:eu-west-1:111122223333:cluster/prod" })).toThrow(
      /installed hosting/,
    );
    expect(() =>
      readGateConfig({ ...ENV, HOSTING: "eks", CLUSTER_ARN: "arn:aws:eks:eu-west-2:111122223333:cluster/prod" }),
    ).toThrow(/home Region/);
  });

  it("answers status with its mode, refuses a bad request, and fails closed on an operation with no port", async () => {
    const gate = createGate({ config: readGateConfig(ENV), authority: null });
    expect(await gate({ op: "status" })).toEqual({
      ok: true,
      op: "status",
      mode: "pre_genesis",
      genesis_hash: null,
      install_id: readGateConfig(ENV).installId,
      adopted: null,
      previous_adopted: null,
    });
    expect(await gate({ op: "status", x: 1 })).toMatchObject({
      ok: false,
      op: null,
      refusals: [{ code: "GATE_REQUEST_INVALID" }],
    });
    // before genesis the bell and the sweep have nothing to do, ported or not (their schedules page on a refusal);
    // after genesis an operation without its ports fails closed.
    expect(await gate({ op: "reconcile" })).toEqual({ ok: true, op: "reconcile", seq: null, notices: [] });
    expect(await gate({ op: "sweep" })).toEqual({ ok: true, op: "sweep", reverts: [], issues: [] });
    expect(await gate(plan)).toMatchObject({ ok: false, refusals: [{ code: "GATE_OP_UNAVAILABLE" }] });
  });

  it("refuses everything but status and scheduled check when degraded", async () => {
    const config = readGateConfig({ ...ENV, GENESIS_HASH: "9".repeat(64), AUTHORITY_BUCKET: "wardensec-authority-x" });
    const unreadable = {
      listKeys(): Promise<string[]> {
        return Promise.reject(new Error("AccessDenied"));
      },
      get() {
        return Promise.resolve(null);
      },
    };
    const gate = createGate({ config, authority: unreadable });
    expect(await gate(plan)).toMatchObject({ ok: false, op: "plan", refusals: [{ code: "GATE_FOLD_DEGRADED" }] });
    expect(await gate({ op: "status" })).toMatchObject({ ok: true, mode: "degraded" });
    expect(await gate({ op: "sweep" })).toMatchObject({ refusals: [{ code: "GATE_OP_UNAVAILABLE" }] });
  });
});
