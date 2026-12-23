import { describe, expect, it } from "vitest";
import { canonical } from "../policy/canonical.js";
import { FakeTransport } from "./__fixtures__/fake.js";
import { productionAuthorities as authorities, productionManifest as manifest } from "./artifacts.js";
import { denialOrder, type Handle } from "./contract.js";
import { emitAuthorityTable, emitManifest, readAuthorityTable, readManifest } from "./manifest-schema.js";
import { assertTrialOperations, TRY_READ_ACTIONS } from "./operations.js";
import type { PostQuantumReads } from "./pq-reads.js";
import { canonicalAttemptBytes, summarizeLedger } from "./receipts.js";
import { readWorkerBinding, readWorkerReport } from "./worker-schema.js";

describe("local read contract", () => {
  it("freezes the exact trial actions and rejects changes to every wire operation", () => {
    const admitted = manifest.operations.filter((op) => op.commands.includes("try"));
    expect(admitted.map(({ id }) => id)).toEqual(TRY_READ_ACTIONS.map(({ id }) => id));
    expect(admitted.filter((op) => op.phase === "inventory")).toHaveLength(13);
    expect(TRY_READ_ACTIONS.map(({ action }) => action).every((name) => /^(Get|List|Describe)/.test(name))).toBe(true);
    const first = admitted[0];
    if (!first) throw new Error("missing first operation");
    expect(() => assertTrialOperations([...admitted, { ...first, id: "sts.unlisted" }])).toThrow("TRIAL_OPERATION_SET");
    for (const op of manifest.operations) {
      expect(Object.isFrozen(op.wire)).toBe(true);
      expect(Object.isFrozen(op.commands)).toBe(true);
      const replace = (patch: object) => manifest.operations.map((row) => (row === op ? { ...row, ...patch } : row));
      expect(() => assertTrialOperations(replace({ commands: [] }))).toThrow("TRIAL_OPERATION_SET");
      for (const action of ["DeleteRole", "PutBucketPolicy", "StartQuery", "AssumeRole", "GetFederationToken"]) {
        expect(() => assertTrialOperations(replace({ wire: { ...op.wire, action } }))).toThrow("TRIAL_OPERATION_SET");
      }
    }
  });

  it("expresses the three shipped PQ read sets with stable, ordered operation IDs", () => {
    expect(manifest.operations.filter(({ phase }) => phase === "inventory")).toHaveLength(13);
    const ids = manifest.operations.map(({ id }) => id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const operation of manifest.operations) {
      expect(authorities.authorities.some(({ id }) => id === operation.authority)).toBe(true);
      for (const id of Object.values(operation.dependencies)) {
        expect(ids.indexOf(id)).toBeGreaterThanOrEqual(0);
        expect(ids.indexOf(id)).toBeLessThan(ids.indexOf(operation.id));
      }
    }
    expect(emitManifest(manifest)).toEqual(
      emitManifest({
        operations: manifest.operations,
        limits: manifest.limits,
        familyLimits: manifest.familyLimits,
        version: 1,
      }),
    );
    expect(emitManifest(manifest).sha256).not.toBe(emitAuthorityTable(authorities).sha256);
    expect(readManifest(emitManifest(manifest).bytes)).toEqual(manifest);
    expect(readAuthorityTable(emitAuthorityTable(authorities).bytes)).toEqual(authorities);
    expect(() => readManifest(Buffer.from(JSON.stringify(manifest)))).toThrow("noncanonical");
  });

  it("rejects unknown versions for canonical artifacts and the worker and report boundary", () => {
    expect(() => readManifest(Buffer.from(canonical({ ...manifest, version: 2 })))).toThrow();
    expect(() => readAuthorityTable(Buffer.from(canonical({ ...authorities, version: 2 })))).toThrow();
    const binding = {
      version: 1,
      command: "post-quantum",
      scope: { account: "000000000001", partition: "aws", region: "us-east-1" },
      release: {
        release: "fixture",
        manifestSha256: emitManifest(manifest).sha256,
        authoritySha256: emitAuthorityTable(authorities).sha256,
      },
    };
    expect(readWorkerBinding(binding)).toEqual(binding);
    expect(() => readWorkerBinding({ ...binding, version: 2 })).toThrow();
    const report = {
      ...binding,
      observedAt: "2026-01-01T00:00:00Z",
      attempts: [],
      localRefusals: [],
      receipts: [],
      checks: [],
    };
    const evidence = {
      release: binding.release,
      manifestSha256: binding.release.manifestSha256,
      manifest,
      admittedScopes: [readWorkerBinding(binding).scope],
      ledger: summarizeLedger([], []),
    };
    expect(readWorkerReport(Buffer.from(canonical(report)), evidence)).toEqual(report);
    expect(() => readWorkerReport(Buffer.from(canonical({ ...report, version: 2 })), evidence)).toThrow();
  });

  it("validates emitters before hashing, distinguishes nullable presence, and keeps code points exact", () => {
    const global = authorities.authorities.find((item) => item.region === null);
    if (!global) throw Error("missing global authority");
    const { region: _region, ...omitted } = global;
    for (const row of [omitted, { ...omitted, region: undefined }, { ...omitted, region: "" }]) {
      expect(() => emitAuthorityTable({ version: 1, authorities: [row] })).toThrow();
    }
    expect(
      readAuthorityTable(emitAuthorityTable({ version: 1, authorities: [global] }).bytes).authorities[0]?.region,
    ).toBeNull();
    const operation = manifest.operations.find(({ id }) => id === "pq.cloudfront.distributions");
    if (operation?.wire.protocol !== "rest-xml") throw Error("missing REST fixture");
    for (const body of [undefined, null, {}]) {
      expect(() =>
        emitManifest({ ...manifest, operations: [{ ...operation, wire: { ...operation.wire, body } }] }),
      ).toThrow();
    }
    const scope = { account: "000000000001", partition: "aws", region: "us-east-1" } as const;
    const first = {
      run: "é",
      manifestSha256: emitManifest(manifest).sha256,
      operation: "sts.identity",
      scope,
      ordinal: 1,
      parent: "",
      generation: 1,
      page: null,
      outcome: "complete" as const,
    };
    const second = { ...first, run: "e\u0301" };
    expect(canonicalAttemptBytes([first])).not.toEqual(canonicalAttemptBytes([second]));
    expect(JSON.parse(canonicalAttemptBytes([first]).toString())).toEqual([first]);
    expect(JSON.parse(canonicalAttemptBytes([second]).toString())).toEqual([second]);
  });

  it("rejects wrong manifest producers, unknown fields, duplicate names and reserved fields before activation", () => {
    const index = manifest.operations.findIndex(({ id }) => id === "pq.elbv2.listeners");
    const operation = manifest.operations[index];
    if (operation?.wire.protocol !== "query") throw Error("missing query fixture");
    const wire = operation.wire;
    const replace = (value: unknown) => ({
      ...manifest,
      operations: manifest.operations.map((row, position) => (position === index ? value : row)),
    });
    expect(() => emitManifest(replace({ ...operation, dependencies: { loadBalancer: "sts.identity" } }))).toThrow();
    for (const field of [
      { name: "Action", value: { literal: "ignored" } },
      { name: "PageSize", value: { literal: "ignored" } },
      { name: "Unexpected", value: { handle: "loadBalancer", field: "unknown" } },
      { name: "NextToken", value: { pageToken: true } },
    ]) {
      expect(() => emitManifest(replace({ ...operation, wire: { ...wire, form: [...wire.form, field] } }))).toThrow();
    }
  });

  it("replays opaque handles and a sanitized denial without sending any request", async () => {
    const scope = { account: "000000000001", partition: "aws", region: "us-east-1" } as const;
    const distribution = "fixture-handle" as Handle<"pq.cloudfront.distributions">;
    const list = { operation: "pq.cloudfront.distributions", input: {}, page: null } as const;
    const get = { operation: "pq.cloudfront.distribution", input: { parent: distribution }, page: null } as const;
    const manifestSha256 = emitManifest(manifest).sha256;
    const receipt = { scope, manifestSha256, attempted: 1, localRejections: 0 };
    const fake = new FakeTransport<PostQuantumReads>([
      {
        request: list,
        reply: {
          kind: "completed",
          projection: [{ distribution }],
          attempt: {
            run: "test",
            ordinal: 1,
            parent: "fixture",
            generation: 1,
            manifestSha256,
            operation: list.operation,
            scope,
            page: 1,
            outcome: "complete",
          },
          next: null,
          receipt: { ...receipt, operation: list.operation, completed: 1, pages: 1, outcome: "complete" },
        },
      },
      {
        request: get,
        reply: {
          kind: "failed",
          reason: "denied",
          attempt: {
            run: "test",
            ordinal: 2,
            parent: "fixture",
            generation: 1,
            manifestSha256,
            operation: get.operation,
            scope,
            page: null,
            outcome: "denied",
          },
          receipt: { ...receipt, operation: get.operation, completed: 0, pages: 0, outcome: "denied" },
        },
      },
    ]);
    expect(denialOrder).toEqual(["release", "phase", "operation", "scope", "input", "handle", "budget"]);
    await expect(fake.read(get)).rejects.toThrow("unexpected fixture invocation");
    await expect(fake.read(list)).resolves.toMatchObject({ projection: [{ distribution }] });
    await expect(fake.read(get)).resolves.toMatchObject({ kind: "failed", reason: "denied" });
    fake.assertConsumed();
    await expect(fake.read(list)).rejects.toThrow("unexpected fixture invocation");
  });
});

it.each(["authority", "family", "scope", "phase", "hostPhase"] as const)(
  "pins the trial %s on each control",
  (field) => {
    const controls = manifest.operations.filter((op) => op.commands.includes("try") && op.phase !== "inventory");
    expect(controls.map((op) => [op.id, op.authority, op.family, op.scope, op.phase, op.hostPhase])).toEqual([
      ["sts.identity", "sts", "control", "regional", "identity", undefined],
      ["sts.mfa", "sts", "control", "regional", "mfa", true],
    ]);
    for (const control of controls) {
      const change = {
        authority: "cloudfront",
        family: "classic",
        scope: "global",
        phase: "inventory",
        hostPhase: control.hostPhase ? undefined : true,
      };
      const changed = manifest.operations.map((op) => (op === control ? { ...op, [field]: change[field] } : op));
      expect(() => assertTrialOperations(changed)).toThrow("TRIAL_OPERATION_SET");
    }
  },
);
