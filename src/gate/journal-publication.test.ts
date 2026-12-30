import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import * as lambda from "../awslite/svc/lambda.js";
import { type DeploymentIntent, deploymentIntentSha256 } from "../install/deployment-intent.js";
import { MemoryGateStore } from "./__fixtures__/gate-store.js";
import { publishJournalRows } from "./journal-publication.js";
import { finishRecord, gateDecision, recordDecision, refuseRecord } from "./record-refusal.js";
import { readVerifiedApproval, readVerifiedDeployment } from "./verified-outcome.js";

const approval = "a".repeat(64);
const tuple: DeploymentIntent = {
  v: 2,
  account: "123456789012",
  region: "us-east-1",
  install_id: "abcd2345",
  target: { kind: "stack", name: "wardensec-hub" },
  parameters: {},
  code: {},
  release_sha256: "1".repeat(64),
  template_sha256: "2".repeat(64),
  before_sha256: "3".repeat(64),
  nonce: "4".repeat(64),
};
const applied = { record_sha256: approval, outcome: "applied" } as const;
const fakeOutcome = { approval, intents: [deploymentIntentSha256(tuple)] } as never;

describe("one publication boundary for deployment journal rows", () => {
  it("pins journal persistence to a typed draft and the evidence publisher", () => {
    const source = readFileSync(new URL("./reconcile.ts", import.meta.url), "utf8");
    const root = new URL("../", import.meta.url);
    const files = readdirSync(root, { recursive: true, encoding: "utf8", withFileTypes: true });
    const writes = files
      .filter((file) => file.isFile() && file.name.endsWith(".ts") && !file.name.endsWith(".test.ts"))
      .flatMap((file) =>
        [
          ...readFileSync(`${file.parentPath}/${file.name}`, "utf8").matchAll(/putIfAbsent\s*\(\s*journalKey\s*\(/g),
        ].map(() => file.name),
      );
    expect(writes).toEqual(["reconcile.ts"]);
    expect(source.match(/putIfAbsent\(journalKey\(k\), enc\(journal\)\)/g)).toHaveLength(1);
    expect(source).toContain('Omit<ReconcileJournal, "records">');
    expect(source).toContain("const { proposals, ...report } = draft;");
    expect(source).toContain("const records = await publishJournalRows(");
    expect(source).toContain("const result: PublishedJournal = { ...report, records };");
    const direct = readFileSync(new URL("./head-wiring.ts", import.meta.url), "utf8");
    const deploy = direct.slice(
      direct.indexOf("    async deploy(request) {"),
      direct.indexOf("    discard,\n    sweep:"),
    );
    expect(deploy).toContain('source: "direct-deploy"');
    expect(deploy).toContain("await publishJournalRows(");
    expect(deploy).toContain('if (rows[0]?.outcome !== "applied") return null;');
  });

  it("accounts for every Gate consumer of a negative deployment witness and its persistence path", () => {
    const root = new URL("./", import.meta.url);
    const consumers = readdirSync(root, { recursive: true, encoding: "utf8", withFileTypes: true })
      .filter(
        (f) =>
          f.isFile() &&
          f.name.endsWith(".ts") &&
          !f.name.endsWith(".test.ts") &&
          f.name !== "verified-outcome.ts" &&
          !f.parentPath.includes("__fixtures__"),
      )
      .filter((f) =>
        /\bnegative\b|\bmappedDeploymentRefusal\s*\(/.test(readFileSync(f.parentPath + "/" + f.name, "utf8")),
      );
    expect(consumers.map((f) => f.name)).toEqual(["head-wiring.ts"]);
    const source = readFileSync(new URL("./head-wiring.ts", import.meta.url), "utf8");
    expect(source.match(/\.negative\b/g)).toHaveLength(20);
    // Include raw access and destructuring: a new caller returning a code without using the mapper must fail too.
    // One read only asks whether an approval is closed, and one whether a return was refused. Neither returns a code.
    expect(source.match(/\bnegative\b/g)).toHaveLength(31);
    expect(source.match(/\.negative\b/g)).toHaveLength(20);
    const mappings = [
      ...source.matchAll(/const issue = mappedDeploymentRefusal\([\s\S]*?\);([\s\S]*?)(?=\n *\})/g),
    ].map((m) => m[1]?.trim());
    expect(mappings).toEqual([
      "return { plan_sha256, executed: false, refusal: issue.code, decidedBy: issue.decidedBy };",
      "return { plan_sha256, executed: false, refusal: issue.code, decidedBy: issue.decidedBy };",
      "await persistRecipientRefusal(state, issue, issue.decidedBy);",
      expect.stringMatching(
        /await persistRecipientRefusal\(currentState, issue, issue.decidedBy\);\s*else await recordRefusal\(currentState, request.approval_sha256, issue.code, issue.decidedBy\);/,
      ),
      expect.stringContaining("await recordRefusal(state, record, issue.code, issue.decidedBy);"),
      expect.stringContaining("await recordRefusal(state, approvalSha256, issue.code, issue.decidedBy);"),
      'return refused("deploy", issue.code, issue.detail);',
    ]);
    expect(source.match(/mappedDeploymentRefusal\(/g)).toHaveLength(mappings.length);
    expect(source).toContain("verifiesRefusal(observation.negative, approval, code, hash)");
    const health = readFileSync(new URL("./health-rollback.ts", import.meta.url), "utf8");
    expect(health).toContain("reported(d.code, d.decidedBy)");
    expect(health).toContain(
      'hold(back.code, "the install service could not return to the previous release", back.decidedBy)',
    );
  });
  it("writes no terminal decision for a bare refusal code", async () => {
    const store = new MemoryGateStore(() => 0);
    await expect(
      finishRecord(store, { record_sha256: approval, outcome: "refused", refusal: "GATE_PLAN_STALE" }),
    ).rejects.toThrow("missing refusal authority");
    expect(await recordDecision(store, approval)).toBeNull();
  });
  it("derives authority at both durable refusal writes and rejects caller-supplied authority", async () => {
    for (const priorApplied of [false, true]) {
      const store = new MemoryGateStore(() => 0);
      if (priorApplied) await finishRecord(store, applied);
      const write = vi.spyOn(store, "putIfAbsent");
      await expect(
        finishRecord(store, {
          record_sha256: approval,
          outcome: "refused",
          refusal: "GATE_PLAN_STALE",
          authority: "applier",
          proving_intent: "f".repeat(64),
        }),
      ).rejects.toThrow("derived");
      await refuseRecord(store, approval, "GATE_PLAN_STALE", true, gateDecision);
      const writes = write.mock.calls.map(([, bytes]) => JSON.parse(Buffer.from(bytes).toString()));
      expect(writes.length).toBeGreaterThan(0);
      expect(
        writes.every((r) => r.outcome === "refused" && r.authority === "gate" && r.proving_intent === undefined),
      ).toBe(true);
      expect(await recordDecision(store, approval)).toMatchObject({ authority: "gate", refusal: "GATE_PLAN_STALE" });
    }
  });

  it("keeps outcome issuance private to the authenticated evidence transport", () => {
    const root = new URL("../", import.meta.url);
    const names = [
      "readDeployment" + "IntentEvidence",
      "completeDeployment" + "Evidence",
      "intent" + "Proof",
      "approval" + "Proof",
      "negative" + "Proof",
    ];
    const pattern = new RegExp(`\\b(?:${names.join("|")})\\b`);
    const files = readdirSync(root, { recursive: true, encoding: "utf8", withFileTypes: true });
    for (const file of files) {
      if (!file.isFile() || !file.name.endsWith(".ts") || file.name === "verified-outcome.ts") continue;
      expect(readFileSync(`${file.parentPath}/${file.name}`, "utf8"), file.name).not.toMatch(pattern);
    }
  });

  it("rejects a plain applied row and a forged outcome even on the publication API", async () => {
    const groups = [{ source: "signed-parameters", rows: [applied] }] as const;
    expect(await publishJournalRows(groups)).not.toContainEqual(applied);
    expect(await publishJournalRows(groups, () => Promise.resolve(fakeOutcome))).not.toContainEqual(applied);
  });

  it("requires a closed failure witness even for a refusal already in history", async () => {
    const store = new MemoryGateStore(() => 0);
    await expect(refuseRecord(store, approval, "GATE_CHANGE_SET_FAILED", true, null)).rejects.toThrow(
      "could not verify that this deployment failed and its approval is closed",
    );
    expect(await recordDecision(store, approval)).toBeNull();
    for (const source of ["history", "refusals", "signed-parameters"] as const)
      expect(
        await publishJournalRows([
          { source, rows: [{ record_sha256: approval, outcome: "refused", refusal: "GATE_CHANGE_SET_FAILED" }] },
        ]),
      ).toEqual([]);
  });
  it("rejects locally assembled Lambda success on both readers", async () => {
    const hash = deploymentIntentSha256(tuple);
    const options = {
      region: tuple.region,
      credentials: () => ({ accessKeyId: "ASIAEXAMPLEEXAMPLE01", secretAccessKey: "test-secret" }),
      transport: (request: import("../awslite/http.js").HttpRequest) => {
        expect(request.path).toBe("/2015-03-31/functions/wardensec-applier/invocations");
        expect(JSON.parse(request.body.toString())).toMatchObject({ op: "outcome" });
        return Promise.resolve({
          status: 200,
          headers: {},
          body: Buffer.from(JSON.stringify({ outcome: "applied", approval_sha256: approval, intent_sha256: hash })),
        });
      },
    };
    // Replay the old public API, including its caller-controlled authenticated transport.
    // @ts-expect-error the reader accepts only a duration
    const witness = await readVerifiedApproval(options, approval, [hash], [tuple]);
    expect(witness).toBeNull();
    // @ts-expect-error the single-intent reader also owns its peer
    expect(await readVerifiedDeployment(options, approval, tuple)).toEqual({ status: "pending", evidence: null });
    expect(await publishJournalRows([{ source: "signed-parameters", rows: [applied] }], async () => witness)).toEqual(
      [],
    );
  });

  it("rejects misbound success, failure and submission admission from the authenticated peer", async () => {
    vi.stubEnv("AWS_REGION", tuple.region);
    const sdk = lambda.lambdaClient;
    const invoke = vi.fn();
    const peer = vi.spyOn(lambda, "lambdaClient").mockImplementation((options) => ({ ...sdk(options), invoke }));
    try {
      const hash = deploymentIntentSha256(tuple);
      for (const outcome of ["refused", "not-applied", "failed", "rolled-back"]) {
        invoke.mockResolvedValue(JSON.stringify({ outcome, approval_sha256: approval, intent_sha256: hash }));
        expect(await readVerifiedDeployment(5000, approval, tuple)).toEqual({ status: "pending", evidence: null });
      }
      for (const outcome of ["failed", "rolled-back", "not-applied"]) {
        invoke.mockResolvedValue(
          JSON.stringify({
            outcome,
            approval_sha256: approval,
            intent_sha256: hash,
            proof: {
              resource: `arn:aws:cloudformation:${tuple.region}:${tuple.account}:stack/${tuple.target.name}/1111`,
              token: "wardensec-0123456789abcdef",
            },
          }),
        );
        expect(await readVerifiedDeployment(5000, approval, tuple)).toEqual({ status: "pending", evidence: null });
      }
      for (const outcome of ["applied", "not-applied", "unobserved"]) {
        for (const fields of [
          {},
          { approval_sha256: "b".repeat(64), intent_sha256: hash },
          { approval_sha256: approval, intent_sha256: "c".repeat(64) },
        ]) {
          invoke.mockResolvedValue(JSON.stringify({ outcome, ...fields }));
          expect(await readVerifiedDeployment(30_000, approval, tuple)).toEqual({ status: "pending", evidence: null });
          expect(await readVerifiedApproval(30_000, approval, [hash], [tuple])).toBeNull();
        }
      }
      expect(invoke).toHaveBeenCalled();
    } finally {
      peer.mockRestore();
      vi.unstubAllEnvs();
    }
  });

  it.each(["signed-parameters", "recipient-changes"] as const)(
    "publishes the current refusal for %s over a cached success",
    async (source) => {
      const store = new MemoryGateStore(() => 0);
      await store.putIfAbsent(`gate/refusals/${approval}.json`, Buffer.from(JSON.stringify(applied)));
      const [refusal, concurrent] = await Promise.all([
        refuseRecord(store, approval, "GATE_PLAN_STALE", true, gateDecision),
        refuseRecord(store, approval, "GATE_PLAN_STALE", true, gateDecision),
      ]);
      expect(concurrent).toEqual(refusal);
      expect(await recordDecision({ get: (key) => store.get(key) }, approval)).toEqual(refusal);
      expect(refusal).toEqual({
        authority: "gate",
        record_sha256: approval,
        outcome: "refused",
        refusal: "GATE_PLAN_STALE",
        retry_nonce: expect.stringMatching(/^[A-Za-z0-9_-]{22}$/),
      });
      expect(
        await publishJournalRows([
          { source, rows: [applied] },
          { source: "refusals", rows: [refusal] },
          { source: "history", rows: [applied] },
        ]),
      ).toEqual([refusal]);
    },
  );
});
