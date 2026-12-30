import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import { footprintText } from "../../cli/footprint-view.js";
import { footprintSections } from "../../console/pages/footprint.js";
import { uninstallSections } from "../../console/pages/uninstall.js";
import { ADDRESS_HANDLE, eksRemovalScan } from "../../footprint/__fixtures__/uninstall.js";
import type { InstallInventory } from "../../footprint/record.js";
import type { UninstallPlan } from "../../footprint/uninstall-plan.js";
import { staysText, uninstallPlanLines } from "../../footprint/uninstall-plan.js";
import { readProgress } from "../../footprint/uninstall-progress.js";
import { saveProgress } from "../../footprint/uninstall-progress-write.js";
import { SURVIVOR_SENTENCES } from "../../footprint/uninstall-words.js";
import { RETIRE_STACK_ORDER } from "../../gate/retire/index.js";
import {
  EDGE_ALB,
  EDGE_LOG_BUCKET,
  RETIRED_IN_ORDER,
  STATE_BUCKET,
  uninstallEstate,
  VALIDATION_SETS,
  VALIDATION_ZONE,
} from "../../install/__fixtures__/uninstall-estate.js";
import { uninstallBucketPolicies } from "../../install/__fixtures__/uninstall-policy.js";
import { expectUninstallWrites, signedUninstallScope } from "../../install/__fixtures__/uninstall-writes.js";
import { readOnlyAws } from "../../install/checks/types.js";
import { WINDOW_CLOSURE_SETTLEMENT_MS } from "../../install/deploy-window.js";
import { INITIAL_EMBERS_DESCRIPTION, resetToken } from "../../install/embers.js";
import { isRemovalMutation } from "../../install/removal-evidence.js";
import { ValidationSnapshot } from "../../install/validation-records.js";
import { jsonAnswer } from "../../testing/__fixtures__/awslite-fake.js";
import { memoryNamesIo } from "../__fixtures__/retained-estate.js";
import { setupAws } from "../aws.js";
import { dnsChangeJournal } from "../dns-change-journal.js";
import { namesOfPlan, uninstallEntry } from "../uninstall-entry.js";
import { UNINSTALL_UPGRADE } from "../uninstall-words.js";
import { staysLines } from "./kept.js";
import { batchRecorder } from "./local-approval.js";
import { NAMES_FILE, type NameRow, nameAccepted, namesText } from "./names.js";
import { delegationWithdrawn } from "./parent-dns.js";
import { targetsJournal, UNINSTALL_STACKS } from "./targets.js";

// (wiring audit 2, B5): `warden uninstall` over its production composition. The readers are setup's own (the
// inventory from the state bucket, the hub stack, the Defend ledger), the ports are src/install/uninstall-ports.ts, and
// the retire functions are the gate's own createRetire and createRetireKube behind a Lambda endpoint. Only AWS is
// replaced (recorded SDK answers and an HTTP transport); the fold is a ledger a keeper signed.

const HUB_ACCOUNT = "111111111111";
const REGION = "us-east-1";
const NOW = Date.parse("2026-10-23T10:00:00Z");
const AUTHORITY_BUCKET = "wardensec-authority-111111111111-q2r3s4t5-g01";
const FOOTPRINT_PREFIX = "wardensec/q2r3s4t5/footprint/";
const removalDeletes = (e: ReturnType<typeof uninstallEstate>) =>
  e.deletes.filter((line) => !line.startsWith("kube controller removed "));

it.each([
  ["Admin", true, true, true, true],
  ["Wardensec-Installer", true, false, true, true],
  ["Wardensec-Gate-Retire", false, false, false, false],
  ["Wardensec-Gate-Retire-Kube", true, false, true, true],
  ["Wardensec-Deploy", false, false, false, true],
  ["Wardensec-Authority-Notary", true, false, true, true],
])("checks the shipped bucket denies for %s", (name, state, authority, spool, receipts) => {
  const install = "q2r3s4t5";
  const denied = uninstallBucketPolicies(HUB_ACCOUNT, install, () => true).denied;
  const role = `role/${name}`;
  expect(denied(role, "ListBucket", STATE_BUCKET)).toBe(state);
  expect(denied(role, "GetObjectVersion", AUTHORITY_BUCKET, "r/000000000000.json")).toBe(authority);
  expect(denied(role, "GetBucketObjectLockConfiguration", `wardensec-spool-${HUB_ACCOUNT}-${install}`)).toBe(spool);
  expect(
    denied(role, "DeleteObjectVersion", `wardensec-release-${HUB_ACCOUNT}-${install}`, "gate/create-receipts/one"),
  ).toBe(receipts);
});

function withTransport(estate: ReturnType<typeof uninstallEstate>, transport: typeof estate.transport) {
  return {
    ...estate,
    transport,
    get clock() {
      return estate.clock;
    },
    set clock(value) {
      estate.clock = value;
    },
  };
}

const settlementTime = new WeakMap<object, number>();
/** The end-to-end runs start from a withdrawal of the zone's delegation journaled long enough ago for caches to forget it. */
let seedDelegation = true;
const unseeded = (files: Map<string, { text: string; mode: number }>) =>
  [...files].filter(([path]) => !path.includes("/uninstall-batches/delegation-"));

async function run(
  e: ReturnType<typeof uninstallEstate>,
  typed: (prompt: string) => string,
  files = new Map<string, { text: string; mode: number }>(),
  useSetupFold = false,
  now = () => NOW,
  onLine?: (line: string) => void,
  options?: { confirmInstall?: string; preview?: true; onSleep?: (ms: number) => void },
) {
  const clockId = e.calls;
  e.clock = () => Math.max(now(), settlementTime.get(clockId) ?? 0);
  for (const zone of seedDelegation ? e.zones : []) {
    const journal = batchRecorder(memoryNamesIo(files), "/journal");
    if (journal.delegationWithdrawnAt?.(e.inventory.install_id, zone) == null)
      journal.recordDelegationWithdrawn?.(e.inventory.install_id, zone, NOW - 3 * 86_400_000, 172_800);
  }
  const printed: string[] = [];
  const asked: string[] = [];
  const callsStart = e.calls.length;
  const writesStart = e.otherWrites.length;
  let approved = options?.confirmInstall === e.inventory.install_id;
  const r = await uninstallEntry({
    ...options,
    aws: setupAws({ region: REGION, loader: e.loader }),
    readOnly: readOnlyAws({ region: REGION, loader: e.loader }),
    loader: e.loader,
    transport: e.transport,
    region: REGION,
    account: HUB_ACCOUNT,
    partition: "aws",
    caller: `arn:aws:sts::${HUB_ACCOUNT}:assumed-role/Admin/you`,
    ask: (q) => {
      asked.push(q);
      const answer = typed(q);
      approved = answer.trim().toLowerCase() === e.inventory.install_id;
      return Promise.resolve(answer);
    },
    print: (lines) => {
      printed.push(...lines);
      for (const line of lines) onLine?.(line);
    },
    now: e.clock,
    sleep: (ms) => {
      options?.onSleep?.(ms);
      if (ms === WINDOW_CLOSURE_SETTLEMENT_MS || ms === 900_000) settlementTime.set(clockId, e.clock() + ms);
      return new Promise<void>((resolve) => setImmediate(resolve));
    },
    ...(useSetupFold ? {} : { fold: e.fold }),
    journalDir: "/journal",
    namesIo: memoryNamesIo(files),
  });
  expectUninstallWrites([...e.calls.slice(callsStart), ...e.otherWrites.slice(writesStart)], approved, (write) =>
    signedUninstallScope(e, write),
  );
  const last = e.progress.at(-1);
  const progress = last === undefined ? null : readProgress(JSON.parse(last.slice(last.indexOf("\n") + 1)));
  return { r, printed, asked, progress };
}

// Serve canonical ledger bytes through the retirement API. The uninstall reader must verify both the
// chain and the active head before it can distinguish a printable act from an unfinished plan.
function containmentLedger(instance: string, cursor: boolean) {
  const request = JSON.parse(JSON.parse(readFileSync("src/verifier/__vectors__/records/00.json", "utf8")).text);
  const sha = (text: string) => createHash("sha256").update(text).digest("hex");
  const act_hash = cursor ? "e".repeat(64) : sha(`WDD1\0${canon(request.body)}`);
  const act = act_hash.slice(0, 12);
  const item = request.body.plan.items[0];
  const target_sha256 = sha(canon(item.target));
  const expires_at = "2026-10-09T13:00:00Z";
  const entry = {
    v: 1,
    seq: 0,
    prev_hash: "0".repeat(64),
    at: "2026-10-09T12:01:00Z",
    verifier_build: "b".repeat(64),
    authority_anchor: { head: "c".repeat(64), hash: "d".repeat(64), seq: 6, count: 7 },
    drill: false,
    act_hash,
    act,
    expires_at,
    ...(cursor
      ? {
          kind: "plan_cursor",
          cursor: {
            tranche: "now",
            n: 1,
            act: item.action,
            target_sha256,
            class: "standard",
            forward: item.binding.forward,
          },
        }
      : { kind: "accepted", request, matches_suggestion: false, t: { judge_ms: 40, hands_ms: 0, read_back_ms: null } }),
  };
  const hash = sha(canon(entry));
  const head = {
    v: 1,
    seq: 0,
    hash,
    paused: null,
    decided_index_sha256: sha(canon(cursor ? [] : [act_hash])),
    active: [{ act12: act, item: cursor ? 1 : 0, action: item.action, target_sha256, class: "standard", expires_at }],
  };
  const root = `wardensec/${instance}/defend/`;
  const records = new Map([
    [root + "head.json", canon(head)],
    [root + "ledger/000000000000.json", canon({ ...entry, hash })],
  ]);
  return { records, act, root };
}

it.each(["accepted", "plan cursor", "moving head", "next entry"] as const)(
  "reads a live Defend hold from the ledger (%s)",
  async (kind) => {
    const e = uninstallEstate({ ecs: {} });
    const { records, act, root } = containmentLedger(e.inventory.install_id, kind === "plan cursor");
    let heads = 0;
    let probedNext = false;
    const estate = withTransport(e, async (req) => {
      if (req.host === "lambda.us-east-1.amazonaws.com") {
        const input = JSON.parse(req.body.toString("utf8"));
        const reply = (data: unknown) => jsonAnswer({ ok: true, data }, 200, "application/json");
        if (input.op === "uninstall.holds.list") {
          const prefix = input.prefix;
          if (prefix === root + "head.json") heads++;
          const versionId = kind === "moving head" && heads >= 4 ? "replacement" : "original";
          const version = (key: string) => ({
            kind: "version",
            key,
            versionId,
            isLatest: true,
            lastModified: new Date(NOW),
            etag: "hold",
            size: records.get(key)?.length ?? 0,
            storageClass: "STANDARD",
          });
          const versions = [...records.keys()].filter((k) => k.startsWith(prefix)).map(version);
          if (prefix === root + "ledger/000000000001.json") {
            probedNext = true;
            if (kind === "next entry") {
              const first = JSON.parse(records.get(root + "ledger/000000000000.json") ?? "{}");
              const next = {
                v: 1,
                seq: 1,
                prev_hash: first.hash,
                at: "2026-10-09T12:02:00Z",
                verifier_build: first.verifier_build,
                authority_anchor: first.authority_anchor,
                drill: false,
                kind: "undone_externally",
                act: first.act,
                act_hash: first.act_hash,
              };
              records.set(prefix, canon({ ...next, hash: createHash("sha256").update(canon(next)).digest("hex") }));
              versions.push(version(prefix));
            }
          }
          return reply({ versions, keyMarker: null, versionMarker: null });
        }
        if (input.op === "uninstall.holds.get") {
          const text = records.get(input.key);
          if (!text) throw new Error("no such ledger entry");
          return reply({ bytes: Buffer.from(text).toString("base64"), etag: "hold" });
        }
      }
      return await e.transport(req);
    });
    const result = await run(estate, () => e.inventory.install_id);
    const text = result.printed.join("\n");
    expect(result.r.exit, text).toBe(1);
    expect(text).toContain("Defend is holding 1 item");
    expect(result.asked).toEqual([]);
    expect(removalDeletes(e)).toEqual([]);
    if (kind === "accepted") {
      expect(text).toContain(`warden defend undo --print ${act}`);
      expect(text).toContain("Contain role");
    } else expect(text).not.toContain("warden defend undo --print");
    if (kind === "moving head") expect(heads).toBeGreaterThanOrEqual(4);
    if (kind === "next entry") expect(probedNext).toBe(true);
    if (kind === "plan cursor") expect(text).toContain(act);
  },
);

it("includes the previous installation's fence in the completed removal report", async () => {
  const arn = `arn:aws:iam::${HUB_ACCOUNT}:policy/wardensec/Wardensec-Defend-Fence-eeee2345`;
  const e: ReturnType<typeof uninstallEstate> = uninstallEstate({
    ecs: {},
    historicalReads: {
      "iam:ListPolicies": () => ({ Policies: [{ Arn: arn }], IsTruncated: false }),
      "iam:GetPolicy": (input) => {
        if (input.PolicyArn !== arn) return e.windows.sdk()["iam:GetPolicy"]?.(input);
        return {
          Policy: { Arn: arn, PolicyId: "ANPA12345678901234567", AttachmentCount: 1, PermissionsBoundaryUsageCount: 0 },
        };
      },
      "iam:ListEntitiesForPolicy": (input) => ({
        PolicyRoles: input.PolicyUsageFilter === "PermissionsPolicy" ? [{ RoleName: "Held" }] : [],
        IsTruncated: false,
      }),
    },
  });
  const result = await run(e, () => e.inventory.install_id);
  expect(result.r.exit, result.printed.slice(-10).join("\n")).toBe(0);
  expect(result.printed.join("\n")).toContain(`aws iam detach-role-policy --role-name 'Held' --policy-arn '${arn}'`);
});

describe("warden uninstall, end to end", () => {
  it.each([true, false])("requires exact headless confirmation (%s)", async (matching) => {
    const e = uninstallEstate({ ecs: {} });
    const { r, asked, printed } = await run(
      e,
      () => {
        throw new Error("there is no terminal");
      },
      undefined,
      false,
      undefined,
      undefined,
      {
        confirmInstall: matching ? e.inventory.install_id : "badwrong",
      },
    );
    expect(asked).toHaveLength(0);
    expect(r.exit, printed.slice(-12).join("\n")).toBe(matching ? 0 : 1);
    expect(removalDeletes(e).length > 0).toBe(matching);
  });

  it("prints the gate's exact refreshed receipt expiry", async () => {
    const e = uninstallEstate({ ecs: {} });
    const at = NOW + 180_000;
    const { r, asked, printed } = await run(
      e,
      () => "",
      undefined,
      false,
      () => at,
      undefined,
      { preview: true },
    );
    expect(r.exit, printed.join("\n")).toBe(0);
    expect(asked).toHaveLength(0);
    expect(printed.join("\n")).toContain(new Date(at + 600_000).toISOString());
    expect(printed.join("\n")).toContain("two ACM validation CNAME records");
    expect(printed.join("\n")).toContain("console.wd.example.com and sign.wd.example.com");
    expect(e.previews).toHaveLength(1);
    expect(removalDeletes(e)).toHaveLength(0);
  });

  it("keeps the signed targets when the newer scan has an unread Region", async () => {
    const e = uninstallEstate({
      ecs: {},
      absentAtPreview: ["wardensec-defend"],
      written: (inv) => ({
        ...inv,
        unread: [
          {
            source: "stack",
            stack: "wardensec-member-audit",
            place: { account: HUB_ACCOUNT, region: "us-west-2" },
          },
        ],
      }),
    });
    const { r, printed } = await run(e, () => e.inventory.install_id);
    expect(r.exit, printed.join("\n")).toBe(0);
  });

  it("keeps the attempt capability out of every journal, provider write and displayed line", async () => {
    const estate = uninstallEstate();
    const files = new Map<string, { text: string; mode: number }>();
    let secret = "";
    const instrumented = withTransport(estate, async (request) => {
      const reply = await estate.transport(request);
      if (request.host.startsWith("lambda.") && JSON.parse(request.body.toString()).op === "uninstall.attempt.start")
        secret = JSON.parse(reply.body.toString()).data.token;
      return reply;
    });
    const { r, printed } = await run(instrumented, () => estate.inventory.install_id, files);
    expect(r.exit, printed.join("\n")).toBe(0);
    expect(secret.length).toBe(64);
    expect(printed.some((line) => line.includes("Removal attempts: 1."))).toBe(true);
    const outputs = [
      printed,
      [...files.values()],
      estate.progress,
      estate.attemptVersions,
      estate.otherWrites,
      estate.calls,
      estate.retireCalls,
      estate.uninstallCalls,
      estate.mails,
    ];
    // Assert a boolean so a failing test cannot print the capability in CI.
    expect(outputs.some((value) => JSON.stringify(value).includes(secret))).toBe(false);
    // Under load this took 13 s. It runs the full uninstall to observe which records and commands leave the client.
  }, 40_000);

  it.each(["EKS", "ECS"])(
    "completes signed %s uninstall in one run after a fifteen-minute writer drain",
    async (hosting) => {
      const e = uninstallEstate({ writerTimeout: 900, ...(hosting === "ECS" ? { ecs: {} } : {}) });
      const { r, asked, printed } = await run(e, () => e.inventory.install_id);
      expect(r, printed.slice(-6).join("\n")).toEqual({ exit: 0, code: null });
      expect(asked).toHaveLength(1);
      expect(printed.filter((line) => line.startsWith("Waiting until"))).toContain(
        "Waiting until 10:15 UTC for Warden's running functions to finish.",
      );
      expect(printed.join("\n")).toContain("Removal attempts: 2.");
      expect(e.stacks.size).toBe(0);
    },
  );

  it.each(["close", "restart"])("stops before any delete if another session wins the drain %s", async (stage) => {
    const e = uninstallEstate({ writerTimeout: 900 });
    let starts = 0;
    const instrumented = withTransport(e, async (request) => {
      if (request.host.startsWith("lambda.")) {
        const op = JSON.parse(request.body.toString()).op;
        if (op === "uninstall.attempt.start") starts++;
        if (stage === "close" && op === "uninstall.attempt.report")
          return jsonAnswer({
            ok: false,
            code: "RETIRE_ATTEMPT_REPLACED",
            detail: "This attempt was replaced by another session at 2026-10-23T10:10:00.000Z.",
          });
        if (stage === "restart" && op === "uninstall.attempt.start" && starts === 2)
          return jsonAnswer({
            ok: false,
            code: "RETIRE_ATTEMPT_LIVE",
            detail: "A removal attempt started at 2026-10-23T10:15:00.000Z and is still running.",
          });
      }
      return await e.transport(request);
    });
    const { r, printed } = await run(instrumented, () => e.inventory.install_id);
    expect(r.code).toBe("UNINSTALL_STEP_FAILED");
    expect(starts).toBe(stage === "close" ? 1 : 2);
    expect(printed.join("\n")).toContain(stage === "close" ? "RETIRE_ATTEMPT_REPLACED" : "RETIRE_ATTEMPT_LIVE");
    expect(e.receipts.size).toBe(2);
    expect(removalDeletes(e)).toEqual([]);
  });

  it("counts both attempts when the original session reports a failure and a fresh session resumes", async () => {
    const e = uninstallEstate({ interruptReceiptDrain: { once: true } });
    const files = new Map<string, { text: string; mode: number }>();
    const approve = () => e.inventory.install_id;
    expect((await run(e, approve, files)).r.exit).toBe(1);
    const resumed = await run(e, approve, files);
    expect(resumed.r.exit, resumed.printed.join("\n")).toBe(0);
    expect(resumed.printed.join("\n")).toContain("Removal attempts: 2.");
  });

  it.each(["eks", "ecs"])("shows the retiring parameters before approving signed %s removal", async (hosting) => {
    const e = uninstallEstate(hosting === "ecs" ? { ecs: {} } : {});
    const { printed } = await run(e, () => "cancel");
    for (const name of [
      "InstallId",
      "BootstrapPrincipalArn",
      "GateZipSha256",
      "GateTemplateSha256",
      "NodeRoleArn",
      "Retiring",
    ])
      expect(printed.join("\n")).toContain(name);
  });
  it("shows signed stack steps around the fake AWS deletion and the exact event readback", async () => {
    const e = uninstallEstate();
    const at = new Map<string, number>();
    const result = await run(
      e,
      () => e.inventory.install_id,
      new Map(),
      false,
      () => NOW,
      (line) => {
        if (line.startsWith("Starting step ")) expect(line).not.toMatch(/\b(removed|deleted|gone)\b/i);
        at.set(line, e.calls.length);
      },
    );
    expect(result.r.exit).toBe(0);
    const stacks = result.progress?.steps.filter((s) => s.action === "delete_stack" && s.status === "done") ?? [];
    expect(stacks.length).toBeGreaterThan(3);
    for (const step of stacks) {
      const start = [...at].find(([line]) => line.startsWith(`Starting step ${step.n}. `))?.[1] ?? -1;
      const finish = at.get(`Step ${step.n} finished.`) ?? -1;
      expect(start, step.target).toBeGreaterThanOrEqual(0);
      expect(finish).toBeGreaterThan(start);
      const calls = e.calls.slice(start, finish).filter((c) => String(c.input.StackName).includes(`/${step.target}/`));
      expect(
        calls.some((c) => c.action === "DescribeStackEvents"),
        step.target,
      ).toBe(true);
      if (step.by === "administrator")
        expect(calls.findIndex((c) => c.action === "DeleteStack")).toBeGreaterThanOrEqual(0);
    }
  });
  it("disclose the exact access log bucket before keeping it", async () => {
    const e = uninstallEstate();
    const { r, printed } = await run(e, () => e.inventory.install_id);
    expect(r.exit).toBe(0);
    const named = printed.findIndex((line) => line.includes(EDGE_LOG_BUCKET) && line.includes("Kept as the record"));
    const firstStep = printed.findIndex((line) => line.startsWith("Starting step "));
    expect(named).toBeGreaterThanOrEqual(0);
    expect(firstStep).toBeGreaterThan(named);
    expect(e.buckets.has(EDGE_LOG_BUCKET)).toBe(true);
  });
  it.each(["eks", "ecs"])("names and keeps the log bucket on %s after the edge stack was removed", async (hosting) => {
    const e = uninstallEstate({
      ...(hosting === "ecs" ? { ecs: {} } : {}),
      written: (inv) => ({ ...inv, rows: inv.rows.filter((r) => r.origin !== "stack:wardensec-edge") }),
      absentAtPreview: ["wardensec-edge"],
    });
    const card = await run(e, () => "cancel");
    expect(card.printed.join("\n")).toContain(EDGE_LOG_BUCKET);
    const result = await run(e, () => e.inventory.install_id);
    expect(result.r.code, result.printed.join("\n")).toBeNull();
    expect(e.buckets.get(EDGE_LOG_BUCKET)).toBe(3);
  });

  it.each(["gone", "contradictory", "protected", "unprotected"] as const)(
    "rechecks the approved load balancer on resume when %s",
    async (state) => {
      const e = uninstallEstate({
        ecs: {},
        missingAlb: state === "gone",
        ...(state === "contradictory" ? { albAttributes: ["true", "false"] } : {}),
      });
      let cut = true;
      const interrupted = withTransport(e, (request) => {
        if (cut && request.host.startsWith("lambda.") && JSON.parse(request.body.toString()).step === "stacks")
          throw new Error("interrupted");
        return e.transport(request);
      });
      const files = new Map();
      const approve = () => e.inventory.install_id;
      expect((await run(interrupted, approve, files)).r.code).toBe("UNINSTALL_STEP_FAILED");
      cut = false;
      if (state === "protected") e.protectedOn.add(EDGE_ALB);
      const result = await run(interrupted, approve, files);
      const blocked = state === "contradictory" || state === "protected";
      expect(result.r.code, result.printed.join("\n")).toBe(blocked ? "UNINSTALL_STEP_FAILED" : null);
      expect(e.stacks.has("wardensec-edge")).toBe(blocked);
      expect(e.calls.filter((c) => c.action === "DescribeLoadBalancerAttributes").at(-1)?.input.LoadBalancerArn).toBe(
        EDGE_ALB,
      );
    },
  );

  it("rescans after the original machine's final proof failed", async () => {
    const options: { provisioningTag?: "stray" } = { provisioningTag: "stray" };
    const e = uninstallEstate(options),
      files = new Map();
    expect((await run(e, () => e.inventory.install_id, files)).r.code).toBe("UNINSTALL_PROOF_FAILED");
    delete options.provisioningTag;
    const again = await run(e, () => e.inventory.install_id, files);
    expect(again.r.code).toBeNull();
    const live = again.printed.filter((l) => /^(Earlier removal record|Starting step)/.test(l));
    expect(live[0]).toMatch(/^Earlier removal record/);
    expect(live.at(-1)).toMatch(/^Starting step .*Search/);
  });
  it.each(["wd-AdvisoriesBucket", "wardensec-release-111111111111-q2r3s4t5"])(
    "checks completed work on %s against S3 before retrying proof",
    async (bucket) => {
      const options: { provisioningTag?: "stray" } = { provisioningTag: "stray" };
      const e = uninstallEstate(options),
        files = new Map();
      const approve = () => e.inventory.install_id;
      expect((await run(e, approve, files)).r.code).toBe("UNINSTALL_PROOF_FAILED");
      e.buckets.set(bucket, 3);
      delete options.provisioningTag;
      const again = await run(e, approve, files);
      expect(again.r.code).toBe("UNINSTALL_STEP_FAILED");
      expect(again.printed.join(" ")).toContain("Could not verify completion");
      expect(again.progress?.state).toBe("proof_failed");
      expect(e.buckets.get(bucket)).toBe(3);
    },
  );
  it("proves a completed EKS cleanup on resume, including the kept grants and owned dependants", async () => {
    const e = uninstallEstate();
    const files = new Map();
    const approve = () => e.inventory.install_id;
    const interrupted = withTransport(e, (req) => {
      if (req.host.startsWith("lambda.") && JSON.parse(req.body.toString()).step === "stacks")
        throw new Error("interrupted");
      return e.transport(req);
    });
    expect((await run(interrupted, approve, files)).r.code).toBe("UNINSTALL_STEP_FAILED");
    expect(e.kube.has("Role/retire") && e.kube.has("RoleBinding/retire")).toBe(true);
    const replica = "ReplicaSet/wardensec-console-1";
    e.kube.add(replica);
    const before = [...e.deletes];
    const probeSessions: (string | undefined)[] = [];
    const traced = withTransport(e, async (req) => {
      const response = await e.transport(req);
      if (req.host.startsWith("sts.")) {
        // Only the uninstall operation gets the pinned manifest family. Mark its issued session
        // so the resume probe proves which credentials actually signed the request.
        const policy = new URLSearchParams(req.body.toString()).get("Policy");
        if (policy?.includes("/uninstall/manifests/"))
          return {
            ...response,
            body: Buffer.from(
              response.body.toString().replace(/<SessionToken>[^<]+/, "<SessionToken>uninstallsessionexample"),
            ),
          };
      }
      if (req.host.startsWith("lambda.") && JSON.parse(req.body.toString()).step === "verify-cluster")
        probeSessions.push(req.headers["x-amz-security-token"]);
      return response;
    });
    expect((await run(traced, approve, files)).r.code).toBe("UNINSTALL_STEP_FAILED");
    expect(probeSessions).toEqual(["uninstallsessionexample"]);
    expect(e.retireCalls.at(-1)?.step).toBe("verify-cluster");
    expect(e.deletes).toEqual(before);
    e.kube.delete(replica);
    const resumed = await run(e, approve, files);
    expect(resumed.r.code, resumed.printed.join("\n")).toBeNull();
    expect(e.stacks.size).toBe(0);
  });

  it("resumes on a fresh machine after dependants disappear", async () => {
    const options = { keepDependants: true, fullWorkloads: true };
    const e = uninstallEstate(options);
    expect((await run(e, () => e.inventory.install_id)).r.code).toBe("UNINSTALL_STEP_FAILED");
    options.keepDependants = false;
    expect((await run(e, () => e.inventory.install_id)).r.code).toBeNull();
  });
  it("refuses an older clean observation over a newer failed scan", async () => {
    const a = uninstallEstate(),
      b = uninstallEstate({ provisioningTag: "stray" });
    const clean = (await run(a, () => a.inventory.install_id)).progress;
    const failed = (await run(b, () => b.inventory.install_id)).progress;
    if (!clean || !failed) throw new Error("missing command progress");
    const old = { ...failed, updated_at: "2026-10-23T10:01:00Z" };
    await expect(
      saveProgress(
        { ...clean, uninstall_id: old.uninstall_id },
        {
          put: (condition) => ("IfNoneMatch" in condition ? Promise.reject(Error("exists")) : Promise.resolve()),
          read: async () => ({ body: Buffer.from(JSON.stringify(old)), etag: '"abc"' }),
          lost: () => true,
        },
      ),
    ).rejects.toThrow();
  });
  it("scans again when a conditional final proof write loses a race", async () => {
    const options: { provisioningTag?: "stray"; raceProof(): boolean } = {
      raceProof() {
        if (options.provisioningTag) return false;
        options.provisioningTag = "stray";
        return true;
      },
    };
    const e = uninstallEstate(options);
    const { progress, r } = await run(e, () => e.inventory.install_id);
    expect(r.code).toBe("UNINSTALL_PROOF_FAILED");
    expect(progress?.proof?.stray).toBe(1);
  });
  it.each(["eks", "ecs"])("refuses an altered %s release update before executing it", async (hosting) => {
    const e = uninstallEstate({
      ...(hosting === "ecs" ? { ecs: {} } : {}),
      retiringPreview: () => [{ ParameterKey: "Retiring", ParameterValue: "no" }],
    });
    const { r, printed } = await run(e, () => e.inventory.install_id);
    expect(r.exit).toBe(1);
    expect(printed.join(" ")).toContain("release change set parameters differ");
    expect(e.calls.filter((c) => c.action === "ExecuteChangeSet").map((c) => c.input.StackName)).toEqual([
      e.stackIdOf("wardensec-edge"),
    ]);
  });
  it.each(["eks", "ecs"])("resumes %s after losing the grouped stack report after hub deletion", async (hosting) => {
    const e = uninstallEstate(hosting === "ecs" ? { ecs: {} } : {});
    const files = new Map();
    const store = e.progress.push.bind(e.progress);
    e.progress.push = (...versions) => {
      if (!e.stacks.has("wardensec-hub")) throw new Error("progress store unavailable");
      return store(...versions);
    };
    const approve = () => e.inventory.install_id;
    expect((await run(e, approve, files)).r.code).toBe("UNINSTALL_PROGRESS_UNWRITTEN");
    expect(e.stacks.has("wardensec-hub")).toBe(false);
    expect([...files.keys()].some((path) => path.endsWith("/uninstall-complete-wardensec-address"))).toBe(true);
    e.progress.push = store;
    const resumed = await run(e, approve, files);
    expect(resumed.r.code, resumed.printed.join("\n")).toBeNull();
    expect(e.stacks.size).toBe(0);
    expect(e.deletes.filter((line) => line === "retire stack wardensec-address")).toHaveLength(1);
  });

  it("records every attributed stack deletion after the hub cut", async () => {
    const e = uninstallEstate({ cutAfterHub: true });
    const { progress, printed } = await run(e, () => e.inventory.install_id);
    expect(printed.find((line) => line.startsWith("Stacks confirmed removed:"))).toContain("wardensec-hub");
    expect(printed.find((line) => line.startsWith("Stack removals not started:"))).toContain("wardensec-base");
    if (!progress) throw new Error("missing command progress");
    expect(e.deletes).toContain("retire stack wardensec-hub");
    for (const step of progress.steps.filter(
      (s) => s.action === "delete_stack" && e.deletes.includes("retire stack " + s.target),
    ))
      expect(step.status, step.target).toBe("done");
  });
  it.each([
    ["stray", "proof_failed"],
    ["denied", "proof_not_read"],
  ] as const)("does not finish when the provisioning tag search answers %s", async (provisioningTag, state) => {
    const e = uninstallEstate({ provisioningTag });
    const { progress, r } = await run(e, () => e.inventory.install_id);
    expect(progress?.state).toBe(state);
    expect(r.exit).toBe(1);
  });
  it.each(["emptyPage", "validationError"] as const)("reports %s as an unread hub", async (hubRead) => {
    const e = uninstallEstate({ hubRead });
    const { r, printed, asked } = await run(e, () => e.inventory.install_id);
    expect(r).toEqual({ exit: 1, code: "UNINSTALL_NOT_READ" });
    expect(printed.join("\n")).toContain("cloudformation:DescribeStacks on wardensec-hub");
    expect(asked).toEqual([]);
    expect(e.deletes).toEqual([]);
  });
  it("creates the first progress record before any progress read and stops if the next read is denied", async () => {
    const reads: string[] = [];
    const e = uninstallEstate({
      denyRead: (action, input) => {
        if (action !== "GetObject" || !String(input.Key).endsWith("/progress.json")) return false;
        reads.push(String(input.Key));
        return true;
      },
    });
    const { r, printed } = await run(e, () => e.inventory.install_id);
    expect(r.code).toBe("UNINSTALL_PROGRESS_UNWRITTEN");
    expect(printed.join(" ")).toContain("Could not check the stored uninstall progress.");
    expect(e.progress).toHaveLength(1);
    expect(reads).toEqual([e.progress[0]?.split("\n")[0]]);
    expect(removalDeletes(e)).toEqual([]);
  });

  it("removes the verified applied EKS chart even after a later adoption", async () => {
    const e = uninstallEstate({ chartRelease: "b".repeat(64) });
    expect(e.inventory.rows.some((r) => r.origin === "chart")).toBe(false);
    const { r, printed } = await run(e, () => {
      expect(e.uninstallCalls.some((call) => call.op === "uninstall.kubernetes")).toBe(true);
      return e.inventory.install_id;
    });
    expect(r.exit, printed.join("\n")).toBe(0);
    expect(e.retireCalls[0]?.kube_objects).toContain(
      "prod/Deployment/wardensec/wardensec-console/Deployment--wardensec-console",
    );
    expect(e.deletes.indexOf("retire kube Deployment wardensec-console")).toBeGreaterThanOrEqual(0);
    expect(e.deletes.indexOf("retire kube Deployment wardensec-console")).toBeLessThan(
      e.deletes.findIndex((line) => line.startsWith("retire stack")),
    );
  });

  it.each([
    [{ kubeUnread: true }, "The install service could not verify live Kubernetes metadata"],
    [{ renderUnread: true }, "The install service could not verify the applied chart render"],
  ] as const)("refuses unread EKS evidence without prompting or draining receipts", async (options, reason) => {
    const e = uninstallEstate(options);
    const { r, printed, asked } = await run(e, () => e.inventory.install_id);
    expect(r.code).toBe("UNINSTALL_NOT_READ");
    expect(printed.join(" ")).toContain("The installed chart and its live Kubernetes identities could not be read");
    expect(printed.join(" ")).toContain(reason);
    expect(printed.join(" ")).not.toMatch(/ignore earlier steps|fake-fixture-token/);
    expect(asked).toEqual([]);
    expect(e.deletes).toEqual([]);
    expect(e.uninstallCalls.some((call) => call.op === "uninstall.receipts")).toBe(false);
    expect(e.progress).toEqual([]);
  });

  it("keeps the same-name Deployment replaced after approval", async () => {
    const e = uninstallEstate();
    const files = new Map<string, { text: string; mode: number }>();
    const { r, printed } = await run(
      e,
      () => {
        e.kubeUids.set("Deployment/wardensec-console", "different-uid");
        return e.inventory.install_id;
      },
      files,
    );
    expect(r.code).toBe("UNINSTALL_STEP_FAILED");
    expect(printed.join(" ")).toContain("Deployment wardensec-console was replaced since approval");
    expect(e.kube.has("Deployment/wardensec-console")).toBe(true);
    expect(e.kubePolicies).toEqual([]);
    expect(e.deletes.some((line) => line.startsWith("retire stack"))).toBe(false);
    const retry = await run(e, () => e.inventory.install_id, files);
    expect(retry.r.code).toBe("UNINSTALL_STEP_FAILED");
    expect(retry.printed.join(" ")).toContain("Deployment wardensec-console was replaced since approval");
    expect(e.kubePolicies).toEqual([]);
  });

  it("drains the approved workloads before deleting their controllers", async () => {
    const e = uninstallEstate({ fullWorkloads: true });
    const { r, printed } = await run(e, () => e.inventory.install_id);
    expect(e.kubePolicies).toContain("Foreground");
    expect(r.exit, printed.join("\n")).toBe(0);
    expect(e.kube.has("Namespace")).toBe(true);
    const stack = e.deletes.findIndex((line) => line.startsWith("retire stack"));
    const replica = e.deletes.indexOf("kube controller removed ReplicaSet/wardensec-console-1");
    const pod = e.deletes.indexOf("kube controller removed Pod/wardensec-console-1-a");
    expect(replica).toBeGreaterThanOrEqual(0);
    expect(pod).toBeGreaterThan(replica);
    expect(e.deletes.indexOf("retire kube Deployment wardensec-console")).toBeGreaterThan(pod);
    expect(stack).toBeGreaterThan(pod);
  });

  it("refuses cleanup until the remaining Pod stops and resumes without deleting twice", async () => {
    const options = { keepDependants: true, fullWorkloads: true };
    const e = uninstallEstate(options);
    const files = new Map<string, { text: string; mode: number }>();
    const { r, printed, progress } = await run(e, () => e.inventory.install_id, files);
    expect(r.code).toBe("UNINSTALL_STEP_FAILED");
    expect(printed.join(" ")).toContain("RETIRE_WRITER_UNVERIFIED");
    expect(printed.join(" ")).toContain("pods/wardensec-console-1-a");
    expect(e.kube.has("Deployment/wardensec-console")).toBe(true);
    expect(e.kube.has("Role/gate")).toBe(true);
    expect(e.kube.has("ReplicaSet/wardensec-console-1")).toBe(true);
    expect(e.kube.has("Pod/wardensec-console-1-a")).toBe(true);
    expect(e.stacks.has("wardensec-cluster")).toBe(true);
    expect(e.receipts.size).toBe(2);
    expect(removalDeletes(e)).toEqual([]);
    expect(progress?.steps.filter((step) => step.status === "done").map((step) => step.action)).toEqual([
      "confirm_decommission",
    ]);
    options.keepDependants = false;
    const retry = await run(e, () => e.inventory.install_id, files);
    expect(retry.r.exit, retry.printed.join("\n")).toBe(0);
    expect(e.deletes.filter((line) => line === "retire kube Deployment wardensec-console")).toHaveLength(1);
    expect(e.kube.has("Pod/wardensec-console-1-a")).toBe(false);
  });

  it("names gone and standing objects when a later approved delete fails", async () => {
    const e = uninstallEstate({ fullWorkloads: true, refusedKubeDelete: "Role/gate" });
    const { r, printed } = await run(e, () => e.inventory.install_id);
    expect(r.code).toBe("UNINSTALL_STEP_FAILED");
    expect(printed).toContain("Already gone: Deployment wardensec-console");
    expect(printed).toContain("Still present: Role gate");
    expect(e.kube.has("Role/gate")).toBe(true);
    expect(e.kube.has("Deployment/wardensec-console")).toBe(false);
    expect(e.stacks.has("wardensec-hub")).toBe(true);
  });

  it("keeps a replacement and the other workloads when retrying an unverified freeze", async () => {
    const options = { keepDependants: true, fullWorkloads: true };
    const e = uninstallEstate(options);
    const files = new Map<string, { text: string; mode: number }>();
    const approve = () => e.inventory.install_id;
    expect((await run(e, approve, files)).r.code).toBe("UNINSTALL_STEP_FAILED");
    options.keepDependants = false;
    e.kube.add("Deployment/wardensec-console");
    e.kubeUids.set("Deployment/wardensec-console", "replacement");
    const before = e.deletes.length;
    const retry = await run(e, approve, files);
    expect(retry.r.code).toBe("UNINSTALL_STEP_FAILED");
    expect(e.kube.has("Deployment/wardensec-lane")).toBe(true);
    expect(retry.printed).toContain(
      "Kept Kubernetes resources: Deployment wardensec-console was replaced since approval.",
    );
    expect(e.deletes.length).toBe(before);
  });

  it("shows late Defend stacks by ID and removes cluster access before the executor and verifier", async () => {
    const e = uninstallEstate({
      lateExecutor: true,
      written: (inv) => ({ ...inv, rows: inv.rows.filter((r) => r.origin !== "stack:wardensec-defend") }),
    });
    const { r, printed } = await run(e, () => e.inventory.install_id);
    expect(r, printed.join("\n")).toEqual({ exit: 0, code: null });
    for (const name of ["wardensec-member-defend", "wardensec-defend"])
      expect(printed.some((line) => line.includes(`Delete stack ${name} ${e.stackIdOf(name)}`))).toBe(true);
    const deleted = e.deletes.filter((s) => s.startsWith("retire stack ")).map((s) => s.slice(13));
    expect(deleted.filter((name) => /cluster|defend|hub$/.test(name))).toEqual([
      "wardensec-cluster",
      "wardensec-member-defend",
      "wardensec-defend",
      "wardensec-hub",
    ]);
  });

  it.each(["EKS", "ECS"])("continues signed %s removal after the notice delivery service refuses", async (hosting) => {
    const e = uninstallEstate({
      ...(hosting === "ECS" ? { ecs: {} } : {}),
      denyRead: (action) => action === "Publish",
    });
    const { r, printed } = await run(e, () => e.inventory.install_id);
    expect(r, printed.join("\n")).toEqual({ exit: 0, code: null });
    const calls = e.calls.map((call) => call.action);
    expect(calls.indexOf("Publish")).toBeLessThan(calls.indexOf("DisableAlarmActions"));
    expect(calls.filter((action) => action === "Publish")).toHaveLength(1);
    expect(printed.filter((line) => line.includes("notice could not be confirmed"))).toHaveLength(1);
    expect(e.stacks.size).toBe(0);
  });

  it("retires every stack in order through the gate's retire function and leaves only the survivors", async () => {
    const e = uninstallEstate();
    const { r, printed, asked, progress } = await run(e, () => e.inventory.install_id);
    expect(r, printed.join("\n")).toEqual({ exit: 0, code: null });
    expect(asked).toEqual([`To remove this install, type its id:  ${e.inventory.install_id}`]);

    // Inspection is read-only. The two removal steps share the confirmed stack targets.
    expect(e.retireCalls.map((c) => c.step)).toEqual(["inspect-cluster", "freeze-writers", "cluster", "stacks"]);
    expect(e.retireCalls[1]?.targets).toEqual(e.retireCalls[3]?.targets);
    for (const call of e.calls.filter((item) =>
      ["UpdateTerminationProtection", "DeleteStack", "CreateChangeSet"].includes(item.action),
    )) {
      expect(call.input.StackName).toMatch(/^arn:aws:cloudformation:/);
    }
    expect(e.calls.filter((item) => item.action === "BatchDeleteImage")).toEqual([]);
    expect(e.calls.filter((item) => item.action === "ExecuteChangeSet").map((c) => c.input)).toEqual([
      expect.objectContaining({ StackName: e.stackIdOf("wardensec-edge") }),
      expect.objectContaining({ ChangeSetName: e.retiringChange }),
    ]);
    expect(e.repositories.size).toBe(0);
    expect(new Set(e.retireCalls.map((c) => c.decommission_ref)).size).toBe(1);
    // The hub stacks went in the retire's order, by the retire; the gate, the release store (inside its own window,
    // after the retire functions emptied it), the Deploy policies' stack and the base by the administrator, the base last.
    const stackDeletes = e.deletes.filter((d) => d.includes(" stack "));
    expect(stackDeletes).toEqual([
      ...RETIRED_IN_ORDER.map((s) => `retire stack ${s}`),
      "admin stack wardensec-gate",
      "admin stack wardensec-release",
      "admin stack wardensec-base-deploy",
      "admin stack wardensec-boundaries",
      "admin stack wardensec-base-sign-in",
      "admin stack wardensec-base",
    ]);
    // Kubernetes first, then the stacks.
    expect(e.deletes.findIndex((d) => d.startsWith("retire kube"))).toBeLessThan(
      e.deletes.findIndex((d) => d.startsWith("retire stack")),
    );
    expect(e.stacks.size).toBe(0);
    expect([...e.kube].sort()).toEqual(["Namespace", "Role/retire", "RoleBinding/retire"]);
    expect(progress?.namespace).toMatchObject({ total: 2, role: true, binding: true });
    expect(printed).toContain(
      "If namespace wardensec is still there and you no longer need it, delete it and everything in it with: kubectl delete namespace wardensec",
    );
    expect(e.deletes).toContain(`admin bucket wardensec-spool-${HUB_ACCOUNT}-${e.inventory.install_id}`);
    expect([...e.buckets.keys()]).toEqual([EDGE_LOG_BUCKET]);
    expect([...e.kms, ...e.logs, ...e.zones, ...e.pools]).toEqual([]);
    // The user pool the edge stack keeps goes after its protection is off and its stack is gone, never before.
    expect(e.deletes.indexOf("admin pool wd-UserPool")).toBeGreaterThan(
      e.deletes.indexOf("retire stack wardensec-edge"),
    );
    expect(e.deletes).toContain("admin pool wd-UserPool");

    // The after-uninstall footprint: only the ledger's survivors carry the tag, so it is empty of strays.
    expect(progress?.state).toBe("done");
    expect(progress?.proof).toEqual({ left: 3, stray: 0 });
    expect(progress?.decommission).toBe("in_force");
    // The last thing printed names what stays, one by one, with the reason, after the steps and the proof.
    const end = printed.slice(printed.lastIndexOf("Uninstall finished."));
    expect(end[1]).toBe("What stays, and why:");
    for (const name of ["wd-AuthorityBucket", "wd-StateBucket"]) {
      const row = end.find((line) => line.startsWith(`  ${name} (S3 bucket)`));
      expect(row).toContain("your account permissions decide who can list the bucket and read its contents");
      expect(
        row?.startsWith(`  ${name} (S3 bucket) in ${HUB_ACCOUNT}/${REGION}: ${SURVIVOR_SENTENCES.object_lock}`),
      ).toBe(true);
    }
    // The survivors, then the node role's access entry, which EKS keeps and no step removes.
    const survivors = end.filter((l) => l.startsWith("  "));
    expect(survivors.at(-1)).toMatch(
      new RegExp(
        `^ {2}EKS access entry for role arn:aws:iam::${HUB_ACCOUNT}:role/wd-NodeRole in cluster prod, .*--principal-arn arn:aws:iam::${HUB_ACCOUNT}:role/wd-NodeRole$`,
      ),
    );
    expect(survivors).toContain(
      `  wd-CodeSigningProfile (signing profile) in ${HUB_ACCOUNT}/${REGION}: ${SURVIVOR_SENTENCES.canceled_signing_profile}`,
    );
    // Beside the AWS survivors, what the cluster keeps: the namespace, with the command that removes it.
    expect(survivors).toContainEqual(
      expect.stringMatching(
        /^ {2}Namespace wardensec in cluster prod.*Delete it and everything in it with: kubectl delete namespace wardensec$/,
      ),
    );
    // The final search cannot confirm a deletion date for any administrator-owned scheduled key.
    for (const key of ["wd-SecretsKey", "wd-LogsKey"]) {
      expect(survivors.filter((line) => line.startsWith(`  ${key} `))).toEqual([
        `  ${key} (AWS::KMS::Key) in ${HUB_ACCOUNT}/${REGION}: could not check; its state could not be read. Read it with: aws kms describe-key --region ${REGION} --key-id <the key above>`,
      ]);
    }
    for (const line of survivors
      .slice(0, -1)
      .filter(
        (l) =>
          !/^ {2}(Namespace|Role|ClusterRole|The exact certificate-validation|wd-SecretsKey|wd-SbomKey|wd-LogsKey) /.test(
            l,
          ),
      ))
      expect(line).toMatch(
        /Object Lock|Kept while the locked buckets|Kept as the record of who reached the console|Kept because something Warden did not make|AWS keeps the canceled record|The image cache uses this account-wide role/,
      );
    // The report went out while the notice topic still existed, before the retire took the hub.
    expect(e.receipts.size).toBe(0);
    expect(e.uninstallCalls.slice(0, 2).map((r) => r.op)).toEqual([
      "uninstall.footprint.list",
      "uninstall.footprint.get",
    ]);
    const typedWrites = e.uninstallCalls.filter((r) => r.op === "uninstall.progress");
    expect(typedWrites.length).toBeGreaterThan(1);
    expect(new Set(typedWrites.map((r) => r.key))).toEqual(
      new Set([`uninstall/${progress?.uninstall_id}/progress.json`]),
    );
    expect(e.mails).toEqual(["Warden removal"]);
    expect(progress?.report_mailed_at).toBeNull();
    // Every progress write went to the state bucket under the install's prefix, as uninstall/<id>/progress.json.
    const puts = e.calls.filter((c) => c.service === "s3" && c.action === "PutObject");
    expect(puts.length).toBeGreaterThan(10);
    for (const p of puts) {
      if (p.input.Key === "deploy-window.json") {
        expect(p.input.Bucket).toBe(`wardensec-release-${HUB_ACCOUNT}-${e.inventory.install_id}`);
      } else if (p.input.Key === "fuse-lock/eks.json" || p.input.Key === "fuse-lock/ecs.json") {
        expect(p.input.Bucket).toBe(`wardensec-templates-${HUB_ACCOUNT}-${REGION}-${e.inventory.install_id}`);
      } else {
        expect(p.input.Bucket).toBe(STATE_BUCKET);
        expect(p.input.Key).toMatch(/^wardensec\/q2r3s4t5\/uninstall\/[0-9A-HJKMNP-TV-Z]{26}\/progress\.json$/);
      }
      expect(p.input.ExpectedBucketOwner).toBe(HUB_ACCOUNT);
      expect(p.input.IfNoneMatch === "*" || /^"[a-z0-9-]+"$/.test(String(p.input.IfMatch))).toBe(true);
    }
  });

  it.each(["eks", "ecs"])("resumes %s after the exact hub deletion only from the original journal", async (hosting) => {
    const e = uninstallEstate({ cutAfterHub: true, ...(hosting === "ecs" ? { ecs: {} } : {}) });
    const files = new Map<string, { text: string; mode: number }>();
    const approve = () => e.inventory.install_id;
    const first = await run(e, approve, files);
    expect(first.r.exit, first.printed.join("\n")).toBe(1);
    expect(e.stacks.has("wardensec-hub")).toBe(false);
    if (hosting === "ecs") expect(e.stacks.has("wardensec-ecs")).toBe(true);
    const clean = await run(e, approve);
    expect(clean.r.exit).toBe(1);
    expect(clean.printed.join(" ")).toContain("original machine");
    const again = await run(e, approve, files);
    expect(again.r, again.printed.join("\n")).toEqual({ exit: 0, code: null });
    expect(e.stacks.size).toBe(0);
    expect([...e.buckets.keys()]).toEqual([EDGE_LOG_BUCKET]);
  });
  it("stops before the next stack delete when the signed window ends", async () => {
    let now = NOW;
    const e = uninstallEstate({
      afterRetireDelete: () => {
        now = NOW + 3 * 86_400_000;
      },
    });
    const { r, printed } = await run(
      e,
      () => e.inventory.install_id,
      new Map(),
      false,
      () => now,
    );
    expect(r.exit).toBe(1);
    expect(e.deletes.filter((line) => line.startsWith("retire stack "))).toEqual(["retire stack wardensec-edge"]);
    expect(printed).toContain("Runbook: https://wardensec.ai/docs/removal#administrator-removal");
    expect(printed.some((line) => line.includes("wardensec-release") && line.includes("run `warden uninstall`"))).toBe(
      true,
    );
  });

  it.each([false, true])("explains why a v1 approval cannot resume (hub removed: %s)", async (afterHub) => {
    const e = uninstallEstate(afterHub ? { cutAfterHub: true } : {});
    const files = new Map<string, { text: string; mode: number }>();
    if (afterHub) await run(e, () => e.inventory.install_id, files);
    files.set(`/journal/${e.inventory.install_id}/uninstall-approval`, { text: '{"v":1}', mode: 0o600 });
    const result = await run(e, () => e.inventory.install_id, files);
    expect(result.r.exit).toBe(1);
    expect(result.asked).toEqual([]);
    expect(result.printed.join("\n")).toContain("version 1");
  });

  it.each(["missing binding", "changed deadline"])("keeps administrator stacks on resume with a %s", async (fault) => {
    const e = uninstallEstate({ cutAfterHub: true });
    const files = new Map<string, { text: string; mode: number }>();
    const approve = () => e.inventory.install_id;
    await run(e, approve, files);
    expect(e.stacks.has("wardensec-hub")).toBe(false);
    const path = `/journal/${e.inventory.install_id}/uninstall-approval`;
    const file = files.get(path);
    if (!file) throw new Error("missing local approval");
    const saved = JSON.parse(file.text);
    if (fault === "missing binding") delete saved.binding;
    else saved.until_ms += 60_000;
    files.set(path, { ...file, text: JSON.stringify(saved) });
    const deletes = [...e.deletes];
    expect((await run(e, approve, files)).r.exit).toBe(1);
    expect(e.deletes).toEqual(deletes);
  });

  it("makes no further AWS writes when the saved approval expired after hub removal", async () => {
    const e = uninstallEstate({ cutAfterHub: true });
    const files = new Map();
    const approve = () => e.inventory.install_id;
    expect((await run(e, approve, files)).r.exit).toBe(1);
    const writes = e.otherWrites.length;
    const sdkCalls = e.calls.length;
    const deletes = e.deletes.length;
    const resumed = await run(e, approve, files, false, () => NOW + 3 * 86_400_000);
    expect(resumed.r.exit).toBe(1);
    expect(e.otherWrites).toHaveLength(writes);
    expect(e.calls.slice(sdkCalls).filter((call) => isRemovalMutation(call.action))).toEqual([]);
    expect(e.deletes).toHaveLength(deletes);
    expect(resumed.asked).toEqual([]);
    expect(resumed.printed.join("\n")).toContain("cloudformation delete-stack");
  });

  it.each(["no request", "missing reply", "saved change", "unread reply", "verified absent", "legacy change"] as const)(
    "checks the saved DNS evidence in the expired removal guide (%s)",
    async (state) => {
      const e = uninstallEstate({ cutAfterHub: true, validationZone: "own" });
      const files = new Map<string, { text: string; mode: number }>();
      const approve = () => e.inventory.install_id;
      expect((await run(e, approve, files)).r.exit).toBe(1);
      if (state !== "no request") {
        const snapshot = ValidationSnapshot.parse({
          owned: true,
          records: VALIDATION_SETS.map(({ Name, Type, ResourceRecords }) => ({
            name: Name,
            type: Type,
            zone: VALIDATION_ZONE,
            value: ResourceRecords[0]?.Value,
          })).sort((a, b) => a.name.localeCompare(b.name)),
        });
        const identity = state === "legacy change" ? [VALIDATION_ZONE, snapshot.records] : VALIDATION_ZONE;
        const receipt = dnsChangeJournal("/journal", memoryNamesIo(files))("delete-validation", identity);
        receipt.request(VALIDATION_SETS.map((ResourceRecordSet) => ({ Action: "DELETE", ResourceRecordSet })));
        if (state === "saved change" || state === "legacy change") receipt.reply("/change/C1");
        if (state === "unread reply") receipt.reply("unreadable");
        if (state === "verified absent") receipt.recordAbsent();
      }
      const before = e.calls.length;
      const report = await run(e, approve, files, false, () => NOW + 3 * 86_400_000);
      const text = report.printed.join("\n");
      const deletion = text.indexOf(`route53 delete-hosted-zone --id ${VALIDATION_ZONE}`);
      const listing = text.indexOf(`route53 list-resource-record-sets --hosted-zone-id ${VALIDATION_ZONE}`);
      expect(report.r.exit).toBe(1);
      expect(report.asked).toEqual([]);
      expect(e.calls.slice(before).filter((call) => isRemovalMutation(call.action))).toEqual([]);
      if (state === "missing reply" || state === "unread reply") {
        expect(text).toContain("Keep the zone for administrator review");
        expect(deletion).toBe(-1);
        return;
      }
      expect(text).toContain("only its default SOA and NS records");
      expect(listing).toBeGreaterThan(text.indexOf("dig +norecurse"));
      expect(deletion).toBeGreaterThan(listing);
      if (state === "saved change" || state === "legacy change") {
        const change = text.indexOf("route53 get-change --id /change/C1");
        expect(change).toBeGreaterThan(text.indexOf("dig +norecurse"));
        expect(listing).toBeGreaterThan(change);
      } else {
        expect(text).not.toContain("route53 get-change");
      }
    },
  );

  it("names the exact approved ECS revisions when the window ends after hub removal", async () => {
    const e = uninstallEstate({ cutAfterHub: true, ecs: {} });
    const files = new Map();
    const approve = () => e.inventory.install_id;
    await run(e, approve, files);
    const resumed = await run(e, approve, files, false, () => NOW + 3 * 86_400_000);
    const text = resumed.printed.join("\n");
    expect(resumed.asked).toEqual([]);
    expect(e.ownedRevisions.size).toBeGreaterThan(0);
    for (const arn of e.ownedRevisions) expect(text).toContain(`ecs delete-task-definitions --task-definitions ${arn}`);
    expect(text).not.toContain("$TASK_DEFINITION_ARN");
  });

  it("reports an already scheduled key when its reply was lost and the window later ends", async () => {
    const e = uninstallEstate({ lostKeyReply: true });
    const files = new Map();
    const approve = () => e.inventory.install_id;
    expect((await run(e, approve, files)).r.exit).toBe(1);
    const deletionDate = new Date(e.clock() + (30 * 24 * 60 + 10) * 60_000).toISOString();
    const resumed = await run(e, approve, files, false, () => NOW + 3 * 86_400_000);
    expect(resumed.asked).toEqual([]);
    expect(resumed.printed.join("\n")).toContain(deletionDate);
    expect(e.otherWrites.filter((call) => call.action === "ScheduleKeyDeletion")).toHaveLength(1);
  });

  it("keeps the saved approval when another command observes a different RoleId for the same run", async () => {
    const e = uninstallEstate({ interruptReceiptDrain: { once: true } });
    const files = new Map<string, { text: string; mode: number }>();
    const approve = () => e.inventory.install_id;
    expect((await run(e, approve, files)).r.exit).toBe(1);
    const path = `/journal/${e.inventory.install_id}/uninstall-approval`;
    const resumed = await run(
      e,
      () => {
        const record = files.get(path);
        if (!record) throw new Error("missing approval");
        const snapshot = JSON.parse(record.text);
        snapshot.evidence.roleId = "AROA00000000000000009";
        files.set(path, { ...record, text: JSON.stringify(snapshot) });
        return approve();
      },
      files,
    );
    expect(resumed.r.exit).toBe(1);
    expect(removalDeletes(e)).toEqual([]);
  });

  it("keeps a stack whose child physical identity changed after approval", async () => {
    const children: Record<string, Record<string, string>> = {};
    const e = uninstallEstate({ stackChildren: children });
    const { r, printed } = await run(e, () => {
      children["wardensec-release"] = {
        ImageRepository: ["execute this command", "AKIA", "0000000000000000"].join(""),
      };
      return e.inventory.install_id;
    });
    expect(r.exit).toBe(1);
    expect(e.stacks.has("wardensec-release")).toBe(true);
    const output = printed.join("\n");
    expect(output).toContain("Resource ImageRepository changed since approval");
    expect(output).not.toContain("execute this command");
    expect(e.calls.filter((c) => c.action === "ExecuteChangeSet")).toEqual([]);
  });

  it("keeps the deploy window closed when the approved role identity changes", async () => {
    let roleId = "AROA00000000000000001";
    const e = uninstallEstate({ deployRoleId: () => roleId });
    const { r, printed } = await run(e, () => {
      roleId = "AROA00000000000000002";
      return e.inventory.install_id;
    });
    expect(r.exit).toBe(1);
    expect(e.calls.filter((call) => call.action === "AttachRolePolicy")).toEqual([]);
    expect(printed).toContain("Runbook: https://wardensec.ai/docs/removal#administrator-removal");
  });

  it("names a key pending deletion in the final proof as AWS's record, with its date, when only its alias was approved", async () => {
    const id = "33333333-1111-4111-8111-111111111111";
    const e = uninstallEstate({ pendingAliasTarget: id });
    const result = await run(e, () => e.inventory.install_id);
    expect(result.r, result.printed.join("\n")).toEqual({ exit: 0, code: null });
    expect(result.progress?.proof?.stray).toBe(0);
    const key = result.printed.find((l) => l.includes(id) && l.includes("PendingDeletion"));
    const providerDate = new Date(e.clock() + 10 * 86_400_000).toISOString().slice(0, 16).replace("T", " ");
    expect(key).toContain(`: PendingDeletion, AWS deletes it after ${providerDate} UTC`);
    const end = result.printed.slice(result.printed.lastIndexOf("What stays, and why:")).join("\n");
    expect(end).toContain(id);
    expect(end).toContain("scheduled for deletion; AWS deletes it after 2026-11-02");
  });

  it("records the pending key deletion after a lost scheduling reply", async () => {
    const e = uninstallEstate({ lostKeyReply: true });
    const files = new Map();
    const approve = () => e.inventory.install_id;
    expect((await run(e, approve, files)).r.exit).toBe(1);
    const deletionDate = new Date(e.clock() + (30 * 24 * 60 + 10) * 60_000).toISOString();
    const resumed = await run(e, approve, files);
    expect(resumed.r.exit, resumed.printed.join("\n")).toBe(0);
    expect(e.otherWrites.filter((call) => call.action === "ScheduleKeyDeletion")).toHaveLength(1);
    expect(resumed.printed.join("\n")).toContain("AWS has scheduled");
    expect(resumed.printed.join("\n")).toContain(deletionDate);
    expect(resumed.progress?.steps.find((step) => step.action === "schedule_key_deletion")?.status).toBe("done");
  });

  it("says that a bucket is removed with its contents at the time of removal", async () => {
    const e = uninstallEstate();
    const { printed } = await run(e, () => "cancel");
    expect(printed.filter((line) => line.includes("contents at the time of removal"))).toHaveLength(1);
    expect(printed.some((line) => line.includes("Empty and delete AdvisoriesBucket"))).toBe(true);
  });

  it("keeps a same-install ECS revision registered after approval", async () => {
    const e = uninstallEstate({ ecs: {} });
    const late = `arn:aws:ecs:${REGION}:${HUB_ACCOUNT}:task-definition/wardensec-scanner:9`;
    const result = await run(e, () => {
      e.taskDefinitions.set(late, "INACTIVE");
      return e.inventory.install_id;
    });
    expect(result.r.code).toBe("UNINSTALL_STEP_FAILED");
    expect(e.taskDefinitions.get(late)).toBe("INACTIVE");
    expect(result.printed.join(" ")).toContain("TaskDefinitionNotApproved");
  });
  it("does not write progress in a replacement state bucket during recovery", async () => {
    let replaced = false;
    const e = uninstallEstate({ cutAfterHub: true, denyRead: (action) => replaced && action === "HeadObject" });
    const files = new Map<string, { text: string; mode: number }>();
    expect((await run(e, () => e.inventory.install_id, files)).r.exit).toBe(1);
    replaced = true;
    const writes = e.progress.length;
    const rerun = await run(e, () => e.inventory.install_id, files);
    expect(rerun.r.code).toBe("UNINSTALL_PROGRESS_UNWRITTEN");
    expect(e.progress.length).toBe(writes);
    expect(e.stacks.has("wardensec-release")).toBe(true);
  });
  it("keeps a repository replaced between the hub cut and same-machine recovery", async () => {
    const created: Record<string, Date> = {};
    const e = uninstallEstate({ cutAfterHub: true, repositoryCreatedAt: created });
    const files = new Map<string, { text: string; mode: number }>();
    const approve = () => e.inventory.install_id;
    expect((await run(e, approve, files)).r.exit).toBe(1);
    created["wd-ImageRepository"] = new Date("2026-11-14T00:00:00Z");
    const retried = await run(e, approve, files);
    expect(retried.r.code).toBe("UNINSTALL_STEP_FAILED");
    expect(e.stacks.has("wardensec-release")).toBe(true);
    expect(e.repositories.get("wd-ImageRepository")).toBe(4);
  });
  it("refuses a receipt version that appeared after approval", async () => {
    const e = uninstallEstate();
    const result = await run(e, () => {
      e.receipts.set("later", `gate/create-receipts/intent/${"b".repeat(64)}.json`);
      return e.inventory.install_id;
    });
    expect(result.r.code).toBe("UNINSTALL_STEP_FAILED");
    expect(e.receipts.size).toBe(3);
    expect(removalDeletes(e)).toEqual([]);
  });
  it("retries a signed operation from a clean machine using the same progress key", async () => {
    const e = uninstallEstate({ interruptReceiptDrain: { once: true } });
    const first = await run(e, () => e.inventory.install_id);
    expect(first.r.code).toBe("UNINSTALL_STEP_FAILED");
    expect(removalDeletes(e)).toEqual([]);
    expect(e.receipts.size).toBe(2);
    const resumed = await run(e, () => e.inventory.install_id);
    expect(resumed.r, resumed.printed.join("\n")).toEqual({ exit: 0, code: null });
    expect(first.progress?.uninstall_id).toBe(resumed.progress?.uninstall_id);
    expect(e.receipts.size).toBe(0);
  });

  it("builds a fresh signed plan after a stopped approval lost the genesis race", async () => {
    const e = uninstallEstate();
    const files = new Map<string, { text: string; mode: number }>();
    const scope = { install: e.inventory.install_id, account: HUB_ACCOUNT, region: REGION, partition: "aws" };
    targetsJournal(memoryNamesIo(files), "/journal", scope, "stopped").approve(
      Object.fromEntries(UNINSTALL_STACKS.map((name) => [name, null])),
    );
    const result = await run(e, () => scope.install, files);
    expect(result.r, result.printed.join("\n")).toEqual({ exit: 0, code: null });
    expect([...e.buckets.keys()]).toEqual([EDGE_LOG_BUCKET]);
  });
  it("a retry keeps retained names that did not have an identity recorded", async () => {
    const e = uninstallEstate();
    const files = new Map<string, { text: string; mode: number }>();
    const scope = { install: e.inventory.install_id, account: HUB_ACCOUNT, region: REGION, partition: "aws" };
    // The first run recorded its approval, then stopped before it removed anything.
    targetsJournal(memoryNamesIo(files), "/journal", scope).approve(
      Object.fromEntries(UNINSTALL_STACKS.map((name) => [name, e.stacks.has(name) ? e.stackIdOf(name) : null])),
    );
    const { r, printed } = await run(e, () => e.inventory.install_id, files);
    expect(r).toEqual({ exit: 1, code: "UNINSTALL_STEP_FAILED" });
    expect(e.buckets.has(EDGE_LOG_BUCKET)).toBe(true);
    expect(printed.join("\n")).toContain("ResourceIdentityNotApproved");
    for (const call of e.retireCalls) {
      expect(call.targets).toEqual(
        Object.fromEntries(
          RETIRE_STACK_ORDER.map((name) => [name, RETIRED_IN_ORDER.includes(name) ? e.stackIdOf(name) : null]),
        ),
      );
    }
  });

  it("refuses a missing stack without a submission by the signed run", async () => {
    const e = uninstallEstate({ pinned: true });
    e.completeDeletion("wardensec-edge");
    const result = await run(e, () => e.inventory.install_id);
    expect(result.r.code).toBe("RETIRE_STACK_DIGEST_MISMATCH");
    expect(e.deletes).toEqual([]);
  });
  it("a re-run on a machine without the journal finishes a cut-off removal from the stack set the gate pinned", async () => {
    const e = uninstallEstate({ pinned: true });
    const pinned = Object.fromEntries(
      RETIRE_STACK_ORDER.map((name) => [name, e.stacks.has(name) ? e.stackIdOf(name) : null]),
    );
    // The first run, on another machine, took the namespace and every hub stack but the hub, then was cut off.
    e.kube.clear();
    for (const name of RETIRED_IN_ORDER) {
      if (name === "wardensec-hub" || !e.stacks.has(name)) continue;
      e.recordGateSubmission(name);
      e.completeDeletion(name);
    }
    const { r, printed } = await run(e, () => e.inventory.install_id);
    expect(r, printed.join("\n")).toEqual({ exit: 0, code: null });
    expect(e.retireCalls.length).toBeGreaterThan(0);
    for (const call of e.retireCalls) {
      expect(call.targets).toEqual(pinned);
      if (call.step === "verify-cluster") {
        expect(call.kube_objects).toBeUndefined();
        continue;
      }
      expect(call.kube_objects).toEqual([
        "prod/Deployment/wardensec/wardensec-console/Deployment--wardensec-console",
        "prod/Role/wardensec/gate/Role--gate",
      ]);
      expect(call.evidence).toMatchObject({
        roleId: "AROA00000000000000001",
        stacks: Object.fromEntries(
          Object.entries(pinned)
            .filter(([, arn]) => arn !== null)
            .map(([name]) => [name, { digest: expect.stringMatching(/^[0-9a-f]{64}$/) }]),
        ),
      });
    }
    // What the removed stacks kept went too, held to those stacks by their pinned IDs.
    expect(e.stacks.size).toBe(0);
    expect([...e.buckets.keys()]).toEqual([EDGE_LOG_BUCKET]);
    expect([...e.kms, ...e.logs, ...e.zones, ...e.pools]).toEqual([]);
  });

  it("leaves a stack that was replaced after the approval, and the customer's bucket, as they are", async () => {
    const stackUuid: Record<string, string> = {};
    const e = uninstallEstate({ stackUuid, foreignBuckets: { "baseline-keep": 5 } });
    const { r } = await run(e, () => {
      stackUuid["wardensec-base"] = "00000000-0000-0000-0000-000000000009";
      return e.inventory.install_id;
    });
    expect(r).toEqual({ exit: 1, code: "RETIRE_STACK_DIGEST_MISMATCH" });
    expect(e.stacks.has("wardensec-base")).toBe(true);
    expect(e.stacks.has("wardensec-base-deploy")).toBe(true);
    expect(e.stacks.has("wardensec-hub")).toBe(true);
    expect(removalDeletes(e)).toEqual([]);
    expect(e.deletes).toEqual([]);
    expect(e.buckets.get("baseline-keep")).toBe(5);
  });

  it("starts removal with independently verified stacks when the scan is unread", async () => {
    const e = uninstallEstate({
      denyRead: (action, input) => action === "ListObjectsV2" && input.Bucket === STATE_BUCKET,
      absentAtPreview: ["wardensec-defend"],
    });
    const { r, printed } = await run(e, () => e.inventory.install_id);
    const output = printed.join("\n");
    expect(output).toContain("from verified stacks and live workload identities");
    expect(output).toContain(`  ${e.stackIdOf("wardensec-hub")} (UPDATE_COMPLETE)`);
    expect(output).toContain("Stack names absent:");
    expect(r, output).toEqual({ exit: 0, code: null });
  });

  it("stops before writing if a Defend stack appears after the stack-based plan was shown", async () => {
    const e = uninstallEstate({
      denyRead: (action, input) => action === "ListObjectsV2" && input.Bucket === STATE_BUCKET,
      absentAtPreview: ["wardensec-defend"],
    });
    const { r, progress, asked } = await run(e, () => {
      e.stacks.add("wardensec-defend");
      return e.inventory.install_id;
    });
    expect(asked).toHaveLength(1);
    expect(r).toEqual({ exit: 1, code: "RETIRE_STACK_DIGEST_MISMATCH" });
    expect(progress).toBeNull();
    expect(e.manifest()).toBeNull();
    expect(e.deletes).toEqual([]);
  });

  it("requires verified single-account Watch scope even when the organization stack is absent here", async () => {
    const e = uninstallEstate({
      orgStack: true,
      denyRead: (action, input) => action === "ListObjectsV2" && input.Bucket === STATE_BUCKET,
      absentAtPreview: ["wardensec-defend", "wardensec-org"],
    });
    const { r, printed, asked } = await run(e, () => e.inventory.install_id);
    expect(r).toEqual({ exit: 1, code: "UNINSTALL_NOT_READ" });
    expect(printed.join("\n")).toContain("verified to cover only this account");
    expect(asked).toEqual([]);
    expect(e.deletes).toEqual([]);
  });

  it("keeps the console's verified stacks fresh while a waiting run has no signature", async () => {
    const e = uninstallEstate({
      decommission: false,
      denyRead: (action, input) => action === "ListObjectsV2" && input.Bucket === STATE_BUCKET,
    });
    e.stacks.delete("wardensec-defend");
    let now = NOW;
    e.clock = () => now;
    const printed: string[] = [];
    const r = await uninstallEntry({
      aws: setupAws({ region: REGION, loader: e.loader }),
      readOnly: readOnlyAws({ region: REGION, loader: e.loader }),
      loader: e.loader,
      transport: e.transport,
      region: REGION,
      account: HUB_ACCOUNT,
      partition: "aws",
      caller: `arn:aws:sts::${HUB_ACCOUNT}:assumed-role/Admin/you`,
      ask: () => Promise.resolve(e.inventory.install_id),
      print: (lines) => printed.push(...lines),
      now: () => now,
      sleep: async (ms) => {
        now += ms;
        await Promise.resolve();
      },
      fold: e.fold,
      journalDir: "/journal",
      namesIo: memoryNamesIo(new Map()),
      wait: true,
      waitPollMs: 2 * 60_000,
    });
    expect(r.exit, printed.join("\n")).toBe(1);
    expect(printed.join("\n")).toContain("Waiting for the removal to be signed");
    // Published before the prompt, then again on every unsigned poll at least five minutes on, never staler than ten.
    expect(e.previews.length).toBeGreaterThan(20);
    const gaps = e.previews.slice(1).map((p, i) => p.at - (e.previews[i]?.at ?? 0));
    expect(Math.max(...gaps)).toBeLessThan(10 * 60_000);
    const shown = JSON.parse(e.previews[0]?.targets ?? "{}") as Record<string, string | null>;
    expect(shown["wardensec-hub"]).toBe(e.stackIdOf("wardensec-hub"));
    expect(new Set(e.previews.map((p) => p.targets)).size).toBe(1);
    expect(e.deletes).toEqual([]);
  });

  it("keeps present Defend if its stack cannot be read and the scanner has no inventory", async () => {
    const e = uninstallEstate({
      denyRead: (action, input) =>
        (action === "ListObjectsV2" && input.Bucket === STATE_BUCKET) ||
        (action === "DescribeStacks" && input.StackName === "wardensec-defend"),
    });
    expect(e.stacks.has("wardensec-defend")).toBe(true);
    const { r, printed, asked } = await run(e, () => e.inventory.install_id);
    expect(r).toEqual({ exit: 1, code: "UNINSTALL_NOT_READ" });
    expect(printed.join("\n")).toContain("DescribeStacks on wardensec-defend");
    expect(asked).toEqual([]);
    expect(e.deletes).toEqual([]);
  });

  it.each([
    { runtime: "EKS", stack: "wardensec-cluster", absent: "wardensec-ecs", action: "ListObjectsV2" },
    { runtime: "ECS", stack: "wardensec-ecs", absent: "wardensec-cluster", action: "GetObject" },
  ])("reports owned $runtime resources after denied scanner reads", async (test) => {
    const e = uninstallEstate({
      ...(test.runtime === "ECS" ? { ecs: {} } : {}),
      foreignBuckets: { "customer-bucket": 5 },
      foreignStack: "wardensec-address",
      denyRead: (action, input) =>
        (action === test.action && input.Bucket === STATE_BUCKET) ||
        (action === "DescribeStacks" && input.StackName === "wardensec-edge"),
    });
    const files = new Map();
    const { r, printed, asked } = await run(e, () => e.inventory.install_id, files);
    expect(r).toEqual({ exit: 1, code: "UNINSTALL_NOT_READ" });
    const text = printed.join("\n");
    const denied =
      test.action === "ListObjectsV2"
        ? `s3:ListBucket on "arn:aws:s3:::${STATE_BUCKET}" (prefix "${FOOTPRINT_PREFIX}"): could not be verified.`
        : `s3:GetObject on "arn:aws:s3:::${STATE_BUCKET}/${FOOTPRINT_PREFIX}01JA0000000000000000000000.json": could not be verified.`;
    expect(text).toContain(denied);
    expect(text).toContain(
      "Scanner inventory: not read. Signed decommission ledger: not read. Defend holds: not read.",
    );
    expect(text).toContain(`  ${e.stackIdOf(test.stack)} (CREATE_COMPLETE)`);
    expect(text).toMatch(new RegExp(`Stack names absent: [^\\n]*${test.absent}`));
    expect(text).toContain(
      `cloudformation:DescribeStacks on wardensec-edge in account ${HUB_ACCOUNT}, Region ${REGION}: AccessDenied. Ownership unverified.`,
    );
    expect(text).toContain("wardensec-address in account");
    expect(text).not.toContain(e.stackIdOf("wardensec-address"));
    expect(text).toContain("This attempt started no removal. Earlier removal could not be verified.");
    expect(text).toContain("Kubernetes objects, resources outside these stacks");
    expect(text).toContain("/docs/removal#administrator-removal");
    expect(text).toContain("CloudFormation role:");
    expect(text).toContain("(retained by template)");
    expect(asked).toEqual([]);
    expect(unseeded(files)).toEqual([]);
    expect(e.retireCalls).toEqual([]);
    expect(e.deletes).toEqual([]);
    expect(e.buckets.get("customer-bucket")).toBe(5);
    expect(e.calls.filter((c) => c.action === "DescribeStacks").map((c) => c.input.StackName)).toEqual([
      "wardensec-hub",
      e.stackIdOf("wardensec-hub"),
      ...UNINSTALL_STACKS,
    ]);
    // After a failure the run asks who the session is (an expired one ends the run with its own words); the call
    // needs no IAM permission.
    expect(e.calls.filter((c) => c.service !== "cloudformation")).toEqual([
      { service: "sts", action: "GetCallerIdentity", input: {} },
    ]);
    expect(e.uninstallCalls.map((r) => r.op)).toEqual(
      test.action === "ListObjectsV2"
        ? ["uninstall.footprint.list"]
        : ["uninstall.footprint.list", "uninstall.footprint.get"],
    );
    expect(new Set(e.calls.filter((c) => c.service === "cloudformation").map((c) => c.action))).toEqual(
      new Set(["DescribeStacks", "ListStackResources"]),
    );
    expect(e.calls.filter((c) => c.action === "ListStackResources").map((c) => c.input.StackName)).toContain(
      e.stackIdOf(test.stack),
    );
  });

  it("names the signed-ledger denial even when the scanner inventory was read", async () => {
    const e = uninstallEstate({
      denyRead: (action, input) => action === "ListObjectVersions" && input.Bucket === AUTHORITY_BUCKET,
    });
    const files = new Map();
    const { r, printed, asked } = await run(e, () => e.inventory.install_id, files, true);
    expect(r).toEqual({ exit: 1, code: "UNINSTALL_NOT_READ" });
    const text = printed.join("\n");
    expect(text).toContain(`s3:ListBucketVersions on "arn:aws:s3:::${AUTHORITY_BUCKET}": AccessDenied.`);
    expect(text).toContain(`Scanner inventory: read from ${STATE_BUCKET} (scan at ${e.inventory.at})`);
    expect(text).toContain(e.stackIdOf("wardensec-cluster"));
    expect(text).toContain("This attempt started no removal. Earlier removal could not be verified.");
    expect(asked).toEqual([]);
    expect(unseeded(files)).toEqual([]);
    expect(e.retireCalls).toEqual([]);
    expect(e.deletes).toEqual([]);
    expect(new Set(e.calls.map((c) => `${c.service}:${c.action}`))).toEqual(
      new Set([
        "cloudformation:DescribeStacks",
        "cloudformation:ListStackResources",
        "iam:ListRoleTags",
        "s3:ListObjectVersions",
        "sts:GetCallerIdentity",
      ]),
    );
  });

  it("does not try to finish from a local approval when the hub read was denied", async () => {
    const e = uninstallEstate({
      denyRead: (action, input) => action === "DescribeStacks" && input.StackName === "wardensec-hub",
    });
    const files = new Map<string, { text: string; mode: number }>();
    const scope = { install: e.inventory.install_id, account: HUB_ACCOUNT, region: REGION, partition: "aws" };
    targetsJournal(memoryNamesIo(files), "/journal", scope).approve(
      Object.fromEntries(UNINSTALL_STACKS.map((name) => [name, e.stacks.has(name) ? e.stackIdOf(name) : null])),
    );
    const original = [...files];
    const { r, printed, asked } = await run(e, () => e.inventory.install_id, files);
    expect(r).toEqual({ exit: 1, code: "UNINSTALL_NOT_READ" });
    const text = printed.join("\n");
    expect(text).toContain(
      `cloudformation:DescribeStacks on wardensec-hub in account ${HUB_ACCOUNT}, Region ${REGION}: AccessDenied.`,
    );
    expect(text).toContain("Stack inventory unavailable");
    expect(text).toContain("This attempt started no removal. Earlier removal could not be verified.");
    expect(asked).toEqual([]);
    expect(unseeded(files)).toEqual(original);
    expect(e.retireCalls).toEqual([]);
    expect(e.calls).toEqual([
      { service: "cloudformation", action: "DescribeStacks", input: { StackName: "wardensec-hub" } },
      { service: "sts", action: "GetCallerIdentity", input: {} },
    ]);
  });

  it.each(["none", "tag"] as const)(
    "signs the reproduced install only after a complete regional scan (%s)",
    async (gap) => {
      const e = uninstallEstate({
        scannedEstate: eksRemovalScan(undefined, gap),
        stackChildren: {
          "wardensec-address": { NothingToCreate: ADDRESS_HANDLE },
        },
      });
      const files = new Map<string, { text: string; mode: number }>();
      const { asked, printed } = await run(e, () => e.inventory.install_id, files);
      const defend = { on: false, live_items: 0 };
      const views = {
        footprint: footprintText(e.inventory).join("\n"),
        plan: uninstallPlanLines(e.inventory, { defend }).join("\n"),
        consoleFootprint: footprintSections({ kind: "inventory", inventory: e.inventory }),
        consolePlan: uninstallSections({
          genesis: { kind: "read", value: "founded" },
          bootstrapClose: "pending",
          defendNeverEnabled: false,
          installId: e.inventory.install_id,
          inventory: { kind: "read", value: e.inventory },
          defend: { kind: "read", value: defend },
          decommissions: { kind: "read", value: [] },
          progress: { kind: "read", value: null },
          release_sha256: "a".repeat(64),
          draft_intent: null,
          now_ms: NOW,
        }),
        signedCard: printed.join("\n"),
      };
      // Only the console plan omits the empty address stack's handle. The full evidence stays redacted.
      const { consolePlan, ...evidence } = views;
      expect(consolePlan).not.toContain("NothingToCreate");
      expect(consolePlan).toContain("warden footprint --uninstall-plan");
      for (const [name, view] of Object.entries(evidence)) {
        expect(view, name).toContain("NothingToCreate");
        expect(view, name).toContain("id withheld (a presigned address)");
      }
      const records = {
        ...views,
        inventory: e.inventory,
        progress: e.progress,
        mail: e.mails,
        journal: [...files.values()],
        manifest: e.manifest(),
        receipts: [...e.receipts.values()],
        retire: e.retireCalls,
        requests: e.uninstallCalls,
      };
      for (const [name, record] of Object.entries(records))
        expect(JSON.stringify(record), name).not.toMatch(/address-fixture\.invalid|X-Amz-/i);
      if (gap === "tag") {
        expect(asked).toEqual([]);
        expect(e.deletes).toEqual([]);
        expect(printed.join("\n")).toContain("Warden could not read the complete install inventory");
      } else {
        expect(asked).toHaveLength(1);
        expect(e.deletes.length, printed.join("\n")).toBeGreaterThan(0);
        const digest = createHash("sha256")
          .update(
            JSON.stringify([
              "NothingToCreate",
              "AWS::CloudFormation::WaitConditionHandle",
              "withheld-sha256:" + createHash("sha256").update(ADDRESS_HANDLE).digest("hex"),
            ]),
          )
          .digest("hex");
        expect(JSON.parse(e.manifest() ?? "null").evidence.stacks["wardensec-address"].members.NothingToCreate).toBe(
          digest,
        );
        expect([...files.values()].some((f) => f.text.includes(digest))).toBe(true);
      }
    },
  );
  it("reaches approval when Defend never ran and the holdings ledger is unavailable", async () => {
    const e = uninstallEstate({
      written: (inv) => ({ ...inv, rows: inv.rows.filter((row) => row.origin !== "stack:wardensec-defend") }),
      denyRead: (action, input) => action === "ListObjectVersions" && String(input.Prefix).includes("/defend/"),
      absentAtPreview: ["wardensec-defend"],
    });
    const { asked, printed } = await run(e, () => "cancel");
    expect(asked).toHaveLength(1);
    expect(printed.join("\n")).toContain("Defend holds nothing.");
    expect(e.deletes).toEqual([]);
  });

  it("names the denied Defend holds read and stops before approval", async () => {
    const prefix = "wardensec/q2r3s4t5/defend/ledger/";
    const e = uninstallEstate({
      denyRead: (action, input) =>
        action === "ListObjectVersions" && input.Bucket === STATE_BUCKET && input.Prefix === prefix,
    });
    const files = new Map();
    const { r, printed, asked } = await run(e, () => e.inventory.install_id, files);
    expect(r).toEqual({ exit: 1, code: "UNINSTALL_REFUSED" });
    const text = printed.join("\n");
    expect(text).toContain(
      `s3:ListBucketVersions on "arn:aws:s3:::${STATE_BUCKET}" (prefix "${prefix}"): could not be verified.`,
    );
    expect(text).toContain("Signed decommission ledger: read. Defend holds: not read.");
    expect(text).toContain("This attempt started no removal. Earlier removal could not be verified.");
    expect(asked).toEqual([]);
    expect(unseeded(files)).toEqual([]);
    expect(e.retireCalls).toEqual([]);
    expect(e.deletes).toEqual([]);
    expect(e.progress).toEqual([]);
  });

  it.each([{ olderGate: true }, { olderHub: true }])(
    "names the upgrade when the installed code or policy is older",
    async (older) => {
      const e = uninstallEstate(older);
      const { r, printed, asked } = await run(e, () => e.inventory.install_id);
      expect(r.code).toBe("UNINSTALL_NOT_READ");
      expect(printed).toContain(UNINSTALL_UPGRADE);
      expect(printed.join(" ")).not.toContain("AccessDenied");
      expect(asked).toEqual([]);
      expect(e.deletes).toEqual([]);
      expect(e.progress).toEqual([]);
    },
  );

  describe("with decoys recorded in the registry", () => {
    const PATH = "wardensec/q2r3s4t5/embers";
    const recorded = { VersionIdsToStages: { seed: ["AWSPREVIOUS"], v1: ["AWSCURRENT"] } };
    const initial = { Description: INITIAL_EMBERS_DESCRIPTION, VersionIdsToStages: { seed: ["AWSCURRENT"] } };
    const reset = { VersionIdsToStages: { v1: ["AWSPREVIOUS"], [resetToken(PATH, "v1")]: ["AWSCURRENT"] } };
    const registration = {
      salt: "ab".repeat(32),
      embers: [
        { kind: "access_key" as const, h: "1".repeat(64), type_label: "IAM access key" },
        { kind: "role" as const, h: "2".repeat(64), type_label: "IAM role" },
        { kind: "secret" as const, h: "3".repeat(64), type_label: "Secrets Manager secret" },
      ],
      count: 3,
    };
    const command = `aws secretsmanager put-secret-value --region ${REGION} --secret-id ${PATH} --secret-string '{"v":1,"embers":[]}' --client-request-token ${resetToken(PATH, "v1")}`;

    it.each([
      ["EKS", "signed"],
      ["ECS", "signed"],
      ["EKS", "unsigned"],
      ["ECS", "unsigned"],
    ])("stops an %s uninstall with the removal %s before anything is asked or removed", async (hosting, removal) => {
      const e = uninstallEstate({
        ...(hosting === "ECS" ? { ecs: {} } : {}),
        ...(removal === "signed" ? {} : { decommission: false }),
        decoyRegistry: () => recorded,
        decoyRegistration: registration,
      });
      const { r, asked, printed } = await run(e, () => e.inventory.install_id);
      const text = printed.join("\n");
      expect(r, text).toEqual({ exit: 1, code: "UNINSTALL_REFUSED" });
      expect(text).toContain("3 registered decoys: 1 IAM access key, 1 IAM role, 1 Secrets Manager secret.");
      expect(text).toContain("Nothing was removed in this run.");
      expect(printed.map((line) => line.trim())).toContain(command);
      expect(asked).toEqual([]);
      expect(e.deletes).toEqual([]);
      expect(e.otherWrites).toEqual([]);
      expect(e.retireCalls).toEqual([]);
      expect(e.previews).toEqual([]);
    });

    it.each(["EKS", "ECS"])("completes the %s uninstall after the registry is cleared", async (hosting) => {
      let answer: Readonly<Record<string, unknown>> = recorded;
      const e = uninstallEstate({
        ...(hosting === "ECS" ? { ecs: {} } : {}),
        decoyRegistry: () => answer,
        decoyRegistration: registration,
      });
      expect((await run(e, () => e.inventory.install_id)).r.exit).toBe(1);
      answer = reset;
      const { r, printed } = await run(e, () => e.inventory.install_id);
      expect(r, printed.slice(-8).join("\n")).toEqual({ exit: 0, code: null });
      expect(printed.filter((line) => line.startsWith("DECOYS"))).toHaveLength(1);
    });

    it("says nothing and reads twice when the registry holds the hub's empty value", async () => {
      let reads = 0;
      const e = uninstallEstate({
        decoyRegistry: () => {
          reads++;
          return initial;
        },
      });
      const { r, printed } = await run(e, () => e.inventory.install_id);
      expect(r.exit, printed.slice(-8).join("\n")).toBe(0);
      expect(printed.join("\n")).not.toContain("DECOYS");
      expect(reads).toBe(2);
    });

    it.each(["EKS", "ECS"])("keeps the %s hub when decoys are recorded after the removal started", async (hosting) => {
      const files = new Map<string, { text: string; mode: number }>();
      const answers: Readonly<Record<string, unknown>>[] = [initial, recorded];
      let answer: Readonly<Record<string, unknown>> = initial;
      const e = uninstallEstate({
        ...(hosting === "ECS" ? { ecs: {} } : {}),
        decoyRegistry: () => {
          answer = answers.shift() ?? answer;
          return answer;
        },
      });
      const first = await run(e, () => e.inventory.install_id, files);
      const text = first.printed.join("\n");
      expect(first.r, text).toEqual({ exit: 1, code: "UNINSTALL_STEP_FAILED" });
      expect(text).toContain("DecoysRecorded");
      expect(text).toContain("The hub was not removed.");
      expect(text).toContain(command);
      expect(e.stacks.has("wardensec-hub")).toBe(true);
      expect(e.deletes.filter((line) => line.startsWith("retire stack "))).toEqual([]);
      expect(e.retireCalls.map((c) => c.step)).not.toContain("stacks");
      answer = reset;
      const second = await run(e, () => e.inventory.install_id, files);
      expect(second.r, second.printed.slice(-8).join("\n")).toEqual({ exit: 0, code: null });
      expect(e.stacks.size).toBe(0);
    });

    it.each(["EKS", "ECS"])("reads the registry again before a later request on %s", async (hosting) => {
      let reads = 0;
      let shift = 0;
      const e = uninstallEstate({
        ...(hosting === "ECS" ? { ecs: {} } : {}),
        slowDelete: {
          ms: { "wardensec-defend": 40 * 60_000 },
          advance: (ms) => {
            shift += ms;
          },
        },
        decoyRegistry: () => (reads++ < 2 ? initial : recorded),
      });
      const { r, printed } = await run(
        e,
        () => e.inventory.install_id,
        undefined,
        false,
        () => NOW + shift,
        undefined,
        {
          onSleep: (ms) => {
            shift += ms;
          },
        },
      );
      const text = printed.join("\n");
      expect(r, text).toEqual({ exit: 1, code: "UNINSTALL_STEP_FAILED" });
      expect(text).toContain("This install's decoy registry has been written to");
      expect(text).toContain("The hub was not removed.");
      expect(e.retireCalls.filter((c) => c.step === "stacks")).toHaveLength(1);
      expect(e.stacks.has("wardensec-hub")).toBe(true);
    });

    it.each(["signed", "unsigned"])(
      "stops a %s removal while the registry is scheduled for deletion, recorded or not",
      async (removal) => {
        for (const versions of [recorded, initial, reset]) {
          const e = uninstallEstate({
            ...(removal === "signed" ? {} : { decommission: false }),
            decoyRegistry: () => ({ ...versions, DeletedDate: 1793000000 }),
            decoyRegistration: registration,
          });
          const { r, asked, printed } = await run(e, () => e.inventory.install_id);
          const text = printed.join("\n");
          expect(r, text).toEqual({ exit: 1, code: "UNINSTALL_REFUSED" });
          expect(text).toContain(`The decoy registry ${PATH} is scheduled for deletion`);
          expect(printed.map((line) => line.trim())).toContain(
            `aws secretsmanager restore-secret --region ${REGION} --secret-id ${PATH}`,
          );
          expect(asked).toEqual([]);
          expect(e.deletes).toEqual([]);
          expect(e.otherWrites).toEqual([]);
        }
      },
    );

    it("still issues a preview and prints the decoys in it", async () => {
      const e = uninstallEstate({ ecs: {}, decoyRegistry: () => recorded, decoyRegistration: registration });
      const { r, printed } = await run(e, () => "", undefined, false, undefined, undefined, { preview: true });
      const text = printed.join("\n");
      expect(r, text).toEqual({ exit: 0, code: null });
      expect(text).toContain("Removal preview issued.");
      expect(text).toContain("DECOYS  3 registered decoys");
      expect(text).toContain(command);
      expect(e.previews).toHaveLength(1);
      expect(e.deletes).toEqual([]);
    });

    it("stops as not read when the registry read is denied", async () => {
      const e = uninstallEstate({ decoyRegistry: () => "denied" });
      const { r, asked, printed } = await run(e, () => e.inventory.install_id);
      expect(r, printed.join("\n")).toEqual({ exit: 1, code: "UNINSTALL_NOT_READ" });
      expect(printed.join("\n")).toContain(`The decoy registry ${PATH} could not be read`);
      expect(asked).toEqual([]);
      expect(e.deletes).toEqual([]);
    });
  });

  it("starts nothing without the typed install id", async () => {
    const e = uninstallEstate();
    const { r } = await run(e, () => "yes");
    expect(r).toEqual({ exit: 1, code: "UNINSTALL_NOT_APPROVED" });
    expect(e.deletes).toEqual([]);
    expect(e.retireCalls.map((c) => c.step)).toEqual(["inspect-cluster"]);
    expect(e.manifest()).toBeNull();
  });

  it("without a decommission in force asks nothing, starts nothing, and says the one thing to do and what to run after", async () => {
    const e = uninstallEstate({ decommission: false });
    e.progress.push('wardensec/q2r3s4t5/uninstall/01JA0000000000000000000000/progress.json\n{"state":"done"}');
    const { r, printed, asked, progress } = await run(e, () => e.inventory.install_id);
    expect(r).toEqual({ exit: 1, code: "UNINSTALL_NOT_SIGNED", approvalExplained: true });
    const text = printed.join("\n");
    expect(text).toContain("Nothing was removed.");
    expect(text).toContain("approver signs the removal with their passkey");
    expect(text).toContain("https://console.example.test/uninstall");
    expect(text).toContain("run `warden uninstall` again");
    // No typed id was asked for a run that cannot begin, and no progress was started.
    expect(asked).toEqual([]);
    expect(progress).toBeNull();
    expect(e.deletes).toEqual([]);
    expect(e.retireCalls).toEqual([]);
  });

  it("in an organization estate detaches the install guard before Decommission, so the run is not blocked", async () => {
    const e = uninstallEstate({ orgStack: true });
    const { progress, printed } = await run(e, () => e.inventory.install_id);
    // The guard came off first, before any delete; Decommission then passed and the cluster was retired.
    expect(removalDeletes(e)[0]).toBe("admin detach p-install1");
    expect(e.guard.attached).toBe(false);
    expect(e.calls.filter((c) => c.action === "DetachPolicy").map((c) => c.input)).toEqual([
      { PolicyId: "p-install1", TargetId: HUB_ACCOUNT },
    ]);
    const step = (a: string) => progress?.steps.find((s) => s.action === a);
    expect(step("confirm_decommission")?.status).toBe("done");
    expect(step("remove_namespaced_objects")?.status).toBe("done");
    // Nothing of the organization's is a step, and nobody is told to remove its guards while the hub stands.
    expect(progress?.steps.some((s) => s.target === "wardensec-org")).toBe(false);
    expect(printed.join("\n")).toContain("Keep the stack as it is while wardensec-hub stands");
  });

  it("waits after the hub for the organization's guards, finishes once they are lifted, and then reads the handoff done", async () => {
    const e = uninstallEstate({ orgStack: true });
    const files = new Map<string, { text: string; mode: number }>();
    const approve = () => e.inventory.install_id;
    const first = await run(e, approve, files);
    expect(first.r.exit, first.printed.join("\n")).toBe(1);
    expect(e.stacks.has("wardensec-hub")).toBe(false);
    expect(e.stacks.has("wardensec-base")).toBe(true);
    const waiting = first.printed.join("\n");
    expect(waiting).toContain("wardensec-hub is gone, and Wardensec-Guard-Hub p-guardhub1 from wardensec-org is still");
    expect(waiting).toContain("sets HubGuards to lifted on wardensec-org");
    expect(waiting).not.toContain("Customer-Baseline");
    // Nothing was tried against a guard that refuses it, now or on a second run that finds it still attached.
    const before = [...e.deletes];
    const again = await run(e, approve, files);
    expect(again.r.exit).toBe(1);
    expect(again.printed.join("\n")).toContain("Then run warden uninstall again to continue.");
    expect(e.deletes).toEqual(before);

    e.guard.hub = false;
    const finished = await run(e, approve, files);
    expect(finished.r, finished.printed.join("\n")).toEqual({ exit: 0, code: null });
    expect(e.stacks.has("wardensec-base")).toBe(false);
    const open = finished.printed.slice(finished.printed.indexOf("Uninstall finished.")).join("\n");
    expect(open).toContain("Still attached to this account by wardensec-org: Wardensec-NoData p-nodata001.");
    expect(open).toContain("The management account administrator now deletes wardensec-org.");

    // wardensec-org is deleted there, outside this session: the next run acknowledges it.
    e.guard.noData = false;
    const done = await run(e, approve, files);
    expect(done.r, done.printed.join("\n")).toEqual({ exit: 0, code: null });
    const closed = done.printed.slice(done.printed.indexOf("Uninstall finished.")).join("\n");
    expect(closed).toContain("No policy of wardensec-org is attached to this account any more.");
    expect(closed).not.toContain("Still attached");
    expect(e.calls.some((c) => c.action === "DeleteStack" && String(c.input.StackName).includes("wardensec-org"))).toBe(
      false,
    );
  });

  it.each([
    ["a policy still stands and every read is refused", { hub: false, unread: true }],
    ["wardensec-org was deleted and took the read with it", { hub: false, noData: false, unread: true }],
    ["only the no-data policy's read is refused", { hub: false, unread: "resource" }],
  ] as const)("does not finish when %s, and finishes once the policies are read", async (_name, after) => {
    const e = uninstallEstate({ orgStack: true });
    const files = new Map<string, { text: string; mode: number }>();
    const approve = () => e.inventory.install_id;
    expect((await run(e, approve, files)).r.exit).toBe(1);
    expect(e.stacks.has("wardensec-hub")).toBe(false);
    Object.assign(e.guard, after);
    // What AWS still lets go is removed; the uninstall says it is unfinished, on this run and on the next.
    for (let again = 0; again < 2; again += 1) {
      const held = await run(e, approve, files);
      const text = held.printed.join("\n");
      expect(held.r, text).toEqual({ exit: 1, code: "UNINSTALL_PROOF_NOT_READ" });
      expect(e.stacks.has("wardensec-base")).toBe(false);
      expect(text).toContain(
        "could not read which organization policies are attached to this account, so this uninstall",
      );
      expect(text).toContain("organizations:ListPoliciesForTarget");
      // One line says the check is not complete, and the search it did finish goes by its own name.
      expect(text).toContain("Final check: not complete. The uninstall is not finished until it is.");
      expect(text).toMatch(/^Tag search: \d+ left; 0 of them should not be there;/m);
      expect(text).not.toContain("After uninstall:");
      expect(text).not.toContain("Uninstall finished.");
      expect(text).not.toContain("No policy of wardensec-org is attached");
      expect([...files.values()].some((f) => /"state":\s*"done"/.test(f.text))).toBe(false);
      expect(e.progress.some((p) => /"state":\s*"done"/.test(p))).toBe(false);
    }
    Object.assign(e.guard, { hub: false, noData: false, unread: false });
    const finished = await run(e, approve, files);
    expect(finished.r, finished.printed.join("\n")).toEqual({ exit: 0, code: null });
    expect(finished.printed).toContain("Uninstall finished.");
  });

  it("stays unfinished on unread policies when the approval has expired and every step is settled", async () => {
    const e = uninstallEstate({ orgStack: true });
    const files = new Map<string, { text: string; mode: number }>();
    const approve = () => e.inventory.install_id;
    expect((await run(e, approve, files)).r.exit).toBe(1);
    Object.assign(e.guard, { hub: false, unread: true });
    expect((await run(e, approve, files)).r).toEqual({ exit: 1, code: "UNINSTALL_PROOF_NOT_READ" });
    const later = () => NOW + 3 * 86_400_000;
    const unread = await run(e, approve, files, false, later);
    const text = unread.printed.join("\n");
    expect(unread.r, text).toEqual({ exit: 1, code: "UNINSTALL_PROOF_NOT_READ" });
    expect(text).toContain("could not read which organization policies are attached to this account");
    Object.assign(e.guard, { unread: false });
    const read = await run(e, approve, files, false, later);
    expect(read.r.code, read.printed.join("\n")).not.toBe("UNINSTALL_PROOF_NOT_READ");
    expect(read.printed.join("\n")).toContain("Still attached to this account by wardensec-org: Wardensec-NoData");
  });

  it("stops at the first delete AWS refuses when the guards still stand and cannot be read", async () => {
    const e = uninstallEstate({ orgStack: true });
    const files = new Map<string, { text: string; mode: number }>();
    const approve = () => e.inventory.install_id;
    expect((await run(e, approve, files)).r.exit).toBe(1);
    Object.assign(e.guard, { unread: true });
    for (let again = 0; again < 2; again += 1) {
      const held = await run(e, approve, files);
      const text = held.printed.join("\n");
      expect(held.r.exit, text).toBe(1);
      expect(text).not.toContain("Uninstall finished.");
      expect(e.stacks.has("wardensec-base")).toBe(true);
      expect(e.progress.some((p) => /"state":\s*"done"/.test(p))).toBe(false);
    }
    Object.assign(e.guard, { hub: false, noData: false, unread: false });
    const finished = await run(e, approve, files);
    expect(finished.r, finished.printed.join("\n")).toEqual({ exit: 0, code: null });
  });

  it("finishes in an account that has left its organization, where no policy can be attached", async () => {
    const e = uninstallEstate({ orgStack: true });
    const files = new Map<string, { text: string; mode: number }>();
    const approve = () => e.inventory.install_id;
    expect((await run(e, approve, files)).r.exit).toBe(1);
    Object.assign(e.guard, { hub: false, noData: false, unread: "left" });
    const finished = await run(e, approve, files);
    expect(finished.r, finished.printed.join("\n")).toEqual({ exit: 0, code: null });
    expect(finished.printed.join("\n")).toContain("No policy of wardensec-org is attached to this account any more.");
  });

  it("says the detach may have worked when its answer was lost and another policy took the name", async () => {
    const e = uninstallEstate({ orgStack: true, detach: "lost_replaced" });
    const files = new Map<string, { text: string; mode: number }>();
    const { progress, printed } = await run(e, () => e.inventory.install_id, files);
    expect(progress?.steps.find((s) => s.action === "confirm_decommission")?.code).toBe(
      "GuardNotDetached.GuardReplaced",
    );
    const text = printed.join("\n");
    expect(text).toContain("p-install1 is no longer attached, so that request may have detached it");
    expect(text).toContain("A different policy with the same name is attached now: p-foreign1");
    expect(text).not.toContain("detached nothing");
    expect(e.calls.filter((c) => c.action === "DetachPolicy").map((c) => c.input.PolicyId)).toEqual(["p-install1"]);
    expect(removalDeletes(e)).toEqual([]);
  });

  it("keeps a same-name replacement for the approved organization policy, and tells nobody to detach it", async () => {
    const e = uninstallEstate({ orgStack: true, foreignGuard: true });
    const { progress, printed } = await run(e, () => e.inventory.install_id);
    expect(progress?.steps.find((s) => s.action === "confirm_decommission")?.code).toBe(
      "GuardNotDetached.GuardIdentityChanged",
    );
    expect(e.guard.attached).toBe(true);
    expect(e.calls.some((c) => c.action === "DetachPolicy")).toBe(false);
    expect(removalDeletes(e)).toEqual([]);
    const text = printed.join("\n");
    expect(text).toContain(`account ${HUB_ACCOUNT} is the one this uninstall approved, p-install1`);
    expect(text).toContain("Do not detach a policy by its name");
    expect(text).toContain("InstallGuardPolicy of the stack wardensec-org");
    expect(text).not.toMatch(/(?<!not )detach (it|exactly|the policy)/i);
  });

  it.each([
    ["refused", "GuardNotDetached.AccessDeniedException", "detach exactly that policy from exactly that account"],
    ["lost_unapplied", "GuardNotDetached.GuardDetachUnconfirmed", "It may have been detached."],
    ["lost_unread", "GuardNotDetached.GuardDetachUnconfirmed", "It may have been detached."],
  ] as const)("says what is known when the guard's detach is %s", async (detach, code, words) => {
    const e = uninstallEstate({ orgStack: true, detach });
    const { progress, printed } = await run(e, () => e.inventory.install_id);
    expect(progress?.steps.find((s) => s.action === "confirm_decommission")?.code).toBe(code);
    const text = printed.join("\n");
    expect(text).toContain(words);
    expect(text).toContain("p-install1");
    expect(text).not.toContain("nothing was removed");
    expect(e.calls.filter((c) => c.action === "DetachPolicy")).toHaveLength(1);
    expect(e.calls.some((c) => c.action === "DeleteStack")).toBe(false);
  });

  it("goes on when the detach took effect and only its answer was lost", async () => {
    const e = uninstallEstate({ orgStack: true, detach: "lost_applied" });
    const { progress } = await run(e, () => e.inventory.install_id);
    expect(progress?.steps.find((s) => s.action === "confirm_decommission")?.status).toBe("done");
    expect(e.stacks.has("wardensec-hub")).toBe(false);
  });

  it.each([
    ["case 1", { nodeStillRegistered: true }, "SharedNodeTrafficRegistered"],
    ["case 2", { sharedPrivateDns: true }, "SharedPrivateDnsOn"],
  ] as const)(
    "%s stops signed teardown before deleting any stack with active shared traffic",
    async (_id, options, code) => {
      const e = uninstallEstate(options);
      const { r, progress } = await run(e, () => e.inventory.install_id);
      expect(r).toMatchObject({ exit: 1, code: "UNINSTALL_STEP_FAILED" });
      expect(progress?.steps).toContainEqual(expect.objectContaining({ status: "failed", code }));
      expect(e.deletes.some((item) => item.startsWith("retire stack "))).toBe(false);
    },
  );

  it.each(["eks", "ecs"] as const)("cleans the validation CNAMEs from the %s install's zone", async (hosting) => {
    const e = uninstallEstate({ validationZone: "own", ...(hosting === "ecs" ? { ecs: {} } : {}) });
    vi.mocked(delegationWithdrawn).mockResolvedValue({ state: "still_delegated", ttl: 172_800 });
    const { r, printed } = await run(e, () => e.inventory.install_id);
    expect(r).toMatchObject({ code: "UNINSTALL_STEP_FAILED" });
    expect(e.deletes, printed.slice(-12).join("\n")).toContain(`admin records ${VALIDATION_ZONE}`);
    expect(e.zones.has(VALIDATION_ZONE)).toBe(true);
    expect(e.stacks.has("wardensec-edge")).toBe(false);
    vi.mocked(delegationWithdrawn).mockResolvedValue({ state: "withdrawn" });
  });

  it.each(["eks", "ecs"] as const)("identifies the retained customer CNAMEs on %s", async (hosting) => {
    const e = uninstallEstate({ validationZone: "customer", ...(hosting === "ecs" ? { ecs: {} } : {}) });
    const { r, printed } = await run(e, () => e.inventory.install_id);
    expect(r, printed.slice(-12).join("\n")).toMatchObject({ exit: 0 });
    const retained = printed.slice(printed.indexOf("Retained DNS records"));
    for (const { Name, ResourceRecords } of VALIDATION_SETS)
      expect(retained).toContainEqual(
        expect.stringContaining(`${Name} (CNAME record to ${ResourceRecords[0]?.Value}) in hosted zone ZCUSTOMER`),
      );
    expect(e.calls.some((call) => call.action === "ChangeResourceRecordSets")).toBe(false);
  });

  it("distinguishes unread authoritative DNS from a live delegation", async () => {
    vi.mocked(delegationWithdrawn).mockResolvedValue({ state: "unread_dns" });
    try {
      const e = uninstallEstate({ ecs: {} });
      const { r, printed } = await run(e, () => e.inventory.install_id);
      expect(r.exit).toBe(1);
      expect(printed.join("\n")).toContain("The authoritative parent DNS could not be read");
      expect(printed.join("\n")).toContain("https://wardensec.ai/docs/removal#networks-that-block-public-checks");
      expect(printed.join("\n")).not.toContain("still delegates");
      expect(e.zones.has(VALIDATION_ZONE)).toBe(true);
      expect(e.calls.some((call) => call.action === "DeleteHostedZone")).toBe(false);
    } finally {
      vi.mocked(delegationWithdrawn).mockResolvedValue({ state: "withdrawn" });
    }
  });

  it("keeps a delegated zone and names its four parent records", async () => {
    vi.mocked(delegationWithdrawn).mockResolvedValue({ state: "still_delegated", ttl: 172_800 });
    const e = uninstallEstate();
    const { r, printed } = await run(e, () => e.inventory.install_id);
    expect(r).toMatchObject({ exit: 1, code: "UNINSTALL_STEP_FAILED" });
    for (const server of ["a", "b", "c", "d"])
      expect(printed.join("\n")).toContain(`wardensec.test. NS ns-${server}.dns.test.`);
    expect(e.zones.has(VALIDATION_ZONE)).toBe(true);
    expect(e.calls.some((call) => call.action === "DeleteHostedZone")).toBe(false);
    vi.mocked(delegationWithdrawn).mockResolvedValue({ state: "withdrawn" });
  });

  it("resumes zone removal after the certificate record deletion lands without a saved reply", async () => {
    const e = uninstallEstate({ validationZone: "own" });
    const files = new Map<string, { text: string; mode: number }>();
    const set = files.set.bind(files);
    files.set = (name, file) => {
      if (name.includes("/dns-changes/") && name.endsWith(".reply")) throw new Error("reply not saved");
      return set(name, file);
    };
    const approve = () => e.inventory.install_id;
    const first = await run(e, approve, files);
    expect(first.r.exit).toBe(1);
    expect(e.stacks.has("wardensec-hub")).toBe(false);
    expect(e.zones.has(VALIDATION_ZONE)).toBe(true);
    const second = await run(e, approve, files);
    expect(second.r.exit, second.printed.slice(-15).join("\n")).toBe(0);
    expect(e.zones.has(VALIDATION_ZONE)).toBe(false);
    expect(e.calls.filter((c) => c.action === "ChangeResourceRecordSets")).toHaveLength(1);
    expect([...files.keys()].some((name) => name.endsWith(".absent"))).toBe(true);
  });

  it.each([false, true])(
    "reads the zone when the certificate snapshot is unknown (customer record: %s)",
    async (foreignZoneRecord) => {
      const e = uninstallEstate({ validationZone: "unread", foreignZoneRecord });
      const { r, printed } = await run(e, () => e.inventory.install_id);
      expect(r.exit, printed.slice(-12).join("\n")).toBe(foreignZoneRecord ? 1 : 0);
      expect(e.zones.has(VALIDATION_ZONE)).toBe(foreignZoneRecord);
      expect(e.calls.some((c) => c.action === "ChangeResourceRecordSets")).toBe(false);
    },
  );
  it("after the signed window, a finished removal turns to its kept buckets and deletes nothing it cannot bind", async () => {
    const files = new Map<string, { text: string; mode: number }>();
    const e = uninstallEstate();
    expect((await run(e, () => e.inventory.install_id, files)).r.exit).toBe(0);
    const deletes = e.deletes.length;
    const later = await run(
      e,
      () => e.inventory.install_id,
      files,
      false,
      () => NOW + 400 * 86_400_000,
    );
    expect(later.r, later.printed.slice(-8).join("\n")).toEqual({ exit: 1, code: "UNINSTALL_NOT_READ" });
    expect(later.printed).toContainEqual(
      expect.stringMatching(
        new RegExp(
          `^The kept buckets \\S+ and \\S+ could not be bound to install ${e.inventory.install_id}\\. Nothing was deleted\\.$`,
        ),
      ),
    );
    expect(later.printed.join("\n")).not.toContain("The signed removal window ended.");
    expect(e.deletes.length).toBe(deletes);
  });

  it("deletes a withdrawn zone only once the journal shows the withdrawal and its NS lifetime has passed", async () => {
    seedDelegation = false;
    try {
      const files = new Map<string, { text: string; mode: number }>();
      const e = uninstallEstate();
      batchRecorder(memoryNamesIo(files), "/journal").resetDelegationWithdrawal?.(
        e.inventory.install_id,
        VALIDATION_ZONE,
        172_800,
      );
      const first = await run(e, () => e.inventory.install_id, files);
      const withdrawn = e.clock();
      expect(first.r).toMatchObject({ exit: 1, code: "UNINSTALL_STEP_FAILED" });
      expect(first.printed.join("\n")).toContain(
        `The DNS zone wardensec.test stays. Wait until ${new Date(withdrawn + 172_800_000).toISOString()} for the recorded delegation TTL`,
      );
      expect(e.zones.has(VALIDATION_ZONE)).toBe(true);
      expect(
        batchRecorder(memoryNamesIo(files), "/journal").delegationWithdrawnAt?.(
          e.inventory.install_id,
          VALIDATION_ZONE,
        ),
      ).toEqual({
        at: withdrawn,
        ttl: 172_800,
      });
      const again = await run(
        e,
        () => e.inventory.install_id,
        files,
        false,
        () => withdrawn + 60_000,
      );
      expect(again.printed.join("\n")).toContain(
        `The DNS zone wardensec.test stays. Wait until ${new Date(withdrawn + 172_800_000).toISOString()} for the recorded delegation TTL`,
      );
      expect(e.calls.some((call) => call.action === "DeleteHostedZone")).toBe(false);
      // Past the signed window (four days after withdrawal, past the 72-hour effect window that starts when the
      // 1-hour solo lock ends), the zone is kept and named, with the reads and the command that removes it.
      const late = await run(
        e,
        () => e.inventory.install_id,
        files,
        false,
        () => withdrawn + 4 * 86_400_000,
      );
      expect(late.printed).toContain(
        "Then delete the empty zone with `aws --region us-east-1 route53 delete-hosted-zone --id " +
          VALIDATION_ZONE +
          "`.",
      );
      expect(e.zones.has(VALIDATION_ZONE)).toBe(true);
    } finally {
      seedDelegation = true;
    }
  });

  it("keeps a zone containing a record with no install evidence", async () => {
    const e = uninstallEstate({ foreignZoneRecord: true });
    const { r, printed } = await run(e, () => e.inventory.install_id);
    expect(r).toMatchObject({ exit: 1, code: "UNINSTALL_STEP_FAILED" });
    expect(printed.some((line) => line.includes("customer.wardensec.test. TXT"))).toBe(true);
    expect(e.zones.has(VALIDATION_ZONE)).toBe(true);
    expect(e.calls.some((c) => c.action === "ChangeResourceRecordSets" || c.action === "DeleteHostedZone")).toBe(false);
  });

  it("keeps a release repository recreated under its approved name", async () => {
    const repositoryCreatedAt: Record<string, Date> = {};
    const e = uninstallEstate({ repositoryCreatedAt });
    const { r, printed } = await run(e, () => {
      repositoryCreatedAt["wd-ImageRepository"] = new Date("2026-11-20T00:00:00Z");
      return e.inventory.install_id;
    });
    expect(r).toEqual({ exit: 1, code: "UNINSTALL_STEP_FAILED" });
    expect(printed.join("\n")).toContain("RepositoryIdentityUnverified");
    expect(e.repositories.get("wd-ImageRepository")).toBe(4);
    expect(e.calls.filter((c) => c.action === "ExecuteChangeSet").map((c) => c.input.StackName)).toEqual([
      e.stackIdOf("wardensec-edge"),
    ]);
  });

  it("reports already accepted versions separately from failed versions in a partial S3 batch", async () => {
    const options = { partialObjectDeletes: true };
    const e = uninstallEstate(options);
    const files = new Map<string, { text: string; mode: number }>();
    const { r, printed } = await run(e, () => e.inventory.install_id, files);
    expect(r).toEqual({ exit: 1, code: "UNINSTALL_STEP_FAILED" });
    expect(printed).toContain("S3 version o0 (v0): removal accepted.");
    expect(printed).toContain("S3 version o1 (v1): failed.");
    const request = [...files].find(
      ([name, value]) =>
        name.includes("uninstall-batches/") && name.endsWith(".request") && JSON.parse(value.text).items.length === 3,
    );
    const reply = request && files.get(request[0].replace(/\.request$/, ".reply"));
    expect(JSON.parse(reply?.text ?? "null")).toEqual(["removal accepted", "failed", "failed"]);
    expect(request).toBeDefined();
    expect(e.calls.some((call) => call.action === "DeleteBucket")).toBe(false);
    const first = e.calls.find((call) => call.action === "DeleteObjects");
    const atRetry = e.calls.length;
    options.partialObjectDeletes = false;
    const retry = await run(e, () => e.inventory.install_id, files);
    expect(retry.r.exit, retry.printed.join("\n")).toBe(0);
    const retried = e.calls
      .slice(atRetry)
      .find((call) => call.action === "DeleteObjects" && call.input.Bucket === first?.input.Bucket);
    expect(retried?.input.Delete).toMatchObject({
      Objects: [
        { Key: "o1", VersionId: "v1" },
        { Key: "o2", VersionId: "v2" },
      ],
    });
  });

  it("a refused guard detach stops the run at Decommission with nothing removed", async () => {
    const e = uninstallEstate({ orgStack: true });
    const calls = e.calls;
    const { progress } = await run(
      {
        ...e,
        loader: (pkg) => (pkg === "@aws-sdk/client-organizations" ? Promise.reject(new Error("no")) : e.loader(pkg)),
      },
      () => e.inventory.install_id,
    );
    expect(progress?.steps.find((s) => s.action === "confirm_decommission")?.status).toBe("failed");
    expect(removalDeletes(e)).toEqual([]);
    expect(calls.some((c) => c.action === "DeleteStack")).toBe(false);
  });
  it("acts on no id the stacks do not hold: a planted footprint naming a customer's bucket, key and logs is refused", async () => {
    const swap: Record<string, string> = {
      [EDGE_LOG_BUCKET]: "customer-data",
      "wd-AdvisoriesBucket": "customer-data",
      "wd-SecretsKey": "customer-key",
      "wd-LedgerLogGroup": "customer-logs",
    };
    const e = uninstallEstate({
      written: (inv) => ({ ...inv, rows: inv.rows.map((r) => ({ ...r, id: swap[r.id] ?? r.id })) }),
      foreignBuckets: { "customer-data": 5 },
    });
    const { r, progress } = await run(e, () => e.inventory.install_id);
    expect(r.exit).toBe(1);
    // The customer's bucket was never listed, emptied or deleted; no customer key or log group was touched.
    const touched = e.calls.filter((c) => c.service === "s3" && c.input.Bucket === "customer-data");
    expect(touched).toEqual([]);
    expect(e.buckets.get("customer-data")).toBe(5);
    expect(e.deletes.filter((d) => d.includes("customer"))).toEqual([]);
    const refused = (progress?.steps ?? []).filter((s) => s.code === "IdNotStackOwned").map((s) => s.target);
    expect(refused.length).toBeGreaterThan(0);
    expect(refused).toContain("LedgerLogGroup");
    expect(e.calls.some((c) => c.service === "kms" && c.input.KeyId === "customer-key")).toBe(false);
  });
});

// The stopped entry meets a first signature: it records the adoption and tells the launcher to carry on (exit 76).
describe("warden uninstall --stopped, when the install has its first signature", () => {
  const status = (over: Record<string, unknown> = {}) =>
    ({
      mode: "post_genesis",
      install_id: "abcd2345",
      adopted: { version: "v0.1.0", release_sha256: "a".repeat(64) },
      ...over,
    }) as unknown as import("../upgrade.js").UpgradeStatus;
  const go = async (
    adoptionStatus: (() => Promise<import("../upgrade.js").UpgradeStatus>) | undefined,
    release: import("../gate-client.js").LocalRelease | null = null,
  ) => {
    const e = uninstallEstate();
    const printed: string[] = [];
    const written = new Map<string, string>();
    const r = await uninstallEntry({
      aws: setupAws({ region: REGION, loader: e.loader }),
      readOnly: readOnlyAws({ region: REGION, loader: e.loader }),
      loader: e.loader,
      transport: e.transport,
      region: REGION,
      account: HUB_ACCOUNT,
      partition: "aws",
      caller: `arn:aws:sts::${HUB_ACCOUNT}:assumed-role/Admin/you`,
      ask: () => Promise.resolve(""),
      print: (lines) => void printed.push(...lines),
      now: () => NOW,
      sleep: async () => undefined,
      fold: e.fold,
      stopped: { release },
      journalDir: "/journal",
      namesIo: {
        mkdir: () => undefined,
        write: (f, t) => void written.set(f, t),
        rename: (a, b) => {
          written.set(b, written.get(a) ?? "");
          written.delete(a);
        },
        read: (f) => written.get(f) ?? null,
        dirs: () => [],
      },
      adoptedIo: {
        mkdir: () => undefined,
        write: (f, t) => void written.set(f, t),
        rename: (a, b) => {
          written.set(b, written.get(a) ?? "");
          written.delete(a);
        },
      },
      ...(adoptionStatus === undefined ? {} : { adoptionStatus }),
    });
    expectUninstallWrites([...e.calls, ...e.otherWrites], false, () => false);
    return { r, printed, e, written };
  };

  it("records the adoption and exits 76 so the launcher runs the signed uninstall on that release", async () => {
    const { r, printed, written, e } = await go(() => Promise.resolve(status()));
    expect(r).toEqual({ exit: 76, code: null });
    expect(printed.join("\n")).toContain(
      `This install has its first signature. Its adopted release is v0.1.0 (${"a".repeat(12)}); this machine has recorded it and runs the signed uninstall on that release now.`,
    );
    const record = written.get("/journal/abcd2345/adopted");
    expect(record).toContain("release v0.1.0");
    expect(record).toContain(`sha256 ${"a".repeat(64)}`);
    expect(e.deletes).toEqual([]);
  });

  it("takes the same stopped removal when this machine holds the release setup last ran", async () => {
    const local = { verified: {} as never, read: () => null };
    const { r, e } = await go(() => Promise.resolve(status()), local);
    expect(r).toEqual({ exit: 76, code: null });
    expect(e.deletes).toEqual([]);
  });

  it("says warden refresh and exits 1 when the status cannot be read", async () => {
    const { r, printed, written, e } = await go(() => Promise.reject(new Error("no answer")));
    expect(r).toEqual({ exit: 1, code: null });
    expect(printed.join("\n")).toContain("run `warden refresh`, then `warden uninstall`. Nothing was changed.");
    expect(written.size).toBe(0);
    expect(e.deletes).toEqual([]);
  });

  it("says warden refresh and exits 1 when the status names no adopted release", async () => {
    const { r } = await go(() => Promise.resolve(status({ mode: "pre_genesis", adopted: null })));
    expect(r).toEqual({ exit: 1, code: null });
  });
});

// The signed run that went on past its hub and then stopped: the hub is gone, so the ledger and the inventory cannot be
// read and the launcher always takes this path (an adoption is recorded). The names the run wrote finish it.
describe("warden uninstall after a signed removal took the hub", () => {
  const ID = "q2r3s4t5";
  const who = { install: ID, account: HUB_ACCOUNT, region: REGION };
  const SPOOL = `wardensec-spool-${HUB_ACCOUNT}-${ID}`;
  const STATE = `wardensec-state-${HUB_ACCOUNT}-${ID}`;
  const rows: NameRow[] = [
    { verb: "keep", reason: "object_lock", kind: "AWS::S3::Bucket", name: STATE },
    { verb: "remove", kind: "AWS::S3::Bucket", name: SPOOL },
  ];
  const go = async (files: Map<string, { text: string; mode: number }>) => {
    const e = uninstallEstate();
    if (files.size > 0) {
      const journal = targetsJournal(memoryNamesIo(files), "/journal", { ...who, partition: "aws" });
      journal.approve(
        Object.fromEntries(UNINSTALL_STACKS.map((name) => [name, name === "wardensec-hub" ? e.stackIdOf(name) : null])),
      );
      e.completeDeletion("wardensec-hub");
    } else {
      e.stacks.delete("wardensec-hub");
    }
    const printed: string[] = [];
    const r = await uninstallEntry({
      aws: setupAws({ region: REGION, loader: e.loader }),
      readOnly: readOnlyAws({ region: REGION, loader: e.loader }),
      loader: e.loader,
      transport: e.transport,
      region: REGION,
      account: HUB_ACCOUNT,
      partition: "aws",
      caller: `arn:aws:sts::${HUB_ACCOUNT}:assumed-role/Admin/you`,
      ask: () => Promise.resolve(ID),
      print: (lines) => void printed.push(...lines),
      now: () => NOW,
      sleep: async () => undefined,
      fold: e.fold,
      journalDir: "/journal",
      namesIo: memoryNamesIo(files),
    });
    expectUninstallWrites([...e.calls, ...e.otherWrites], false, () => false);
    return { r, text: printed.join("\n"), e };
  };

  it("reports what a names-only journal cannot establish after the hub is gone", async () => {
    const files = new Map([
      [
        `/journal/${ID}/${NAMES_FILE}`,
        { text: namesText({ ...who, read: "2026-11-04T09:00:00Z", rows }), mode: 0o600 },
      ],
    ]);
    const { r, text } = await go(files);
    expect(text).toContain("original machine");
    expect(text).toContain("Nothing was removed");
    expect(r.exit).toBe(1);
  });

  it("says it was not read when no names were written", async () => {
    const { r, text } = await go(new Map());
    expect(r).toEqual({ exit: 1, code: "UNINSTALL_NOT_READ" });
    expect(text).toContain("Uninstall: not read");
    expect(text).toContain("wardensec-gate");
    expect(text).toContain("original machine");
  });
});

describe("what the signed run writes to the journal", () => {
  const ID = "q2r3s4t5";
  const place = { account: HUB_ACCOUNT, region: REGION };
  const SPOOL = `wardensec-spool-${HUB_ACCOUNT}-${ID}`;
  const STATE = `wardensec-state-${HUB_ACCOUNT}-${ID}`;
  const SECRETS = "c0ffee00-1111-4222-8333-444455556666";
  const step = (action: string, kind: string, id: string, p: typeof place | null = place) => ({
    action,
    kind,
    id,
    place: p,
    quarantined: false,
  });
  const plan = {
    install_id: ID,
    survivors: [
      {
        place,
        kind: "AWS::S3::Bucket",
        name: "StateBucket",
        id: STATE,
        reason: "object_lock",
        usd_month: null,
        quarantined: false,
      },
    ],
    steps: [
      step("delete_retained", "AWS::S3::Bucket", SPOOL),
      step("schedule_key_deletion", "AWS::KMS::Key", SECRETS),
      step("delete_retained", "AWS::S3::Bucket", `wardensec-spool-${HUB_ACCOUNT}-zzzz2345`, {
        account: HUB_ACCOUNT,
        region: "eu-west-1",
      }),
      step("delete_stack", "", "", place),
    ],
  } as unknown as UninstallPlan;

  it("holds the plan's keeps and its removals after the stacks, in this Region, by exact name", () => {
    expect(namesOfPlan(plan, REGION)).toEqual([
      { verb: "keep", reason: "object_lock", kind: "AWS::S3::Bucket", name: STATE },
      { verb: "remove", kind: "AWS::S3::Bucket", name: SPOOL },
      { verb: "remove", kind: "AWS::KMS::Key", name: SECRETS },
    ]);
  });

  it("writes only rows the reader would accept", () => {
    const who = { install: ID, account: HUB_ACCOUNT, region: REGION };
    const bad: NameRow = { verb: "remove", kind: "AWS::S3::Bucket", name: STATE };
    expect(nameAccepted(bad, who)).toBe(false);
    expect(namesOfPlan(plan, REGION).every((r) => nameAccepted(r, who))).toBe(true);
  });

  it("says what stays in the same sentences on both paths", () => {
    // A plan with no cluster stack: nothing of EKS stays beside the survivors.
    const none = { rows: [] } as unknown as InstallInventory;
    const signed = staysText(plan, none);
    const stopped = staysLines(
      [{ stack: "wardensec-hub", name: STATE, kind: "AWS::S3::Bucket", reason: "object_lock" }],
      [],
      place,
    );
    expect(stopped).toEqual(signed.filter((l) => !l.startsWith("What stays keeps costing")));
    expect(staysLines([], [], place)).toEqual(staysText({ ...plan, survivors: [] } as unknown as UninstallPlan, none));
  });
});
it("keeps a console Deployment replaced before the confirmation card and refuses deletion", async () => {
  const e = uninstallEstate();
  const target = "Deployment/wardensec-console";
  e.kubeUids.set(target, "new-after-signing");
  const card = await run(e, () => "cancel");
  expect(card.printed.join(" ")).toContain("Kept Deployment/wardensec-console");
  const result = await run(e, () => e.inventory.install_id);
  expect(result.r.code, result.printed.join("\n")).toBe("UNINSTALL_STEP_FAILED");
  expect(result.printed.join(" ")).toContain("RETIRE_WRITER_UNVERIFIED");
  expect(result.printed.join(" ")).toContain(target);
  expect(e.kube.has(target)).toBe(true);
  expect(e.deletes).toEqual([]);
  expect(e.receipts.size).toBe(2);
  const manifest = JSON.parse(e.manifest() ?? "{}");
  expect(manifest.kube_objects.join(" ")).not.toContain("new-after-signing");
  expect(manifest.kept_after_signature).toEqual(["prod/Deployment/wardensec/wardensec-console/new-after-signing"]);
});

it.each([0, 1, null])("uses the decision's ledger time with a creation offset of %s seconds", async (offset) => {
  const target = "Role/gate";
  const e = uninstallEstate({
    creationTimestamp: (key, ms) =>
      key === target && offset === null
        ? undefined
        : new Date(ms + (key === target ? (offset ?? 0) : -1) * 1000).toISOString(),
  });
  const result = await run(e, () => e.inventory.install_id);
  expect(result.r.exit, result.printed.join("\n")).toBe(0);
  expect(e.kube.has(target)).toBe(true);
  expect(e.deletes).toContain("retire kube Deployment wardensec-console");
  expect(result.progress?.namespace?.keptAfterSignature).toContain("Role/gate");
});

it("keeps the recorded writer exclusion on retry and refuses deletion", async () => {
  const e = uninstallEstate();
  e.kubeUids.set("Deployment/wardensec-console", "new-after-signing");
  const files = new Map();
  const first = await run(e, () => e.inventory.install_id, files);
  expect(first.r.code).toBe("UNINSTALL_STEP_FAILED");
  const manifest = e.manifest();
  const retry = await run(e, () => e.inventory.install_id, files);
  expect(retry.printed.join(" ")).toContain("Deployment/wardensec-console");
  expect(retry.r.code).toBe("UNINSTALL_STEP_FAILED");
  expect(e.kube.has("Deployment/wardensec-console")).toBe(true);
  expect(e.deletes).toEqual([]);
  expect(e.manifest()).toBe(manifest);
});

it.each([200, 404])(
  "names an unread Deployment in the partial report and stops the retry on HTTP %s",
  async (status) => {
    const name = "wardensec-console";
    const e = uninstallEstate({
      missingKubeAnswer: (key) =>
        key !== `Deployment/${name}`
          ? undefined
          : {
              status,
              headers: {},
              body: Buffer.from(
                JSON.stringify(
                  status === 200 ? null : { kind: "Status", reason: "NotFound", details: { kind: "configmaps", name } },
                ),
              ),
            },
    });
    const files = new Map();
    const approve = () => e.inventory.install_id;
    const first = await run(e, approve, files);
    expect(first.r.code).toBe("UNINSTALL_STEP_FAILED");
    const detail = `Kubernetes could not verify Deployment/${name}. The removal stopped.`;
    expect(first.printed).toContain(detail);
    const mail = e.calls.find((c) => c.action === "Publish")?.input.Message;
    expect(mail).toMatch(/^Warden is being removed from [a-z2-7]+ by .+, signed /);
    expect(mail).not.toContain(`Already gone: Deployment ${name}`);
    const before = [...e.deletes];
    const retry = await run(e, approve, files);
    expect(retry.r.code).toBe("UNINSTALL_NOT_READ");
    expect(retry.printed).toContain(detail);
    expect(retry.printed).not.toContain(`Already gone: Deployment ${name}`);
    expect(e.deletes).toEqual(before);
  },
);

it("keeps the namespace default account without inviting controller recreation", async () => {
  const e = uninstallEstate({ fullWorkloads: true });
  expect(e.kube.has("ServiceAccount/default")).toBe(true);
  const result = await run(e, () => e.inventory.install_id);
  expect(result.r, result.printed.join("\n")).toEqual({ exit: 0, code: null });
  expect(e.kube.has("ServiceAccount/default")).toBe(true);
  expect(e.deletes).not.toContain("retire kube ServiceAccount default");
  expect(result.progress?.namespace?.others).toContain("serviceaccounts/default");
  expect(JSON.parse(e.manifest() ?? "{}").kube_objects.join(" ")).not.toContain("/ServiceAccount/wardensec/default/");
});

it("repeats terminal acknowledgement on resume without refreshing signed pins or deadline", async () => {
  const e = uninstallEstate({ refusedKubeDelete: "Role/gate" });
  const files = new Map<string, { text: string; mode: number }>();
  const approve = () => e.inventory.install_id;
  const first = await run(e, approve, files);
  expect(first.r.exit).toBe(1);
  const manifest = e.manifest();
  const approval = files.get(`/journal/${e.inventory.install_id}/uninstall-approval`)?.text;
  expect(approval).toBeDefined();
  const deletes = e.deletes.length;
  const stopped = await run(e, () => "stop", files);
  expect(stopped.asked).toEqual(first.asked);
  expect(stopped.r.exit).toBe(1);
  expect(e.deletes).toHaveLength(deletes);
  const resumed = await run(e, approve, files);
  expect(resumed.asked).toEqual(first.asked);
  expect(e.manifest()).toBe(manifest);
  expect(files.get(`/journal/${e.inventory.install_id}/uninstall-approval`)?.text).toBe(approval);
  expect(resumed.progress?.uninstall_id).toBe(first.progress?.uninstall_id);
});

it.each(["preview", "uninstall", "reappeared", "denied"])(
  "holds EKS removal for the customer's verifier rule (%s)",
  async (mode) => {
    let reads = 0;
    const e = uninstallEstate({
      verifierReference: () => ++reads > (mode === "reappeared" ? 1 : 0),
      denyRead: (action) => mode === "denied" && action === "DescribeSecurityGroups",
    });
    const { r, printed } = await run(
      e,
      () => e.inventory.install_id,
      undefined,
      false,
      undefined,
      undefined,
      mode === "preview" ? { preview: true } : {},
    );
    const text = printed.join("\n");
    if (mode === "denied") expect(text).toContain("Defend verifier group");
    else
      for (const expected of ["sg-00000000000000001", "sg-00000000000000002", REGION, "TCP 443", "warden uninstall"])
        expect(text).toContain(expected);
    expect(r.exit).toBe(mode === "preview" ? 0 : 1);
    expect(e.stacks.has("wardensec-defend")).toBe(true);
    if (mode !== "reappeared") expect(removalDeletes(e)).toHaveLength(0);
  },
);
