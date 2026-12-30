import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseTemplate } from "../../../tools/cfn.js";
import { AwsError } from "../../awslite/http.js";
import { operationToken } from "../../install/deploy-window.js";
import { GATE_STACK_NAMES } from "../api.js";
import { PRE_GENESIS_STACKS } from "../mode.js";
import { RecoveryStepFailed } from "../recovery-failed.js";
import {
  type CreateEvent,
  type FailedStack,
  GATE_OPERATION_TOKEN,
  type LogGroupRead,
  type RecoverReads,
  type RecoverWrites,
  readRecovery,
  removeKept,
  type StackResource,
} from "./index.js";

const ACCOUNT = "111122223333";
const INSTALL = "abcd2345";
const STACK_ID = `arn:aws:cloudformation:eu-west-1:${ACCOUNT}:stack/wardensec-hub/5d1e2f30-0000-4000-8000-0000000000f3`;
const CREATED = Date.parse("2026-11-01T14:20:00Z");
const KEY = "ba775042-1111-4222-8333-444455556666";
const RELEASE = "56c747e6".padEnd(64, "0");

class Estate implements RecoverReads {
  stackRead: FailedStack | null = {
    stackId: STACK_ID,
    status: "ROLLBACK_COMPLETE",
    createdMs: CREATED,
    roleArn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`,
    changeSetId: `arn:aws:cloudformation:eu-west-1:${ACCOUNT}:changeSet/wd-gate-0123456789abcdef-${"a".repeat(32)}/1`,
    tags: { "wardensec:install": INSTALL, "wardensec:release": RELEASE },
  };
  stocked = new Set<string>([RELEASE]);
  created: CreateEvent | null = { stackId: STACK_ID, reason: "User Initiated", token: "wardensec-0123456789abcdef" };
  list: StackResource[] = [];
  buckets = new Map<string, { held: number; tag: string; tags?: Record<string, string> | null }>();
  groups = new Map<string, LogGroupRead>();
  stack = () => Promise.resolve(this.stackRead);
  resources = () => Promise.resolve(this.list);
  creation = () => Promise.resolve(this.created);
  releaseStocked = (sha: string) => Promise.resolve(this.stocked.has(sha));
  bucket = (name: string) => {
    const b = this.buckets.get(name);
    return Promise.resolve(
      b === undefined
        ? null
        : {
            tags:
              b.tags !== undefined ? b.tags : { "aws:cloudformation:stack-id": b.tag, "wardensec:install": INSTALL },
            held: b.held,
          },
    );
  };
  logGroup = (name: string) => Promise.resolve(this.groups.get(name) ?? null);
}

const kept = (logicalId: string, type: string, physicalId: string): StackResource => ({
  logicalId,
  type,
  physicalId,
  status: "DELETE_SKIPPED",
  created: true,
  stackId: STACK_ID,
});
const IN = { stackName: "wardensec-hub", installId: INSTALL, account: ACCOUNT };
function full(): Estate {
  const e = new Estate();
  const state = `wardensec-state-${ACCOUNT}-${INSTALL}`;
  e.list = [
    kept("StateBucket", "AWS::S3::Bucket", state),
    kept("LedgerLogGroup", "AWS::Logs::LogGroup", `/wardensec/ledger/${INSTALL}`),
    {
      logicalId: "InstallWatcherRule",
      type: "AWS::Events::Rule",
      physicalId: null,
      status: "CREATE_FAILED",
      created: false,
      stackId: STACK_ID,
    },
    {
      logicalId: "HubRole",
      type: "AWS::IAM::Role",
      physicalId: "Wardensec-Hub-ReadOnly",
      status: "DELETE_COMPLETE",
      created: true,
      stackId: STACK_ID,
    },
  ];
  e.buckets.set(state, { held: 0, tag: STACK_ID });
  e.groups.set(`/wardensec/ledger/${INSTALL}`, { streams: 0 });
  return e;
}

it.each(["", "V2"] as const)("recovery evidence requires the installed role %s", async (suffix) => {
  const e = full();
  if (!e.stackRead) throw new Error("missing failed stack");
  const legacy = e.stackRead.roleArn;
  const input = { ...IN, deployRoleSuffix: suffix };
  e.stackRead = { ...e.stackRead, roleArn: legacy + suffix };
  expect((await readRecovery(e, input))?.refusals).toEqual([]);
  e.stackRead = { ...e.stackRead, roleArn: legacy + (suffix ? "" : "V2") };
  expect((await readRecovery(e, input))?.refusals[0]?.detail).toContain(`Wardensec-Deploy${suffix}`);
});

describe("reading a failed create", () => {
  it("is nothing for a stack that is absent or did not fail a create", async () => {
    const e = full();
    e.stackRead = null;
    expect(await readRecovery(e, IN)).toBeNull();
    for (const status of ["CREATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "DELETE_FAILED"]) {
      const f = full();
      (f.stackRead as { status: string }).status = status;
      expect(await readRecovery(f, IN), status).toBeNull();
    }
  });

  it("proves each kept resource and orders the removals: log groups before buckets", async () => {
    const r = await readRecovery(full(), IN);
    expect(r?.refusals).toEqual([]);
    expect(r?.recovery.kept.map((k) => [k.logical_id, k.removal])).toEqual([
      ["LedgerLogGroup", "delete"],
      ["StateBucket", "delete"],
    ]);
    const writes: string[] = [];
    const w: RecoverWrites = {
      deleteLogGroup: (n) => Promise.resolve(void writes.push(`group ${n}`)),
      deleteBucket: (n) => Promise.resolve(void writes.push(`bucket ${n}`)),
    };
    expect(await removeKept(w, r?.recovery as never)).toBe(2);
    expect(writes).toEqual([`group /wardensec/ledger/${INSTALL}`, `bucket wardensec-state-${ACCOUNT}-${INSTALL}`]);
  });

  it("stops at the first removal that fails with RecoveryStepFailed naming the call, the resource and the error, and lists what went before", async () => {
    const r = await readRecovery(full(), IN);
    const writes: string[] = [];
    const w: RecoverWrites = {
      deleteLogGroup: (n) => Promise.resolve(void writes.push(`group ${n}`)),
      deleteBucket: () => Promise.reject(new AwsError("s3", "DeleteBucket", "client", 403, "AccessDenied", "r1")),
    };
    const failure = await removeKept(w, r?.recovery as never).then(
      () => null,
      (e: unknown) => e,
    );
    expect(failure).toBeInstanceOf(RecoveryStepFailed);
    const f = failure as RecoveryStepFailed;
    expect(f.call).toBe("DeleteBucket");
    expect(f.resource).toContain(`wardensec-state-${ACCOUNT}-${INSTALL}`);
    expect(f.why).toContain("AccessDenied");
    expect(f.removed.map((x) => x.split(" ")[0])).toEqual(["LedgerLogGroup"]);
  });

  it("keeps the call and the words of a removal that names its own failure", async () => {
    const r = await readRecovery(full(), IN);
    const why = "its deletion protection could not be turned on again";
    const w: RecoverWrites = {
      deleteLogGroup: (n) => Promise.reject(new RecoveryStepFailed("PutLogGroupDeletionProtection", n, why)),
      deleteBucket: () => Promise.reject(new Error("not reached")),
    };
    await expect(removeKept(w, r?.recovery as never)).rejects.toMatchObject({
      call: "PutLogGroupDeletionProtection",
      why,
      removed: [],
    });
  });

  it.each([
    ["AWS::KMS::Key", KEY],
    ["AWS::KMS::Alias", `alias/wardensec-ledger-${INSTALL}`],
    ["AWS::Cognito::UserPool", "eu-west-1_RetainedP1"],
  ])("refuses administrator-owned %s even with a workload stack record", async (type, id) => {
    const e = full();
    e.list.push(kept("Unexpected", type, id));
    const r = await readRecovery(e, IN);
    expect(r?.refusals.map((issue) => issue.detail).join(" ")).toContain("administrator owns");
    expect(r?.recovery.kept.find((row) => row.physical_id === id)?.removal).toBe("none");
    if (!r) throw new Error("missing recovery result");
    await expect(
      removeKept({} as RecoverWrites, {
        ...r.recovery,
        kept: [
          {
            logical_id: "Unexpected",
            resource_type: type,
            physical_id: id,
            proof: "stale record",
            removal: "delete",
          },
        ],
      }),
    ).rejects.toThrow("no removal");
  });

  it("counts what is already gone as done, so a recovery cut short resumes", async () => {
    const e = full();
    e.buckets.clear();
    const r = await readRecovery(e, IN);
    expect(r?.refusals).toEqual([]);
    expect(r?.recovery.kept.filter((k) => k.removal === "none").map((k) => [k.logical_id, k.proof])).toEqual([
      ["StateBucket", "already gone"],
    ]);
  });

  const refused = async (e: Estate) => (await readRecovery(e, IN))?.refusals.map((x) => x.detail) ?? [];

  it("refuses a log group that holds a stream", async () => {
    const e = full();
    e.groups.set(`/wardensec/ledger/${INSTALL}`, { streams: 1 });
    const why = (await refused(e)).join(" ");
    expect(why).toContain("holds log streams");
  });

  it("refuses what it may not read, and removes nothing it could not prove", async () => {
    const e = full();
    e.bucket = () => Promise.reject(Object.assign(new Error("denied"), { code: "AccessDeniedException" }));
    const r = await readRecovery(e, IN);
    expect(r?.refusals.map((x) => x.detail).join(" ")).toContain("could not be read (AccessDeniedException)");
    expect(r?.recovery.kept.find((k) => k.logical_id === "StateBucket")?.removal).toBe("none");
  });

  it("refuses a stack whose rollback left a resource unsettled", async () => {
    const e = full();
    (e.stackRead as { status: string }).status = "ROLLBACK_FAILED";
    e.list.push({
      logicalId: "Pager",
      type: "AWS::SNS::Topic",
      physicalId: "arn:aws:sns:eu-west-1:111122223333:wardensec-pager",
      status: "DELETE_FAILED",
      created: true,
      stackId: STACK_ID,
    });
    expect((await refused(e)).join(" ")).toContain(
      "Pager (AWS::SNS::Topic) is DELETE_FAILED: the rollback did not settle it",
    );
  });

  it("refuses a stack the gate did not create for this install, listing what it kept and reading none of it", async () => {
    const cases: Partial<FailedStack>[] = [
      { tags: { "wardensec:release": RELEASE } },
      { tags: { "wardensec:install": INSTALL, "wardensec:release": "f".repeat(64) } },
      { tags: { "wardensec:install": INSTALL, "wardensec:release": "56c747e6" } },
      { tags: { "wardensec:install": INSTALL } },
      { roleArn: "arn:aws:iam::111122223333:role/Admin" },
      { roleArn: "arn:aws:iam::999988887777:role/Wardensec-Deploy" },
      { roleArn: null },
      { changeSetId: "arn:aws:cloudformation:eu-west-1:111122223333:changeSet/by-hand/1" },
    ];
    for (const over of cases) {
      const e = full();
      e.stackRead = { ...(e.stackRead as FailedStack), ...over };
      let read = 0;
      e.bucket = () => Promise.resolve(void read++ as never);
      const r = await readRecovery(e, IN);
      expect(r?.recovery.kept.map((k) => [k.logical_id, k.removal])).toEqual([
        ["LedgerLogGroup", "none"],
        ["StateBucket", "none"],
      ]);
      expect(r?.recovery.stack_proof).toMatch(/^not proved: /);
      expect(r?.refusals[0]?.detail).toContain("is not provably this install's own create");
      expect(read).toBe(0);
    }
  });

  describe("a stack whose change set CloudFormation has cleared (ChangeSetId null)", () => {
    const cleared = (e: Estate) => {
      (e.stackRead as { changeSetId: string | null }).changeSetId = null;
      return e;
    };

    it("is this install's own when its create was User Initiated under the gate's operation token", async () => {
      const r = await readRecovery(cleared(full()), IN);
      expect(r?.refusals).toEqual([]);
      expect(r?.recovery.stack_proof).toContain("wardensec-0123456789abcdef");
      expect(r?.recovery.stack_proof).toContain("Wardensec-Deploy");
      expect(r?.recovery.kept.map((k) => k.removal)).not.toContain("none");
    });

    it("is the gate's token grammar that operationToken makes", () => {
      const token = operationToken({ random: (n) => new Uint8Array(n).fill(0xab) });
      expect(GATE_OPERATION_TOKEN.test(token)).toBe(true);
      expect(GATE_OPERATION_TOKEN.test("Console-CreateStack-1")).toBe(false);
    });

    it("is not proved by an event of another stack, another reason, another token, or none", async () => {
      for (const created of [
        { stackId: `${STACK_ID}x`, reason: "User Initiated", token: "wardensec-0123456789abcdef" },
        { stackId: STACK_ID, reason: "Console", token: "wardensec-0123456789abcdef" },
        { stackId: STACK_ID, reason: "User Initiated", token: "my-token" },
        { stackId: STACK_ID, reason: "User Initiated", token: null },
        null,
      ]) {
        const e = cleared(full());
        e.created = created;
        // No physical bucket corroborates the cleared event.
        e.buckets.clear();
        const r = await readRecovery(e, IN);
        expect(r?.refusals[0]?.detail, JSON.stringify(created)).toContain("is not provably this install's own create");
        expect(r?.recovery.kept.every((k) => k.removal === "none")).toBe(true);
        expect(r?.recovery.kept).toHaveLength(2);
      }
    });

    it("is proved by the kept resources when the event is unreadable: every bucket tagged with this stack and install", async () => {
      const e = cleared(full());
      e.creation = () => Promise.reject(new Error("denied"));
      const r = await readRecovery(e, IN);
      expect(r?.refusals).toEqual([]);
      expect(r?.recovery.stack_proof).toContain("every bucket it kept carries this stack's id and this install's tag");
    });

    it("is not proved by kept resources when only log groups were kept", async () => {
      const e = cleared(full());
      e.created = null;
      e.buckets.clear();
      e.list = e.list.filter((r) => r.type === "AWS::Logs::LogGroup");
      const r = await readRecovery(e, IN);
      expect(r?.refusals[0]?.detail).toContain("is not provably this install's own create");
      expect(r?.recovery.kept).toHaveLength(1);
    });

    it("keeps the other refusals: an administrator-owned key still stops it", async () => {
      const e = cleared(full());
      e.list.push(kept("LedgerKey", "AWS::KMS::Key", KEY));
      expect((await readRecovery(e, IN))?.refusals.map((x) => x.detail).join(" ")).toContain("administrator owns");
    });
  });

  it("removes the generation-named authority bucket only while it lists no object version", async () => {
    const name = `wardensec-authority-${ACCOUNT}-${INSTALL}-g01`;
    const e = full();
    e.list.push(kept("AuthorityBucket", "AWS::S3::Bucket", name));
    e.buckets.set(name, { held: 0, tag: STACK_ID });
    const empty = await readRecovery(e, IN);
    expect(empty?.refusals).toEqual([]);
    expect(empty?.recovery.kept.find((k) => k.logical_id === "AuthorityBucket")?.removal).toBe("delete");
    e.buckets.set(name, { held: 1, tag: STACK_ID });
    const held = await readRecovery(e, IN);
    expect(held?.refusals.map((x) => x.detail).join(" ")).toContain(
      `AuthorityBucket (AWS::S3::Bucket) ${name} holds object versions or delete markers`,
    );
    expect(held?.recovery.kept.find((k) => k.logical_id === "AuthorityBucket")?.removal).toBe("none");
  });

  it("reads a stack that never executed (REVIEW_IN_PROGRESS) as an empty shell to remove, on the same facts", async () => {
    const e = full();
    (e.stackRead as { status: string }).status = "REVIEW_IN_PROGRESS";
    e.list = [];
    e.buckets.clear();
    e.groups.clear();
    const r = await readRecovery(e, IN);
    expect(r?.refusals).toEqual([]);
    expect(r?.recovery.kept).toEqual([]);
    expect(r?.recovery.stack_proof).toContain("never executed");
    e.stackRead = { ...(e.stackRead as FailedStack), tags: { "wardensec:install": "zzzz2345" } };
    expect((await readRecovery(e, IN))?.refusals[0]?.detail).toContain("is not provably this install's own create");
  });

  describe("a create still rolling back", () => {
    it("is waited for, then read as a recovery, when the caller can wait", async () => {
      const e = full();
      (e.stackRead as { status: string }).status = "ROLLBACK_IN_PROGRESS";
      let t = 0;
      const slept: number[] = [];
      const wait = {
        now: () => t,
        sleep: (ms: number) => {
          t += ms;
          slept.push(ms);
          if (slept.length === 2) (e.stackRead as { status: string }).status = "ROLLBACK_COMPLETE";
          return Promise.resolve();
        },
      };
      const r = await readRecovery(e, IN, wait);
      expect(r?.recovery.status).toBe("ROLLBACK_COMPLETE");
      expect(slept).toHaveLength(2);
    });

    it("a stack still being deleted is waited for, and once it is gone there is no recovery to plan", async () => {
      const e = full();
      (e.stackRead as { status: string }).status = "DELETE_IN_PROGRESS";
      let t = 0;
      let slept = 0;
      const wait = {
        now: () => t,
        sleep: (ms: number) => {
          t += ms;
          if (++slept === 2) e.stackRead = null;
          return Promise.resolve();
        },
      };
      expect(await readRecovery(e, IN, wait)).toBeNull();
      expect(slept).toBe(2);
    });

    it("is nothing, after a bounded wait, when it never settles; and nothing without a clock", async () => {
      const e = full();
      (e.stackRead as { status: string }).status = "ROLLBACK_IN_PROGRESS";
      let t = 0;
      const wait = {
        now: () => t,
        sleep: (ms: number) => {
          t += ms;
          return Promise.resolve();
        },
      };
      expect(await readRecovery(e, IN, wait)).toBeNull();
      expect(t).toBeLessThanOrEqual(300_000);
      expect(t).toBeGreaterThan(0);
      expect(await readRecovery(e, IN)).toBeNull();
    });
  });

  it("refuses a kept resource this stack's events never show it creating, and removes nothing", async () => {
    const e = full();
    e.list = e.list.map((r) => (r.type === "AWS::Logs::LogGroup" ? { ...r, created: false } : r));
    const r = await readRecovery(e, IN);
    expect(r?.refusals.map((x) => x.detail).join(" ")).toContain("has no CREATE_COMPLETE in this stack's events");
    expect(r?.recovery.kept.find((k) => k.logical_id === "LedgerLogGroup")?.removal).toBe("none");
  });

  it("refuses a kept resource named for another install", async () => {
    const e = full();
    e.list = [kept("StateBucket", "AWS::S3::Bucket", `wardensec-state-${ACCOUNT}-zzzz2345`)];
    expect((await refused(e)).join(" ")).toContain("is not named for this install");
  });

  it("recovers a half-created edge through its stack without any protection or detach write", async () => {
    const e = new Estate(),
      stackId = STACK_ID.replace("wardensec-hub", "wardensec-edge");
    const acl = `arn:aws:wafv2:eu-west-1:${ACCOUNT}:regional/webacl/wardensec-edge/${KEY}`;
    const arn = `arn:aws:elasticloadbalancing:eu-west-1:${ACCOUNT}:loadbalancer/app/wardensec-${INSTALL}-e1/0000000000000001`;
    if (!e.stackRead) throw new Error("Missing fixture");
    e.stackRead = { ...e.stackRead, stackId, edgeWebAclArn: acl, edgeProtection: "off", status: "CREATE_FAILED" };
    let state: "off" | "on" | "absent" = "off";
    const observed: string[] = [];
    const reads = Object.assign(e, {
      edgeProtection: (id: string) => {
        observed.push(id);
        return Promise.resolve(state);
      },
    });
    e.list = [
      {
        stackId,
        logicalId: "Alb",
        type: "AWS::ElasticLoadBalancingV2::LoadBalancer",
        physicalId: arn,
        created: true,
        status: "CREATE_COMPLETE",
      },
      {
        stackId,
        logicalId: "WebAclAlbAssociation",
        type: "AWS::WAFv2::WebACLAssociation",
        physicalId: `wardensec-edge|${KEY}|REGIONAL`,
        created: true,
        status: "DELETE_SKIPPED",
      },
    ];
    const input = { ...IN, stackName: "wardensec-edge" };
    const checked = await readRecovery(reads, input);
    expect(checked?.refusals).toEqual([]);
    expect(checked?.recovery.kept.map((k) => k.removal)).toEqual(["none"]);
    state = "on";
    expect((await readRecovery(reads, input))?.refusals.length).toBeGreaterThan(0);
    state = "absent";
    e.list[0] = { ...(e.list[0] as StackResource), status: "DELETE_COMPLETE" };
    expect((await readRecovery(reads, input))?.refusals).toEqual([]);
    e.list[0] = { ...(e.list[0] as StackResource), physicalId: arn.replace(INSTALL, "eeeeeeee") };
    expect((await readRecovery(reads, input))?.refusals.length).toBeGreaterThan(0);
    expect(observed.every((a) => a === arn)).toBe(true);
  });
  // Every retained resource of every stack the gate plans before genesis is either one this recovery can prove empty
  // and its own, or one it never removes, with the reason the card prints.
  it("knows every kind of resource each pre-genesis stack act keeps", async () => {
    const removable = ["AWS::S3::Bucket", "AWS::Logs::LogGroup"];
    const neverWhy: Record<string, string> = {
      "AWS::Route53::HostedZone": "name servers may already be delegated to",
      "AWS::IAM::OIDCProvider": "roles Warden did not make may trust the provider",
      "AWS::EKS::Addon": "other workloads may already depend on the add-on",
    };
    const seen = new Set<string>();
    for (const stack of PRE_GENESIS_STACKS) {
      const text = readFileSync(`infra/cloudformation/${GATE_STACK_NAMES[stack]}.yaml`, "utf8");
      const res = (
        parseTemplate(text) as unknown as { Resources: Record<string, { Type: string; DeletionPolicy?: string }> }
      ).Resources;
      for (const [id, r] of Object.entries(res)) {
        if (r.DeletionPolicy !== "Retain" && r.DeletionPolicy !== "RetainExceptOnCreate") continue;
        seen.add(r.Type);
        if (r.Type === "AWS::WAFv2::WebACLAssociation") {
          expect([stack, id]).toEqual(["edge", "WebAclAlbAssociation"]);
          continue;
        }
        if (removable.includes(r.Type)) continue;
        const e = full();
        e.list = [kept(id, r.Type, `${id}-physical`)];
        const why = (await refused(e)).join(" ");
        expect(neverWhy[r.Type], `${stack} ${id} ${r.Type}`).toBeDefined();
        expect(why).toContain(neverWhy[r.Type] as string);
      }
    }
    expect([...seen].sort()).toEqual([
      "AWS::EKS::Addon",
      "AWS::IAM::OIDCProvider",
      "AWS::Logs::LogGroup",
      "AWS::S3::Bucket",
      "AWS::WAFv2::WebACLAssociation",
    ]);
  });
});

describe("a retained bucket CloudFormation did not tag", () => {
  const LOGS = `wardensec-edge-logs-${ACCOUNT}-${INSTALL}`;
  const OTHER = `arn:aws:cloudformation:eu-west-1:${ACCOUNT}:stack/wardensec-hub/aaaaaaaa-0000-4000-8000-000000000001`;
  // a template that sets Tags on the bucket gets none of CloudFormation's own
  const OWN_TAGS = { "wardensec:install": INSTALL, "wardensec:edge": "wardensec-edge", "wardensec:release": RELEASE };
  const edge = (
    over: { tags?: Record<string, string> | null; held?: number; record?: Partial<StackResource> } = {},
  ) => {
    const e = new Estate();
    e.list = [{ ...kept("EdgeLogBucket", "AWS::S3::Bucket", LOGS), ...over.record }];
    e.buckets.set(LOGS, { held: over.held ?? 0, tag: "", tags: over.tags === undefined ? OWN_TAGS : over.tags });
    return e;
  };
  const edgeIn = { ...IN, stackName: "wardensec-edge" };
  const line = (r: Awaited<ReturnType<typeof readRecovery>>) =>
    r?.recovery.kept.find((k) => k.logical_id === "EdgeLogBucket");

  it("is removed when the stack's own resource record names it and it carries this install's tag and is empty", async () => {
    const r = await readRecovery(edge(), edgeIn);
    expect(r?.refusals).toEqual([]);
    expect(line(r)?.removal).toBe("delete");
    expect(line(r)?.proof).toContain("named by the stack's own resource record (DELETE_SKIPPED)");
    expect(line(r)?.proof).toContain("this install's tag");
    expect(line(r)?.proof).toContain("no object version or delete marker");
  });

  it("is what proves the stack when the create event is unreadable, and the card says which proof held", async () => {
    const e = edge();
    (e.stackRead as { changeSetId: string | null }).changeSetId = null;
    e.created = null;
    const r = await readRecovery(e, edgeIn);
    expect(r?.refusals).toEqual([]);
    expect(r?.recovery.stack_proof).toContain("bucket");
    expect(r?.recovery.stack_proof).toContain("the stack's own resource record (DELETE_SKIPPED)");
    expect(line(r)?.removal).toBe("delete");
  });

  it("is still removed on its stack-id tag alone, which the record does not replace", async () => {
    const r = await readRecovery(
      edge({ tags: { "aws:cloudformation:stack-id": STACK_ID, "wardensec:install": INSTALL } }),
      edgeIn,
    );
    expect(r?.refusals).toEqual([]);
    expect(line(r)?.proof).toContain("its stack-id tag");
  });

  const refused: [string, ReturnType<typeof edge>, string][] = [
    ["a record under another stack id", edge({ record: { stackId: OTHER } }), "so it is not provably this create's"],
    ["a record with no stack id", edge({ record: { stackId: null } }), "so it is not provably this create's"],
    ["an object or a version", edge({ held: 1 }), "holds object versions or delete markers"],
    [
      "another install's tag",
      edge({ tags: { ...OWN_TAGS, "wardensec:install": "zzzz2345" } }),
      `no wardensec:install tag of ${INSTALL}`,
    ],
    [
      "no install tag",
      edge({ tags: { "wardensec:edge": "wardensec-edge" } }),
      `no wardensec:install tag of ${INSTALL}`,
    ],
    ["no tag set at all", edge({ tags: null }), `no wardensec:install tag of ${INSTALL}`],
    [
      "another stack's id tag, which contradicts the record",
      edge({ tags: { ...OWN_TAGS, "aws:cloudformation:stack-id": OTHER } }),
      "so it is not provably this create's",
    ],
  ];
  for (const [why, e, message] of refused) {
    it(`is refused with ${why}, and nothing is removed`, async () => {
      const r = await readRecovery(e, edgeIn);
      if (message !== "") expect(r?.refusals.map((x) => x.detail).join(" ")).toContain(message);
      expect(r?.refusals.length ?? 0).toBeGreaterThan(0);
      expect(r?.recovery.kept.every((k) => k.removal === "none")).toBe(true);
    });
  }

  it("does not let a stack's record stand in for an earlier rollback's bucket: a hub bucket no record names still needs its tags", async () => {
    const state = `wardensec-state-${ACCOUNT}-${INSTALL}`;
    const e = new Estate();
    e.buckets.set(state, { held: 0, tag: "", tags: OWN_TAGS });
    const r = await readRecovery(e, IN);
    expect(r?.refusals.map((x) => x.detail).join(" ")).toContain("is not provably kept by an earlier rollback");
    expect(r?.recovery.kept.every((k) => k.removal === "none")).toBe(true);
  });

  it("keeps an occupied bucket and an unexpected administrator-owned pool", async () => {
    const e = edge({ held: 1 });
    e.list.push(kept("UserPool", "AWS::Cognito::UserPool", "eu-west-1_RetainedP1"));
    const r = await readRecovery(e, edgeIn);
    expect(r?.refusals).toHaveLength(2);
    expect(r?.recovery.kept.every((row) => row.removal === "none")).toBe(true);
  });
});
