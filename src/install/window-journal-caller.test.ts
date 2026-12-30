import { describe, expect, it } from "vitest";
import type { ZodType } from "zod";
import { WindowWorld } from "./__fixtures__/deploy-window.js";
import { serialEstateFixture } from "./__fixtures__/serial-estate.js";
import { AwsCallError, type AwsCaller } from "./aws-call.js";
import {
  ensureFuse,
  FUSE_GRACE_SECONDS,
  FuseLockStoreAbsent,
  fusePolicyArn,
  LEASE_TTL_SECONDS,
  openWindow,
  type WindowPort,
} from "./deploy-window.js";
import {
  callerCloseWindowJournal,
  callerFuseLock,
  callerSerialWindowJournal,
  readSerialWindowEstate,
  serialAdmissionVersion,
} from "./window-journal-caller.js";

// The administrator's fuse lock lives in DeploymentArtifacts, which wardensec-applier makes. A fresh A02 opens its first
// deploy window before that stack exists: S3 answers NoSuchBucket. The administrator then writes the fuse alone only
// when wardensec-applier, wardensec-gate and Wardensec-Applier-Fuse all read back absent; anything else stops.

const ACCOUNT = "111122223333";
const REGION = "eu-central-1";
const BUCKET = `wardensec-templates-${ACCOUNT}-${REGION}-abcd2345`;
const s = (ms: number) => Math.floor(ms / 1000);

type Answer = "absent" | "present" | "incomplete" | { code: string; status: number | null };
type Probe = "wardensec-applier" | "wardensec-gate" | "Wardensec-Applier-Fuse";

function account(o: { lock?: { code: string; status: number | null }; probes?: Partial<Record<Probe, Answer>> } = {}) {
  const calls: string[] = [];
  const fail = (service: string, action: string, a: { code: string; status: number | null }): never => {
    throw new AwsCallError(service, action, a.code, a.status);
  };
  const answer = (name: Probe) => o.probes?.[name] ?? "absent";
  const aws: AwsCaller = {
    call<T>(service: string, action: string, input: Readonly<Record<string, unknown>>, output: ZodType<T>) {
      calls.push(`${service}:${action} ${String(input.StackName ?? input.RoleName ?? input.Key)}`);
      const run = (): unknown => {
        if (service === "s3" && action === "GetObject") {
          if (input.Bucket !== BUCKET || input.ExpectedBucketOwner !== ACCOUNT)
            return fail("s3", action, { code: "AccessDenied", status: 403 });
          return fail("s3", action, o.lock ?? { code: "NoSuchBucket", status: 404 });
        }
        if (service === "s3" && action === "PutObject")
          return fail("s3", action, { code: "NoSuchBucket", status: 404 });
        if (service === "cloudformation" && action === "DescribeStacks") {
          const a = answer(String(input.StackName) as Probe);
          if (a === "present")
            return {
              Stacks: [
                {
                  StackId: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${String(input.StackName)}/00000000-0000-4000-8000-000000000001`,
                  StackName: input.StackName,
                  StackStatus: "CREATE_COMPLETE",
                  CreationTime: new Date("2026-12-01T00:00:00Z"),
                  Parameters: [{ ParameterKey: "InstallId", ParameterValue: "abcd2345" }],
                },
              ],
            };
          if (a === "absent")
            throw new AwsCallError("cloudformation", action, "ValidationError", 400, "Stack does not exist");
          if (a === "incomplete") return { Stacks: [], NextToken: "more" };
          return fail("cloudformation", action, a);
        }
        if (service === "iam" && action === "GetRole") {
          const a = answer("Wardensec-Applier-Fuse");
          if (a === "present" || a === "incomplete") return { Role: { RoleName: input.RoleName } };
          if (a === "absent") return fail("iam", action, { code: "NoSuchEntity", status: 404 });
          return fail("iam", action, a);
        }
        return fail(service, action, { code: "AccessDenied", status: 403 });
      };
      try {
        return Promise.resolve(output.parse(run()));
      } catch (error) {
        return Promise.reject(error);
      }
    },
  };
  return { aws, calls };
}

it.each(["Timeout", "AccessDenied"])("bounds fresh clock reads after an S3 %s", async (code) => {
  let attempts = 0;
  const aws: AwsCaller = {
    call(service, action, input, _output, options) {
      attempts++;
      expect(input).toMatchObject({ Key: "deploy-window.json", VersionId: "original" });
      expect(options).toMatchObject({ singleAttempt: true, timeoutMs: 4500 });
      return Promise.reject(new AwsCallError(service, action, code, code === "Timeout" ? null : 403));
    },
  };
  await expect(
    callerSerialWindowJournal(aws, ACCOUNT, "abcd2345", REGION).readVersion("original"),
  ).rejects.toMatchObject({ code });
  expect(attempts).toBe(code === "Timeout" ? 3 : 1);
});

// Live: one HTTP 500 on a deploy-window write stopped a 93-minute install and left its lease for 20 minutes.
describe("a passing S3 fault on the deploy window's objects", () => {
  type Fault = "refused" | "landed" | "landed then replaced" | "landed, unread";
  const fault = new AwsCallError("s3", "PutObject", "InternalError", 500);
  /** A versioned store that enforces the conditions S3 does, and answers the first `count` writes with a fault. */
  function bucket(kind: Fault, count = 1, error: Error = fault) {
    const objects = new Map<string, { body: Buffer; etag: string; version: string }>();
    const puts: { key: string; condition: unknown }[] = [];
    let versions = 0;
    let unread = false;
    const store = (key: string, body: Buffer) => {
      const version = `v${++versions}`;
      objects.set(key, { body, etag: `"${version}"`, version });
      return { ETag: `"${version}"`, VersionId: version };
    };
    const aws: AwsCaller = {
      call(service, action, input, output, opts) {
        const key = String(input.Key);
        expect(input.ExpectedBucketOwner).toBe(ACCOUNT);
        expect(opts).toMatchObject({ singleAttempt: true });
        const held = objects.get(key);
        if (action === "GetObject") {
          if (unread) return Promise.reject(new AwsCallError(service, action, "AccessDenied", 403));
          if (!held) return Promise.reject(new AwsCallError(service, action, "NoSuchKey", 404));
          return Promise.resolve(
            output.parse({
              Body: { transformToByteArray: () => Promise.resolve(held.body) },
              ContentLength: held.body.length,
              ETag: held.etag,
              VersionId: held.version,
              LastModified: new Date(),
            }),
          );
        }
        puts.push({ key, condition: input.IfMatch ?? input.IfNoneMatch });
        if (input.IfNoneMatch === "*" ? held : held?.etag !== input.IfMatch)
          return Promise.reject(new AwsCallError(service, action, "PreconditionFailed", 412));
        const body = Buffer.from(input.Body as Uint8Array);
        if (puts.length <= count) {
          if (kind !== "refused") store(key, body);
          if (kind === "landed then replaced") store(key, Buffer.from("another writer"));
          if (kind === "landed, unread") unread = true;
          return Promise.reject(error);
        }
        return Promise.resolve(output.parse(store(key, body)));
      },
    };
    return { lock: callerFuseLock(aws, ACCOUNT, "abcd2345", REGION), aws, puts, objects, store };
  }
  const KEY = "fuse-lock/eks.json";

  it.each(["refused", "landed"] as const)(
    "repeats the same conditional write once when the first was %s",
    async (kind) => {
      const b = bucket(kind);
      const written = await b.lock.putIfAbsent("eks", "ours");
      expect(written).toEqual({ ok: true, etag: b.objects.get(KEY)?.etag });
      expect(b.puts).toEqual([
        { key: KEY, condition: "*" },
        { key: KEY, condition: "*" },
      ]);
      // One object, one version: nothing was written twice.
      expect(b.objects.get(KEY)).toMatchObject({ body: Buffer.from("ours"), version: "v1" });
    },
  );

  it("never repeats without the version this writer read, and never claims another writer's object", async () => {
    const b = bucket("landed then replaced");
    b.store(KEY, Buffer.from("before"));
    await expect(b.lock.putIfMatch("eks", "ours", '"v1"')).resolves.toEqual({ ok: false });
    expect(b.puts.map((p) => p.condition)).toEqual(['"v1"', '"v1"']);
    expect(b.objects.get(KEY)?.body.toString()).toBe("another writer");
  });

  it("reports the fault itself when the object cannot be read back to settle it", async () => {
    await expect(bucket("landed, unread").lock.putIfAbsent("eks", "ours")).rejects.toBe(fault);
  });

  it("stops after four attempts at a lasting fault, and at once on a refusal", async () => {
    const lasting = bucket("refused", Number.POSITIVE_INFINITY);
    await expect(lasting.lock.putIfAbsent("eks", "ours")).rejects.toBe(fault);
    expect(lasting.puts).toHaveLength(4);
    const denied = new AwsCallError("s3", "PutObject", "AccessDenied", 403);
    const refused = bucket("refused", Number.POSITIVE_INFINITY, denied);
    await expect(refused.lock.putIfAbsent("eks", "ours")).rejects.toBe(denied);
    expect(refused.puts).toHaveLength(1);
  });

  it("saves the window's evidence through a fault on its write and on its read", async () => {
    const b = bucket("refused");
    let reads = 0;
    const aws: AwsCaller = {
      call: (service, action, ...rest) =>
        action === "GetObject" && ++reads === 1
          ? Promise.reject(new AwsCallError(service, action, "InternalError", 500))
          : b.aws.call(service, action, ...rest),
    };
    const { blobs } = callerCloseWindowJournal(aws, ACCOUNT, "abcd2345", REGION);
    const digest = await blobs.save(Buffer.from("evidence"));
    expect((await blobs.get(digest)).toString()).toBe("evidence");
    expect(b.puts).toHaveLength(2);
  });
});

function lockedPort(w: WindowWorld, aws: AwsCaller): WindowPort {
  const port = w.port();
  const lock = callerFuseLock(aws, ACCOUNT, "abcd2345", REGION);
  return { ...port, fuse: { ...port.fuse, lock, lockNow: port.now, lockSleep: port.sleep } };
}

const fuseWrites = (w: WindowWorld) => w.calls.filter((c) => c.startsWith("CreatePolicyVersion")).length;

describe("the administrator's fuse lock before DeploymentArtifacts exists", () => {
  it("opens A02's first window alone when no other fuse writer exists, every fuse check kept", async () => {
    const w = new WindowWorld(ACCOUNT);
    const { aws, calls } = account();
    const opened = await openWindow(lockedPort(w, aws), "admin");
    expect(opened).toMatchObject({ ok: true });
    expect(fuseWrites(w)).toBe(1);
    expect(calls).toEqual([
      "s3:GetObject fuse-lock/eks.json",
      "cloudformation:DescribeStacks wardensec-applier",
      "cloudformation:DescribeStacks wardensec-gate",
      "iam:GetRole Wardensec-Applier-Fuse",
    ]);
    // The write was read back at its deadline, as under the S3 lock.
    expect(w.calls.filter((c) => c.startsWith("GetPolicyVersion")).length).toBeGreaterThan(1);
  });

  it("recognises @aws-sdk/client-iam's HTTP 404 NoSuchEntityException as absent on Wardensec-Applier-Fuse", async () => {
    const w = new WindowWorld(ACCOUNT);
    const { aws } = account({ probes: { "Wardensec-Applier-Fuse": { code: "NoSuchEntityException", status: 404 } } });
    const opened = await openWindow(lockedPort(w, aws), "admin");
    expect(opened).toMatchObject({ ok: true });
    expect(fuseWrites(w)).toBe(1);
  });

  const stops: [Probe, Answer][] = (["wardensec-applier", "wardensec-gate", "Wardensec-Applier-Fuse"] as const).flatMap(
    (probe) =>
      (
        [
          "present",
          { code: "AccessDenied", status: 403 },
          { code: "InternalError", status: 500 },
          { code: "Throttling", status: 400 },
          // Only CloudFormation's "does not exist" and IAM's 404 NoSuchEntity/NoSuchEntityException read as absent.
          { code: "ValidationError", status: 400 },
          { code: "NoSuchEntity", status: 400 },
          { code: "NoSuchEntityException", status: 400 },
        ] as const
      ).map((a): [Probe, Answer] => [probe, a]),
  );
  // A stack read that answers in parts is not a read of one stack.
  stops.push(["wardensec-applier", "incomplete"], ["wardensec-gate", "incomplete"]);
  it.each(stops)("stops with GATE_DEPLOY_WINDOW_REFUSED when %s reads back %j", async (probe, a) => {
    const w = new WindowWorld(ACCOUNT);
    const { aws, calls } = account({ probes: { [probe]: a } });
    const opened = await openWindow(lockedPort(w, aws), "admin");
    expect(opened).toMatchObject({ ok: false, code: "GATE_DEPLOY_WINDOW_REFUSED" });
    const detail = (opened as { detail: string }).detail;
    // A present writer leaves S3's own answer; a failed read names its own call.
    if (a === "present") expect(detail).toContain("s3:GetObject (NoSuchBucket)");
    else if (a === "incomplete") expect(detail).toContain(`${probe} did not read back (an unexpected answer)`);
    else if (a !== "absent") expect(detail).toContain(`${probe} did not read back (${a.code})`);
    expect(fuseWrites(w)).toBe(0);
    expect(w.attached.size).toBe(0);
    // Each probe runs only after the one before it read back absent.
    const order = ["wardensec-applier", "wardensec-gate", "Wardensec-Applier-Fuse"];
    expect(calls.slice(1).map((c) => c.split(" ")[1])).toEqual(order.slice(0, order.indexOf(probe) + 1));
  });

  it.each([
    { code: "AccessDenied", status: 403 },
    { code: "InternalError", status: 500 },
    { code: "SlowDown", status: 503 },
    { code: "TimeoutError", status: null },
    { code: "NoSuchBucket", status: 400 },
    { code: "NoSuchBucketPolicy", status: 404 },
  ])("stops on a lock read answered $code ($status) without reading for other writers", async (lock) => {
    const w = new WindowWorld(ACCOUNT);
    const { aws, calls } = account({ lock });
    const opened = await openWindow(lockedPort(w, aws), "admin");
    expect(opened).toMatchObject({ ok: false, code: "GATE_DEPLOY_WINDOW_REFUSED" });
    expect(fuseWrites(w)).toBe(0);
    expect(calls.some((c) => c.startsWith("cloudformation:") || c.startsWith("iam:"))).toBe(false);
  });

  it("never takes the bucket's absence as leave once the fuse write has begun", async () => {
    const w = new WindowWorld(ACCOUNT);
    const port = w.port();
    let writes = 0;
    // The lock is taken; the write itself then fails with the store's own signal.
    const held = new Map<string, { body: string; etag: string }>();
    const racing: WindowPort = {
      ...port,
      fuse: {
        ...port.fuse,
        lock: {
          get: (h) => Promise.resolve(held.get(h) ?? null),
          putIfAbsent: (h, body) => {
            held.set(h, { body, etag: '"1"' });
            return Promise.resolve({ ok: true, etag: '"1"' });
          },
          putIfMatch: (h, body) => {
            held.set(h, { body, etag: '"2"' });
            return Promise.resolve({ ok: true, etag: '"2"' });
          },
        },
        setDocument: () => {
          writes += 1;
          return Promise.reject(new FuseLockStoreAbsent());
        },
      },
    };
    const arn = fusePolicyArn(w.policyArns, "eks");
    const required = s(w.nowMs) + LEASE_TTL_SECONDS + FUSE_GRACE_SECONDS;
    await expect(ensureFuse(racing, arn, required, s(w.nowMs))).rejects.toBeInstanceOf(FuseLockStoreAbsent);
    expect(writes).toBe(1);
  });
});

describe("the live serial estate admission", () => {
  const scope = { account: ACCOUNT, region: REGION, partition: "aws", install: "abcd2345" };

  async function admitted() {
    const f = await serialEstateFixture(scope);
    const aws = f.door({
      call: (service, action, input, output) => {
        expect([service, action, input.StackName]).toEqual(["cloudformation", "DescribeStacks", "wardensec-base"]);
        return Promise.resolve(output.parse({ Stacks: [f.baseStack()] }));
      },
    });
    const estate = await readSerialWindowEstate(aws, scope);
    if (!estate) throw new Error("serial estate fixture did not read back");
    return { ...f, estate };
  }

  it("refuses a replacement physical role with the same name and ARN", async () => {
    const f = await admitted();
    await expect(f.estate.verify(f.bound)).resolves.toBeUndefined();
    f.state.roleId = "AROAEXAMPLEEXAMPLE02";
    await expect(f.estate.verify(f.bound)).rejects.toThrow(/physical role's admission/);
  });

  it.each(["stack ID", "version"] as const)("refuses a changed base %s", async (changed) => {
    const f = await admitted();
    if (changed === "stack ID") f.state.baseId += "1";
    else f.state.version = "2";
    await expect(f.estate.verify(f.bound)).rejects.toThrow(/base stack or initial journal version changed/);
  });

  it.each(["phase", "scope", "intent", "predecessor", "missing"] as const)(
    "refuses the original object with a mismatched %s",
    async (field) => {
      const f = await admitted();
      const initial = { ...f.initial.state };
      if (field === "phase") {
        initial.phase = "frozen";
        initial.frozen = { id: initial.owner, inventory: initial.scope };
      } else if (field === "scope") initial.scope = "c".repeat(64);
      else if (field === "intent") initial.role = "d".repeat(64);
      else if (field === "predecessor") initial.previous = f.bound.state.revision;
      if (field === "missing") f.removeInitial();
      else f.setInitial(initial);
      const presented = field === "scope" ? { ...f.bound, state: { ...f.bound.state, scope: initial.scope } } : f.bound;
      await expect(f.estate.verify(presented)).rejects.toThrow(/physical role's admission/);
    },
  );

  it("recognizes either hosting's exact v2 foundation and preserves the legacy estate", () => {
    const arn = `arn:aws:iam::${scope.account}:role/Wardensec-DeployV2`;
    const id = `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/wardensec-base/done`;
    const base = {
      id,
      name: "wardensec-base",
      createdAt: new Date(0),
      lastUpdatedAt: null,
      status: "UPDATE_COMPLETE",
      outputs: { DeployRoleArn: arn },
      parameters: { InstallId: scope.install, DeployJournalVersion: "original", Hosting: "ecs" },
    };
    expect(serialAdmissionVersion(base, scope)).toBe("original");
    expect(
      serialAdmissionVersion(
        { ...base, parameters: { InstallId: scope.install }, outputs: { DeployRoleArn: arn.replace(/V2$/, "") } },
        scope,
      ),
    ).toBeNull();
    for (const change of [
      { id: id.replace("wardensec-base", "wardensec-gate") },
      { roleArn: arn },
      { status: "CREATE_IN_PROGRESS" },
      { parameters: { ...base.parameters, InstallId: "xbcde234" } },
      { parameters: { ...base.parameters, DeployJournalVersion: "" } },
      { outputs: { DeployRoleArn: arn.replace(/V2$/, "") } },
    ])
      expect(() => serialAdmissionVersion({ ...base, ...change }, scope)).toThrow("initial journal version");
  });
});
