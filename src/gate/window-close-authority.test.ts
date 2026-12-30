import { randomUUID } from "node:crypto";
import { lstatSync, mkdirSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { type Transport, TransportError } from "../awslite/http.js";
import { cloudFormationClient } from "../awslite/svc/cloudformation.js";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { fusePolicyArn, type OperationRef, openWindow, type WindowPort } from "../install/deploy-window.js";
import {
  serialEstateDigest,
  serialPhysicalRole,
  serialRoleArn,
  serialRoleIntent,
  serialRunId,
} from "../install/serial-window-authority.js";
import { CLOSE_SIGNED_HORIZON_MS } from "../install/window-close.js";
import { enterCloseProtocol } from "../install/window-close-writer.js";
import {
  amzDateMs,
  iamReservation,
  STACK_SEND_WINDOW_MS,
  serialStackRequest,
  serialStackRequestBytes,
  stackDeparture,
  stackDepartureContext,
} from "../install/window-context.js";
import { windowStackOptions, withWindowDispatch } from "../install/window-dispatch.js";
import {
  closeWindowBlobs,
  closeWindowJournal,
  serialWindowJournal,
  type WindowJournalStore,
} from "../install/window-journal.js";
import { CREDS, Fake, serviceOptions, xmlAnswer } from "../testing/__fixtures__/awslite-fake.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { retireCfn } from "./retire/aws.js";
import { lambdaCloseWindow } from "./window-close-authority.js";
import { gateWindowPort } from "./window-port.js";

/** Rewrites the date header of a request the real signer signed; undefined removes it. */
const signature = vi.hoisted(() => ({ date: null as ((date: string) => string | undefined) | null }));
vi.mock("../awslite/sigv4.js", async (load) => {
  const real = await load<typeof import("../awslite/sigv4.js")>();
  const sign: typeof real.sign = (...args) => {
    const signed = real.sign(...args);
    if (!signature.date) return signed;
    const { "x-amz-date": at = "", ...headers } = signed.headers;
    const date = signature.date(at);
    return { ...signed, headers: date === undefined ? headers : { ...headers, "x-amz-date": date } };
  };
  return { ...real, sign };
});
afterEach(() => {
  signature.date = null;
});

// The gate recovers a window whose applier stopped between its journal's `submitting` and CloudFormation's answer.
// Every CloudFormation read goes through the signed client, so its own input checks decide what may be asked.

const ACCOUNT = "111122223333";
const INSTALL = "abcd2345";
const HOME = "eu-west-1";
const GLOBAL = "us-east-1";
const scope = { account: ACCOUNT, install: INSTALL, region: HOME, partition: "aws" };
const bucket = `wardensec-release-${ACCOUNT}-${INSTALL}`;
const roleArn = serialRoleArn(ACCOUNT, "aws");
const roleId = "AROAEXAMPLEEXAMPLE01";
const plan = "a".repeat(64);
const LATER = 40 * 60_000;

const stackArn = (region: string, stack: string) =>
  `arn:aws:cloudformation:${region}:${ACCOUNT}:stack/${stack}/00000000-0000-4000-8000-000000000001`;
const changeArn = (region: string, name: string) =>
  `arn:aws:cloudformation:${region}:${ACCOUNT}:changeSet/${name}/00000000-0000-4000-8000-000000000002`;

interface CloudStack {
  region: string;
  name: string;
  status: string;
  /** Client tokens of the stack's events, newest first. */
  tokens: string[];
  /** The execution status of each change set, by name. */
  changes: Map<string, string>;
}

async function estate() {
  const world = new WindowWorld(ACCOUNT);
  world.tags.set("wardensec:hosting", "ecs");
  const fuse = fusePolicyArn(world.policyArns, "ecs");
  world.attached.add(fuse);

  const hooks: {
    afterUntag?: (() => void) | undefined;
    afterFence?: (() => void) | undefined;
    /** Between the journal version that records a request as submitting and the answer that says so. */
    submitted?: (() => void) | undefined;
  } = {};
  /** When each grant was taken off the role. */
  const removals: number[] = [];
  const objects = new Map<string, { body: Buffer; lastModified: Date }[]>();
  const write = (key: string, body: Uint8Array, etag: string | null) => {
    const versions = objects.get(key) ?? [];
    if ((versions.length ? `"${versions.length}"` : null) !== etag) return { ok: false as const };
    versions.push({ body: Buffer.from(body), lastModified: new Date(world.nowMs) });
    objects.set(key, versions);
    if (key === "deploy-window.json") {
      const { phase, claims } = JSON.parse(Buffer.from(body).toString("utf8"));
      if (phase === "recovery") hooks.afterFence?.();
      if (phase === "active" && claims[0]?.state === "submitting") hooks.submitted?.();
    }
    return { ok: true as const, versionId: String(versions.length), etag: `"${versions.length}"` };
  };
  const store: WindowJournalStore = {
    getObject(_, key, { versionId }) {
      const versions = objects.get(key) ?? [];
      const version = versionId ?? String(versions.length);
      const found = versions[Number(version) - 1];
      return Promise.resolve(
        found
          ? { ...found, versionId: version, etag: `"${version}"`, date: new Date(world.nowMs).toUTCString() }
          : null,
      );
    },
    putObjectIfAbsent: (_, key, body) => Promise.resolve(write(key, body, null)),
    putObjectIfMatch: (_, key, body, etag) => Promise.resolve(write(key, body, etag)),
  };
  const first = serialWindowJournal(store, bucket);
  const admitted = await first.admit({
    run: serialRunId(plan),
    plan,
    owner: randomUUID(),
    role: serialRoleIntent(scope),
    scope: serialEstateDigest(scope),
  });
  const bound = await first.replace(admitted, {
    ...admitted.state,
    role: serialPhysicalRole(roleArn, roleId),
    initialVersion: admitted.version,
  });
  const journal = closeWindowJournal(store, bucket);
  await enterCloseProtocol({ journal, blobs: closeWindowBlobs(store, bucket) }, bound, admitted.version, () =>
    Promise.resolve(),
  );

  const stacks: CloudStack[] = [];
  const stack = (region: string, name: string, over: Partial<CloudStack> = {}) => {
    const made = { region, name, status: "CREATE_COMPLETE", tokens: [], changes: new Map(), ...over };
    stacks.push(made);
    return made;
  };
  stack(HOME, "wardensec-base");
  const refused = (code: string, message: string) =>
    xmlAnswer(`<ErrorResponse><Error><Code>${code}</Code><Message>${message}</Message></Error></ErrorResponse>`, 400);
  const wire = new Fake((request) => {
    const form = new URLSearchParams(request.body.toString("utf8"));
    const region = request.host.split(".")[1] ?? "";
    const action = form.get("Action") ?? "";
    const asked = form.get("StackName") ?? "";
    const change = /changeSet\/([^/]+)\//.exec(form.get("ChangeSetName") ?? "")?.[1];
    const found = stacks.find(
      (s) =>
        s.region === region &&
        (s.name === asked || stackArn(region, s.name) === asked || (!asked && change && s.changes.has(change))),
    );
    if (!found) return refused("ValidationError", `Stack with id ${asked} does not exist`);
    const id = `<StackId>${stackArn(region, found.name)}</StackId>`;
    const reply = (body: string) =>
      xmlAnswer(`<${action}Response><${action}Result>${body}</${action}Result></${action}Response>`);
    if (action === "DescribeStacks") {
      const base =
        found.name === "wardensec-base"
          ? `<Parameters><member><ParameterKey>InstallId</ParameterKey><ParameterValue>${INSTALL}</ParameterValue></member>
             <member><ParameterKey>DeployJournalVersion</ParameterKey><ParameterValue>${admitted.version}</ParameterValue></member></Parameters>
             <Outputs><member><OutputKey>DeployRoleArn</OutputKey><OutputValue>${roleArn}</OutputValue></member></Outputs>`
          : "";
      return reply(
        `<Stacks><member>${id}<StackName>${found.name}</StackName><StackStatus>${found.status}</StackStatus>
         <CreationTime>2026-01-01T00:00:00Z</CreationTime>${base}</member></Stacks>`,
      );
    }
    if (action === "DescribeStackEvents")
      return reply(
        `<StackEvents>${["", ...found.tokens]
          .slice(found.tokens.length ? 1 : 0)
          .map((t) => `<member>${id}${t ? `<ClientRequestToken>${t}</ClientRequestToken>` : ""}</member>`)
          .join("")}</StackEvents>`,
      );
    const name = change ?? form.get("ChangeSetName") ?? "";
    const execution = found.changes.get(name);
    if (action !== "DescribeChangeSet" || !execution) return refused("ChangeSetNotFound", `${name} does not exist`);
    return reply(
      `<ChangeSetId>${changeArn(region, name)}</ChangeSetId><ChangeSetName>${name}</ChangeSetName>${id}
       <StackName>${found.name}</StackName><Status>CREATE_COMPLETE</Status><ExecutionStatus>${execution}</ExecutionStatus>`,
    );
  });
  const cfnIn = (region: string) => cloudFormationClient(serviceOptions(wire.transport, { region }));

  const role = world.port();
  const signed = async (send: () => Promise<void>) => {
    const guard = iamReservation.getStore();
    await guard?.();
    await guard?.signed?.(new Date(world.nowMs).toISOString().replace(/[:-]|\.\d{3}/g, ""), {
      headers: {
        authorization: `AWS4-HMAC-SHA256 Credential=${CREDS.accessKeyId}/fixture`,
        "x-amz-security-token": CREDS.sessionToken,
      },
    });
    await send();
  };
  const reads = gateWindowPort({
    ...({} as Parameters<typeof gateWindowPort>[0]),
    cfnIn,
    policyScope: "ecs",
    partition: "aws",
    account: ACCOUNT,
  });
  const raw: WindowPort = {
    ...role,
    roleGeneration: "2",
    policyScope: "ecs",
    stackStatus: reads.stackStatus,
    stackOperation: reads.stackOperation,
    tagRole: (tags) => signed(() => role.tagRole(tags)),
    untagRole: (keys) =>
      signed(async () => {
        await role.untagRole(keys);
        hooks.afterUntag?.();
      }),
    attachPolicy: (arn) => signed(() => role.attachPolicy(arn)),
    detachPolicy: (arn) =>
      signed(() => {
        removals.push(world.nowMs);
        return role.detachPolicy(arn);
      }),
  };
  const adapter = () => {
    const started = world.nowMs;
    return lambdaCloseWindow({
      raw,
      scope,
      s3: {
        ...store,
        async getObject(b: string, key: string, options?: { versionId?: string }) {
          const object = await store.getObject(b, key, { maxBytes: 65_536, ...options });
          return object && { ...object, date: new Date(world.nowMs) };
        },
      } as unknown as Parameters<typeof lambdaCloseWindow>[0]["s3"],
      cfn: cfnIn(HOME),
      iam: {
        getRole: () => Promise.resolve({ arn: roleArn, roleId, roleName: "Wardensec-DeployV2", path: "/" }),
      } as unknown as Parameters<typeof lambdaCloseWindow>[0]["iam"],
      context: { getRemainingTimeInMillis: () => 900_000 - (world.nowMs - started) },
      credentials: () => CREDS,
      nextRun: { run: serialRunId(plan), plan },
      verifyApproval: () => Promise.resolve({ id: plan, expires: world.nowMs + 86_400_000 }),
    });
  };
  const open = async (marker: OperationRef | null) => {
    const port = { ...raw, openingPort: (await adapter()).writer };
    const opened = await openWindow(port, "gate", marker);
    if (!opened.ok) throw new Error(opened.detail);
    return { port, lease: opened.lease };
  };
  /** The applier's window, stopped with this request recorded as `submitting`. */
  const stopped = async (
    marker: OperationRef | null,
    region: string,
    action: string,
    input: Record<string, unknown>,
  ) => {
    const { lease } = await open(marker);
    await serialStackRequest.run(serialStackRequestBytes(region, action, input), async () => {
      await lease.journalPort?.serialWindow?.dispatch(lease);
    });
    expect((await journal.read())?.state).toMatchObject({ phase: "active", claims: [{ state: "submitting" }] });
    world.nowMs += LATER;
  };
  const claimed = async (state: "accepted" | "granted") => {
    const head = await journal.read();
    if (!head) throw new Error("missing journal");
    await journal.replace(head, { ...head.state, claims: head.state.claims.map((claim) => ({ ...claim, state })) });
    world.nowMs += LATER;
  };
  const recover = async () => (await adapter()).maintain({ waitForClose: true });
  const expectReleased = async () => {
    expect((await journal.read())?.state).toMatchObject({ phase: "released", claims: [], lease: null, pending: null });
    expect([...world.attached]).toEqual([fuse]);
    expect([...world.tags.keys()].filter((key) => key.startsWith("wardensec:window:"))).toEqual([]);
  };
  return { world, journal, stack, wire, hooks, removals, open, stopped, claimed, recover, expectReleased };
}

const HUB = "wardensec-hub";
const execution = (region: string, stack: string) => {
  const exact = { stackId: stackArn(region, stack), owner: INSTALL };
  const marker: OperationRef = { region, stack, token: "wd-execute-1", exact };
  const input = { StackName: exact.stackId, ChangeSetName: "wd-change", ClientRequestToken: marker.token };
  return [marker, region, "ExecuteChangeSet", input] as const;
};
const proposal = [
  null,
  HOME,
  "CreateChangeSet",
  { StackName: HUB, ChangeSetName: "wd-proposal", ClientToken: "wd-proposal" },
] as const;

describe("the gate's recovery of an execution CloudFormation never received", () => {
  const unsent = async () => {
    const f = await estate();
    const hub = f.stack(HOME, HUB, { changes: new Map([["wd-change", "AVAILABLE"]]) });
    await f.stopped(...execution(HOME, HUB));
    return { ...f, hub };
  };

  it("reconciles the claim, removes its marker and still releases the window", async () => {
    const f = await unsent();
    expect(f.world.markers()).toHaveLength(1);
    await f.recover();
    await f.expectReleased();
  });

  it("releases it for a later recovery when the first stopped right after removing the marker", async () => {
    const f = await unsent();
    f.hooks.afterUntag = () => {
      throw new Error("the invocation ended");
    };
    await expect(f.recover()).rejects.toThrow();
    expect(f.world.markers()).toHaveLength(0);
    expect((await f.journal.read())?.state).toMatchObject({ phase: "recovery", claims: [{ state: "reconciled" }] });
    f.hooks.afterUntag = undefined;
    f.world.nowMs += LATER;
    await f.recover();
    await f.expectReleased();
  });

  it("holds the fence when the request shows up after its marker was removed", async () => {
    const f = await unsent();
    f.hooks.afterUntag = () => {
      f.hub.tokens = ["another", "wd-execute-1", "older"];
    };
    await expect(f.recover()).rejects.toThrow("terminal operation token");
    expect((await f.journal.read())?.state.phase).toBe("recovery");
  });

  it.each([
    ["a change set never executed", "a completed operation"],
    ["a completed operation", "a change set never executed"],
  ])("holds the fence when the read before it shows %s and the read after it %s", async (first, second) => {
    const f = await unsent();
    const show = (outcome: string) => {
      const completed = outcome === "a completed operation";
      f.hub.tokens = completed ? ["wd-execute-1"] : [];
      f.hub.changes = new Map(completed ? [] : [["wd-change", "AVAILABLE"]]);
    };
    show(first);
    f.hooks.afterFence = () => show(second);
    await expect(f.recover()).rejects.toThrow(`first ${first}, then ${second}`);
    expect((await f.journal.read())?.state).toMatchObject({ phase: "recovery", claims: [{ state: "submitting" }] });
    expect(f.world.markers()).toHaveLength(1);

    // The next recovery sees one outcome on both sides of its own fence.
    f.world.nowMs += LATER;
    await f.recover();
    await f.expectReleased();
  });

  it("never calls a request unsent once CloudFormation accepted it", async () => {
    const f = await unsent();
    await f.claimed("accepted");
    await expect(f.recover()).rejects.toThrow("terminal operation token");
    expect((await f.journal.read())?.state).toMatchObject({ phase: "active", claims: [{ state: "accepted" }] });
    expect(f.world.markers()).toHaveLength(1);
  });

  it("releases a claim its own process took back before sending", async () => {
    const f = await unsent();
    await f.claimed("granted");
    await f.recover();
    await f.expectReleased();
  });
});

describe("the gate's recovery of a proposal that names its stack", () => {
  it.each([
    ["never received", new Map<string, string>()],
    ["already made", new Map([["wd-proposal", "AVAILABLE"]])],
  ])("reads the existing stack's change set under its ARN: %s", async (_, changes) => {
    const f = await estate();
    f.stack(HOME, HUB, { changes });
    await f.stopped(...proposal);
    await f.recover();
    await f.expectReleased();
    const asked = f.wire.requests
      .map((request) => new URLSearchParams(request.body.toString("utf8")))
      .filter((form) => form.get("Action") === "DescribeChangeSet");
    expect(asked.length).toBeGreaterThan(0);
    expect(new Set(asked.map((form) => form.get("StackName")))).toEqual(new Set([stackArn(HOME, HUB)]));
  });

  it("holds the window while the change set is executing", async () => {
    const f = await estate();
    f.stack(HOME, HUB, { changes: new Map([["wd-proposal", "EXECUTE_IN_PROGRESS"]]) });
    await f.stopped(...proposal);
    await expect(f.recover()).rejects.toThrow("no exact terminal proof");
    expect((await f.journal.read())?.state.phase).toBe("active");
  });
});

describe("the gate's recovery of a change set's delete", () => {
  const change = `wd-applier-${"1".repeat(16)}-${"2".repeat(32)}`;
  const removal = (on: Record<string, string>) =>
    [null, HOME, "DeleteChangeSet", { ChangeSetName: change, ...on }] as const;

  it.each([
    ["received", new Map<string, string>()],
    ["never received", new Map([[change, "UNAVAILABLE"]])],
  ])("releases the window when the delete was %s", async (_, changes) => {
    const f = await estate();
    f.stack(HOME, "wardensec-gate", { changes });
    await f.stopped(...removal({ StackName: stackArn(HOME, "wardensec-gate") }));
    await f.recover();
    await f.expectReleased();
    const asked = f.wire.requests
      .map((request) => new URLSearchParams(request.body.toString("utf8")))
      .filter((form) => form.get("Action") === "DescribeChangeSet");
    expect(asked.length).toBeGreaterThan(0);
    for (const form of asked)
      expect([form.get("ChangeSetName"), form.get("StackName")]).toEqual([change, stackArn(HOME, "wardensec-gate")]);
  });

  it("never lets the window claim a delete that does not name its stack", async () => {
    const f = await estate();
    f.stack(HOME, "wardensec-gate");
    await expect(f.stopped(...removal({}))).rejects.toThrow("no approved deployment marker");
    expect((await f.journal.read())?.state).toMatchObject({ phase: "active", claims: [] });
  });
});

describe("the gate's recovery of a request to another Region", () => {
  it("accepts the operation's own terminal token without asking the home Region", async () => {
    const f = await estate();
    f.stack(GLOBAL, "wardensec-hub-global", { status: "UPDATE_COMPLETE", tokens: ["wd-execute-1"] });
    await f.stopped(...execution(GLOBAL, "wardensec-hub-global"));
    await f.recover();
    await f.expectReleased();
  });

  it("holds an operation the home Region cannot prove, and asks it nothing", async () => {
    const f = await estate();
    f.stack(GLOBAL, "wardensec-hub-global", { changes: new Map([["wd-change", "AVAILABLE"]]) });
    await f.stopped(...execution(GLOBAL, "wardensec-hub-global"));
    await expect(f.recover()).rejects.toThrow("terminal operation token");
    expect((await f.journal.read())?.state).toMatchObject({ phase: "active", claims: [{ state: "submitting" }] });
    const home = f.wire.requests.filter((request) => request.host.includes(HOME));
    expect(home.some((request) => request.body.toString("utf8").includes("hub-global"))).toBe(false);
  });
});

const MINUTE = 60_000;
const SECOND = 1000;

interface Timing {
  /** From the journal version that records the request as submitting until it is handed to the client. */
  readonly dispatchedMs?: number;
  /** From there until it is signed, then until it reaches the transport. */
  readonly signingMs?: number;
  readonly leavingMs?: number;
  /** How far this function's clock is ahead of AWS's when it signs. */
  readonly clockAheadMs?: number;
}

const SENDERS = ["the applier's execution", "the retirement's delete"] as const;

/** One write through its production client, whose answer is lost, and what reached the wire. */
async function sendWrite(sender: (typeof SENDERS)[number], timing: Timing = {}) {
  const f = await estate();
  f.stack(HOME, HUB, { changes: new Map([["wd-change", "AVAILABLE"]]) });
  const stackId = stackArn(HOME, HUB);
  const ref: OperationRef = {
    region: HOME,
    stack: HUB,
    token: "wd-execute-1",
    exact: { stackId, owner: INSTALL },
  };
  const { port, lease } = await f.open(ref);
  let recorded = 0;
  f.hooks.submitted = () => {
    if (recorded) return;
    recorded = f.world.nowMs;
    f.world.nowMs += timing.dispatchedMs ?? 0;
  };
  const left: { date: number | null; at: number }[] = [];
  const transport: Transport = (request) => {
    left.push({ date: amzDateMs(request.headers["x-amz-date"]), at: f.world.nowMs });
    return Promise.reject(new TransportError("network", "the answer was lost"));
  };
  const now = () => {
    f.world.nowMs += timing.signingMs ?? 0;
    const at = new Date(f.world.nowMs + (timing.clockAheadMs ?? 0));
    f.world.nowMs += timing.leavingMs ?? 0;
    return at;
  };
  const opts = windowStackOptions(serviceOptions(transport, { region: HOME, now }));
  const error = await withWindowDispatch(port, lease, () =>
    sender === "the applier's execution"
      ? cloudFormationClient(opts).executeChangeSet(changeArn(HOME, "wd-change"), ref.token, stackId)
      : retireCfn(opts, roleArn).deleteStack(stackId, roleArn, ref.token, () => Promise.resolve()),
  ).then(
    () => null,
    (reason: unknown) => reason,
  );
  const claim = async () => (await f.journal.read())?.state.claims[0]?.state;
  /** Asks for recovery every second from `from`, and says when it took the first grant off the role. */
  const firstRemoval = async (from: number) => {
    f.world.nowMs = from;
    for (let second = 0; second < 180 && !f.removals.length; second++) {
      await f.recover();
      if (!f.removals.length) f.world.nowMs += SECOND;
    }
    const [first] = f.removals;
    if (first === undefined) throw new Error("recovery removed no grant");
    return first;
  };
  return { ...f, recorded, left, error, claim, firstRemoval };
}

describe.each(SENDERS)("when %s may leave the gate", (sender) => {
  it("sends one signed at once, and recovers it only after its signature expired", async () => {
    const sent = await sendWrite(sender);
    expect(sent.left).toHaveLength(1);
    expect(sent.error).toMatchObject({ message: "the answer was lost" });
    expect(await sent.claim()).toBe("submitting");
    const removed = await sent.firstRemoval(sent.recorded + 21 * MINUTE);
    expect(removed - sent.recorded).toBeGreaterThanOrEqual(22 * MINUTE);
    await sent.expectReleased();
  });

  it("refuses one dispatched after four minutes and signed after eight", async () => {
    const sent = await sendWrite(sender, { dispatchedMs: 4 * MINUTE, signingMs: 4 * MINUTE });
    expect(sent.world.nowMs - sent.recorded).toBe(8 * MINUTE);
    expect(sent.left).toEqual([]);
    expect(sent.error).toMatchObject({ message: expect.stringContaining("was not signed and sent in time") });
    // Nothing left, so the claim goes back and recovery owes no proof from CloudFormation.
    expect(await sent.claim()).toBe("granted");
    // The refused signature would have outlived recovery's first removal, counted from the same journal version.
    const lost = await sendWrite(sender);
    const removed = await lost.firstRemoval(lost.recorded + 21 * MINUTE);
    expect(8 * MINUTE + CLOSE_SIGNED_HORIZON_MS).toBeGreaterThan(removed - lost.recorded);
  });

  it("refuses one signed in time that reaches the transport too late", async () => {
    const sent = await sendWrite(sender, { signingMs: 5 * MINUTE, leavingMs: 2 * MINUTE });
    expect(sent.left).toEqual([]);
    expect(await sent.claim()).toBe("granted");
  });

  it("refuses a signature dated past the limit by a clock that is ahead", async () => {
    const sent = await sendWrite(sender, { signingMs: 3 * MINUTE, clockAheadMs: 4 * MINUTE });
    expect(sent.left).toEqual([]);
    expect(await sent.claim()).toBe("granted");
  });

  it.each<[string, (date: string) => string | undefined]>([
    ["no date", () => undefined],
    ["an empty date", () => ""],
    ["an ISO date", () => new Date(0).toISOString()],
    ["a day that does not exist", (date) => `${date.slice(0, 4)}0231${date.slice(8)}`],
    ["trailing text", (date) => `${date} `],
  ])("refuses a signed request with %s", async (_, date) => {
    signature.date = date;
    const sent = await sendWrite(sender);
    expect(sent.left).toEqual([]);
    expect(sent.error).toMatchObject({ message: expect.stringContaining("was not signed and sent in time") });
    expect(await sent.claim()).toBe("granted");
  });

  it("lets no signature leave that is still valid when recovery removes its first grant", async () => {
    let latest = 0;
    let refused = 0;
    for (const clockAheadMs of [-4 * MINUTE, 0, 4 * MINUTE])
      for (let late = 0; late <= 10 * MINUTE; late += MINUTE / 2) {
        const sent = await sendWrite(sender, { dispatchedMs: late / 2, signingMs: late / 2, clockAheadMs });
        const [request] = sent.left;
        if (!request) {
          refused++;
          continue;
        }
        const { date, at } = request;
        if (date === null) throw new Error("a request left with no readable date");
        expect(Math.max(date, at) - sent.recorded).toBeLessThanOrEqual(STACK_SEND_WINDOW_MS);
        latest = Math.max(latest, date - sent.recorded);
        const removed = await sent.firstRemoval(sent.recorded + 21 * MINUTE);
        expect(removed, `signed ${late} ms late`).toBeGreaterThan(date + CLOSE_SIGNED_HORIZON_MS);
      }
    // The sweep reaches the last moment a request may be signed, and requests past it.
    expect(latest).toBeGreaterThanOrEqual(STACK_SEND_WINDOW_MS - MINUTE / 2);
    expect(refused).toBeGreaterThan(0);
  });
});

const NOT_SOURCE = new Set(["node_modules", "dist", "setup-dist", "out"]);

/** The non-test TypeScript under src and tools, as sorted `/` paths from the root. The public tree may lack a root. */
function sourcePaths(root: string): string[] {
  const found: string[] = [];
  const walk = (dir: string): void => {
    for (const entry of readdirSync(join(root, dir), { withFileTypes: true })) {
      if (entry.name.startsWith(".") || NOT_SOURCE.has(entry.name)) continue;
      const path = `${dir}/${entry.name}`;
      // An entry that is a symbolic link is neither a directory nor a file here, so no link is followed.
      if (entry.isDirectory()) walk(path);
      else if (entry.isFile() && /(?<!\.test)\.(ts|tsx|mts|cts)$/.test(entry.name)) found.push(path);
    }
  };
  // A root that is itself a symbolic link is passed over too: lstat does not follow it.
  for (const dir of ["src", "tools"])
    if (lstatSync(join(root, dir), { throwIfNoEntry: false })?.isDirectory()) walk(dir);
  return found.sort();
}

const dispatchUsers = (root: string): string[] =>
  sourcePaths(root).filter((path) => readFileSync(join(root, path), "utf8").includes("dispatchWindowQuery"));

describe("the gate's CloudFormation clients", () => {
  it("hold no read to a write's limit", async () => {
    const f = await estate();
    const late = stackDeparture(
      () => 1,
      () => 0,
    );
    const client = cloudFormationClient(windowStackOptions(serviceOptions(f.wire.transport, { region: HOME })));
    const read = await stackDepartureContext.run(late, () => client.describeStacks("wardensec-base", null));
    expect(read.items).toHaveLength(1);
    expect(late.late).toBeNull();
  });

  it("take the window's dispatch only together with the transport that holds its limit", () => {
    expect(dispatchUsers(fileURLToPath(new URL("../../", import.meta.url)))).toEqual([
      "src/install/window-dispatch.ts",
    ]);
  });

  it("are searched for in every source file of src and tools, and nowhere else", () => {
    const root = makeTempDir("wd-window-users-");
    const put = (path: string): void => {
      mkdirSync(dirname(join(root, path)), { recursive: true });
      writeFileSync(join(root, path), "dispatchWindowQuery();\n");
    };
    try {
      const users = ["src/a.ts", "src/coverage/b.mts", "src/deep/er/c.cts", "src/d.tsx"];
      for (const path of users) put(path);
      expect(dispatchUsers(root), "with no tools directory").toEqual([...users].sort());

      const tools = ["tools/e.ts", "tools/deep/f.mts"];
      for (const path of tools) put(path);
      for (const ext of ["ts", "tsx", "mts", "cts"]) put(`src/a.test.${ext}`);
      for (const dir of [".hidden", "node_modules", "dist", "setup-dist", "out"]) put(`src/${dir}/skipped.ts`);
      put("src/notes.md");
      put("elsewhere/linked.ts");
      symlinkSync(join(root, "elsewhere"), join(root, "src/link"), "dir");
      symlinkSync(root, join(root, "tools/loop"), "dir");
      expect(dispatchUsers(root)).toEqual([...users, ...tools].sort());
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it.each([
    ["src", "tools"],
    ["tools", "src"],
  ])("are not searched for through a %s that is a symbolic link", (linked, real) => {
    const root = makeTempDir("wd-window-roots-");
    try {
      for (const dir of ["elsewhere", real]) {
        mkdirSync(join(root, dir));
        writeFileSync(join(root, dir, "a.ts"), "dispatchWindowQuery();\n");
      }
      symlinkSync(join(root, "elsewhere"), join(root, linked), "dir");
      expect(dispatchUsers(root)).toEqual([`${real}/a.ts`]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
