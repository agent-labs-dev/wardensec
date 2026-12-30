import { randomUUID } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { gateWindowMaintenance } from "../gate/window-maintenance.js";
import { reserveSerialBaseUpdate } from "../setup/bootstrap/serial-base-update.js";
import { recoverInstallerWindow } from "../setup/recover-window.js";
import { CREDS } from "../testing/__fixtures__/awslite-fake.js";
import { WindowWorld } from "./__fixtures__/deploy-window.js";
import { realSdkLoader, stubRequestHandler } from "./__fixtures__/real-sdk.js";
import { AwsCallError, runtimeAwsCaller } from "./aws-call.js";
import {
  FUSE_TEMPLATE_DEADLINE_S,
  fuseDocumentText,
  fusePolicyArn,
  GRANT_PROPAGATION_MS,
  markerKey,
  markerValue,
  type OperationRef,
  openWindow,
  readFuse,
  renewLease,
  verifiedWindowCall,
  verifyWindowClose,
  type WindowPort,
} from "./deploy-window.js";
import { callerWindowPort, openHeldWindow } from "./deploy-window-caller.js";
import {
  journalWindowPort,
  recoverSerialWindow,
  type SerialWindowAuthority,
  serialJournalWindowPort,
} from "./journal-window-port.js";
import { serialDigest, verifiedSerialWindowAuthority } from "./serial-window-authority.js";
import {
  dispatchCloudFormation,
  freshRoleAdmission,
  heldDispatchCheck,
  iamReservation,
  serialStackRequest,
  serialStackRequestBytes,
} from "./window-context.js";
import { dispatchWindowQuery, withWindowDispatch } from "./window-dispatch.js";
import {
  SERIAL_IAM_WINDOW_MS,
  SERIAL_SAMPLE_GAP_MS,
  type SerialHead,
  type SerialRecord,
  serialWindowJournal,
  type WindowJournalStore,
  windowJournal,
} from "./window-journal.js";

const REGION = "eu-central-1";
const A = { region: REGION, stack: "wardensec-hub", token: "operation-one" } satisfies OperationRef;
const B = { region: REGION, stack: "wardensec-address", token: "operation-two" } satisfies OperationRef;
const BUCKET = "wardensec-release-111122223333-abcd2345";
const request = (ref: OperationRef) =>
  serialStackRequestBytes(ref.region, "ExecuteChangeSet", { StackName: ref.stack, ClientRequestToken: ref.token });

const amzDate = (at: number) => new Date(at).toISOString().replace(/[:-]|\.\d{3}/g, "");

async function fixture() {
  const world = new WindowWorld();
  world.tags.set("wardensec:hosting", "eks");
  const fuse = fusePolicyArn(world.policyArns, "eks");
  const grant = world.policyArns[0];
  if (!grant) throw new Error("fixture lacks a deploy grant");
  const signed: { action: string; id: string | null; at: number }[] = [];
  let object: { versionId: string; etag: string; body: Buffer; lastModified: Date } | null = null;
  let revision = 0;
  let onWrite: ((state: SerialRecord) => void) | undefined;
  const put = (bytes: Uint8Array) => {
    const versionId = String(++revision);
    object = { versionId, etag: `"${versionId}"`, body: Buffer.from(bytes), lastModified: new Date(world.nowMs) };
    onWrite?.(JSON.parse(object.body.toString("utf8")) as SerialRecord);
    return { ok: true as const, versionId, etag: object.etag };
  };
  const store: WindowJournalStore = {
    getObject: () => Promise.resolve(object && { ...object, date: new Date(world.nowMs).toUTCString() }),
    putObjectIfAbsent: (_bucket, _key, bytes) => Promise.resolve(object ? { ok: false } : put(bytes)),
    putObjectIfMatch: (_bucket, _key, bytes, etag) =>
      Promise.resolve(etag === object?.etag ? put(bytes) : { ok: false }),
  };
  const journal = serialWindowJournal(store, BUCKET, () => world.nowMs);
  const legacy = windowJournal(store, BUCKET);
  const digest = "a".repeat(64);
  const head = await journal.admit({
    run: randomUUID(),
    owner: randomUUID(),
    scope: digest,
    plan: digest,
    role: digest,
  });
  const blobs = new Map<string, Uint8Array>();
  const aws = world.port();
  let beforeTransport: ((action: string, target: string) => void) | undefined;
  let afterSign: ((action: string, target: string) => void) | undefined;
  let signOffset = 0;
  async function transport(action: string, target: string, send: () => Promise<void>) {
    const check = iamReservation.getStore();
    await check?.();
    beforeTransport?.(action, target);
    const at = world.nowMs + signOffset;
    await check?.signed?.(amzDate(at));
    const pending = (await journal.read())?.state.pending;
    signed.push({ action, id: pending?.id ?? null, at: Math.floor(at / 1000) * 1000 });
    afterSign?.(action, target);
    await send();
  }

  const raw: WindowPort = {
    ...aws,
    roleGeneration: "2",
    tagRole: (tags) => transport("tag", Object.keys(tags).join(","), () => aws.tagRole(tags)),
    untagRole: (keys) => transport("untag", keys.join(","), () => aws.untagRole(keys)),
    attachPolicy: (arn) => transport("attach", arn, () => aws.attachPolicy(arn)),
    detachPolicy: (arn) => transport("detach", arn, () => aws.detachPolicy(arn)),
  };
  const credentials = { issued: world.nowMs - 1000, expires: world.nowMs + 86_400_000 };
  const makePort = (
    from = head,
    physical = raw,
    execution = head.state.owner,
    issued = credentials.issued,
    extra: {
      evidence?: () => Promise<void>;
      sealClose?: SerialWindowAuthority["sealClose"];
      settlesInProcess?: boolean;
      recoverExpired?: SerialWindowAuthority["recoverExpired"];
    } = {},
  ) => {
    const authority = {
      head: from,
      execution,
      ...(extra.sealClose ? { sealClose: extra.sealClose, settlesInProcess: extra.settlesInProcess } : {}),
      ...(extra.recoverExpired ? { recoverExpired: extra.recoverExpired } : {}),
      verify: async (binding) => {
        if (binding.run !== head.state.run || binding.role !== head.state.role || binding.owner !== execution)
          throw new Error("verified binding changed");
        await extra.evidence?.();
        return { ...credentials, issued };
      },
      blobs: {
        put: (key, bytes) => {
          blobs.set(key, Buffer.from(bytes));
          return Promise.resolve();
        },
        get: (key) => Promise.resolve(blobs.get(key) ?? null),
      },
    } satisfies SerialWindowAuthority;
    return serialJournalWindowPort(physical, journal, authority);
  };

  return {
    world,
    fuse,
    grant,
    journal,
    legacy,
    raw,
    makePort,
    signed,
    credentials,
    store,
    blobs,
    onWrite: (hook: typeof onWrite) => {
      onWrite = hook;
    },
    beforeTransport: (hook: typeof beforeTransport) => {
      beforeTransport = hook;
    },
    afterSign: (hook: typeof afterSign) => {
      afterSign = hook;
    },
    signOffset: (offset: number) => {
      signOffset = offset;
    },
  };
}

async function held(port: WindowPort) {
  const result = await openHeldWindow(port);
  if (!result.ok) throw new Error(`${result.detail} ${result.cleanup ?? ""}`);
  return result.held;
}

describe("serial deployment journal", () => {
  it.each(["watch", "defend"] as const)("opens and closes the exact grant for %s", async (product) => {
    const f = await fixture();
    f.world.tags.set("wardensec:defend", product);
    const port = f.makePort();
    const open = await held(port);
    const extra = product === "defend" ? ["Wardensec-Deploy-Defend-1", "Wardensec-Deploy-Defend-2"] : [];
    const defend = [...f.world.attached].filter((arn) => arn.includes("-Defend-")).map((arn) => arn.split("/").at(-1));
    expect(defend.sort()).toEqual(extra);
    await expect(verifyWindowClose(port, open.lease, true)).resolves.toBeNull();
    expect([...f.world.attached]).toEqual([f.fuse]);
  });

  it("takes a fresh clock after a slow role inventory before reserving a new marker", async () => {
    const f = await fixture();
    const port = f.makePort();
    await held(port);
    const roleTags = f.raw.roleTags;
    vi.spyOn(f.raw, "roleTags").mockImplementationOnce(() => {
      f.world.nowMs += 6000;
      return roleTags();
    });
    await port.tagRole({ [markerKey(A)]: markerValue(A) });
    expect(f.world.tags.get(markerKey(A))).toEqual(markerValue(A));
  });

  it("refreshes a parked head after a slow terminal read and renews for final settlement", async () => {
    const f = await fixture();
    const sealed = vi.fn(() => Promise.resolve());
    const port = f.makePort(undefined, undefined, undefined, undefined, { sealClose: sealed, settlesInProcess: true });
    const h = await held(port);
    await h.mark(A);
    await h.park();
    const old = h.lease.expires;
    f.world.nowMs = old * 1000 - SERIAL_SAMPLE_GAP_MS - 120_000;
    vi.spyOn(f.raw, "stackStatus").mockImplementationOnce(() => {
      f.world.nowMs += 6000;
      return Promise.resolve("UPDATE_COMPLETE");
    });
    await port.serialWindow.finish(h.lease);
    expect(sealed).toHaveBeenCalledOnce();
    expect(h.lease.expires).toBeGreaterThan(old);
    expect((await f.journal.read())?.state.lease?.until).toBe(h.lease.expires * 1000);
  });

  it("keeps an execution sharing the sign-in from consuming or writing to a parked window", async () => {
    const f = await fixture();
    const h = await held(f.makePort());
    await h.park();
    const parked = await f.journal.read();
    if (!parked) throw new Error("parked journal missing");
    const other = f.makePort(parked, f.raw, randomUUID());
    const signed = f.signed.length;

    await expect(other.serialWindow.reopen(h.lease)).rejects.toThrow(/execution/);
    await expect(other.tagRole({ [markerKey(B)]: markerValue(B) })).rejects.toThrow(/execution/);
    expect((await f.journal.read())?.state).toEqual(parked.state);
    expect(f.signed).toHaveLength(signed);
  });

  it("keeps an execution sharing the sign-in from dispatching or writing to an active window", async () => {
    const f = await fixture();
    const owner = f.makePort();
    const h = await held(owner);
    await h.mark(A);
    await owner.serialWindow.claim(A, request(A));
    const active = await f.journal.read();
    if (!active) throw new Error("active journal missing");
    const other = f.makePort(active, f.raw, randomUUID());
    const send = vi.fn(() => Promise.resolve());
    const signed = f.signed.length;

    await expect(
      serialStackRequest.run(request(A), () => verifiedWindowCall(other, h.lease, send, () => false)),
    ).rejects.toThrow(/execution/);
    await expect(other.tagRole({ [markerKey(B)]: markerValue(B) })).rejects.toThrow(/execution/);
    expect(send).not.toHaveBeenCalled();
    expect((await f.raw.roleTags())[markerKey(A)]).toBe(markerValue(A));
    expect((await f.journal.read())?.state).toEqual(active.state);
    expect(f.signed).toHaveLength(signed);
  });

  it("holds an IAM write from the owning execution with a different sign-in issuance", async () => {
    const f = await fixture();
    const h = await held(f.makePort());
    const active = await f.journal.read();
    if (!active) throw new Error("active journal missing");
    const port = f.makePort(active, f.raw, active.state.owner, f.credentials.issued + 1);
    const signed = f.signed.length;

    await expect(port.tagRole({ [h.lease.key]: String(h.lease.expires) })).rejects.toThrow(/live authority/);
    expect((await f.journal.read())?.state).toEqual(active.state);
    expect(f.signed).toHaveLength(signed);
  });

  it("cannot update the manifest with a new marker under a mismatched sign-in issuance", async () => {
    const f = await fixture();
    await held(f.makePort());
    const active = await f.journal.read();
    if (!active) throw new Error("active journal missing");
    const invalid = f.makePort(active, f.raw, active.state.owner, f.credentials.issued + 1);
    const before = f.signed.length;

    await expect(invalid.tagRole({ [markerKey(B)]: markerValue(B) })).rejects.toThrow(/live authority/);
    expect((await f.journal.read())?.state).toEqual(active.state);
    expect(f.signed).toHaveLength(before);
    expect(f.world.tags.has(markerKey(B))).toBe(false);
  });

  it("verifies a complete serial close with the fuse still attached", async () => {
    const f = await fixture();
    const port = f.makePort();
    const open = await held(port);
    await expect(verifyWindowClose(port, open.lease, true)).resolves.toBeNull();
    expect([...f.world.attached]).toEqual([f.fuse]);
    expect((await f.journal.read())?.state.phase).toBe("released");
  });

  it("holds an opener for the entire reserved base update even with the fuse still attached", async () => {
    const f = await fixture();
    const stackId = `arn:aws:cloudformation:${REGION}:${f.world.account}:stack/wardensec-base-deploy/stack-id`;
    const changeSetId = `arn:aws:cloudformation:${REGION}:${f.world.account}:changeSet/base-update/change-id`;
    f.world.attached.add(f.fuse);
    const approval = () => Promise.resolve();
    const update = await reserveSerialBaseUpdate(f.raw, f.journal, approval, {
      stackId,
      changeSetId,
      token: "base-update",
    });
    const reserved = await f.journal.read();
    if (!reserved) throw new Error("reserved journal missing");
    await update.check();

    const blocked = await openWindow(f.makePort(reserved), "admin");
    expect(blocked).toMatchObject({ ok: false, code: "GATE_DEPLOY_WINDOW_BUSY" });
    expect(f.signed).toHaveLength(0);
    expect([...f.world.attached]).toEqual([f.fuse]);
    await update.release();
    const ready = await f.journal.read();
    if (!ready) throw new Error("idle journal missing");
    expect((await openWindow(f.makePort(ready), "admin")).ok).toBe(true);
  });

  it("requires a verified physical role ID when verifying approval for an exact journal", async () => {
    const f = await fixture();
    const head = await f.journal.read();
    if (!head) throw new Error("admitted journal missing");
    const readPhysicalRole = vi.fn(async () => head.state.role);
    const readApproval = vi.fn(async () => f.credentials);
    const authority = verifiedSerialWindowAuthority({
      head,
      execution: head.state.owner,
      blobs: { put: () => Promise.resolve(), get: () => Promise.resolve(null) },
      readPhysicalRole,
      readApproval,
    });
    await expect(authority.verify(head.state)).resolves.toEqual(f.credentials);
    readPhysicalRole.mockResolvedValue(serialDigest(["2", "replacement-role"]));
    await expect(authority.verify(head.state)).rejects.toThrow(/physical deploy role/);
    expect(readApproval).toHaveBeenCalledOnce();
  });

  it("retains the v2 fuse through the administrator recovery entry", async () => {
    const f = await fixture();
    await held(f.makePort());
    const head = await f.journal.read();
    if (!head?.state.lease) throw new Error("active journal missing");
    await f.raw.sleep(head.state.lease.until - f.world.nowMs + 16 * 60_000);
    const journal = {
      ...f.legacy,
      serialEstate: () =>
        Promise.resolve({
          base: {
            id: `arn:aws:cloudformation:${REGION}:${f.world.account}:stack/wardensec-base/base-id`,
            name: "wardensec-base",
            status: "CREATE_COMPLETE",
            createdAt: new Date(f.world.nowMs),
            lastUpdatedAt: null,
            parameters: {},
            outputs: {},
          },
          journal: f.journal,
          close: null,
          verify: () => Promise.resolve(),
        }),
    };
    const receipt = vi.fn();
    await expect(recoverInstallerWindow(f.raw, journal, "administrator", receipt)).resolves.toBe(true);
    expect(receipt).toHaveBeenCalledOnce();
    expect([...f.world.attached]).toEqual([f.fuse]);
    expect((await f.journal.read())?.state.phase).toBe("released");
  });

  it("cleans late visible lease keys from a released journal and opens on the same role", async () => {
    const f = await fixture();
    const open = await held(f.makePort());
    expect((await open.finish()).state).toBe("released");
    const completed = await f.journal.read();
    if (!completed) throw new Error("released journal missing");
    const ghost = "wardensec:window:admin:00000000000000ff";
    f.world.tags.set(ghost, "2000000000");
    const next = randomUUID();
    const reopened = await openHeldWindow(f.makePort(completed, f.raw, next));
    expect(reopened).toMatchObject({ ok: true });
    expect((await f.journal.read())?.state.owner).toBe(next);
    expect(f.world.tags.has(ghost)).toBe(false);
    expect(f.world.attached.has(f.fuse)).toBe(true);
  });

  it("keeps a late stack marker out of released-window ghost cleanup", async () => {
    const f = await fixture();
    expect((await (await held(f.makePort())).finish()).state).toBe("released");
    const completed = await f.journal.read();
    if (!completed) throw new Error("released journal missing");
    const ghost = "wardensec:window:admin:00000000000000ff";
    f.world.tags.set(ghost, "2000000000");
    f.world.tags.set(markerKey(A), markerValue(A));
    const writes = f.signed.length;
    await expect(openHeldWindow(f.makePort(completed, f.raw, randomUUID()))).resolves.toMatchObject({ ok: false });
    expect(f.signed).toHaveLength(writes);
    expect(f.world.tags.has(ghost)).toBe(true);
  });

  it.each([
    ["a missing Date header", { date: undefined }],
    ["a non-RFC-1123 Date header", { date: "2026-12-10T20:00:00.000Z" }],
    ["a garbage Date header", { date: "unreadable" }],
    ["a missing LastModified", { lastModified: null }],
    ["an unversioned object", { versionId: "null" }],
    ["a missing version ID", { versionId: null }],
  ])("holds the serial journal with %s", async (_reason, override) => {
    const f = await fixture();
    const response = await f.store.getObject(BUCKET, "deploy-window.json", { maxBytes: 4096 });
    if (!response) throw new Error("valid journal response missing");
    vi.spyOn(f.store, "getObject").mockResolvedValue({ ...response, ...override });

    await expect(f.journal.read()).rejects.toThrow(/server time/);
  });

  it("re-reads a slow journal observation once without changing the original write", async () => {
    const f = await fixture();
    const get = f.store.getObject;
    const reads = vi.spyOn(f.store, "getObject").mockImplementationOnce(async (...args) => {
      const result = await get(...args);
      f.world.nowMs += 8000;
      return result;
    });
    const head = await f.journal.readVersion("1");
    if (!head) throw new Error("missing journal");
    expect(reads).toHaveBeenCalledTimes(2);
    expect(reads.mock.calls[1]).toEqual(reads.mock.calls[0]);
    expect(head.observation).toMatchObject({ began: f.world.nowMs, ended: f.world.nowMs });
    expect(f.journal.clock(head).lower).toBe(Math.floor(f.world.nowMs / 1000) * 1000 - 1000);
  });

  it.each(["backward", "skew", "successor"])(
    "holds a %s observation instead of refreshing through it",
    async (fault) => {
      const f = await fixture();
      const get = f.store.getObject;
      const reads = vi
        .spyOn(f.store, "getObject")
        .mockImplementationOnce(async (...args) => {
          const result = await get(...args);
          f.world.nowMs += fault === "backward" ? -1 : 6000;
          return result;
        })
        .mockImplementationOnce(async (...args) => {
          const result = await get(...args);
          if (!result) throw new Error("missing journal");
          return fault === "skew"
            ? { ...result, date: new Date(f.world.nowMs - 30_000).toUTCString() }
            : { ...result, versionId: "2" };
        });
      await expect(f.journal.read()).rejects.toThrow(fault === "successor" ? /changed/ : /server time is stale/);
      expect(reads).toHaveBeenCalledTimes(fault === "backward" ? 1 : 2);
    },
  );

  it.each(["round trip", "response age"])(
    "holds the serial journal when its %s exceeds five seconds",
    async (delay) => {
      const f = await fixture();
      const recorded = await f.journal.read();
      const response = await f.store.getObject(BUCKET, "deploy-window.json", { maxBytes: 4096 });
      if (!recorded || !response) throw new Error("valid journal response missing");
      let tick = 0;
      const journal = serialWindowJournal(f.store, BUCKET, () => tick);
      if (delay === "round trip") {
        vi.spyOn(f.store, "getObject").mockImplementation(() => {
          tick += 5001;
          return Promise.resolve(response);
        });
        await expect(journal.current(recorded)).rejects.toThrow(/server time is stale/);
        expect(f.store.getObject).toHaveBeenCalledTimes(3);
      } else {
        const head = await journal.current(recorded);
        tick = 5000;
        expect(journal.clock(head).upper).toBe(Date.parse(String(response.date)) + 6000);
        tick += 1;
        expect(() => journal.clock(head)).toThrow(/server time is stale/);
      }
    },
  );

  it.each([
    ["managed", "before"],
    ["managed", "during"],
    ["inline", "before"],
    ["inline", "during"],
  ] as const)("holds dispatch with an extra %s policy appearing %s its checks", async (policy, timing) => {
    const f = await fixture();
    const port = f.makePort();
    const h = await held(port);
    await h.mark(A);
    await port.serialWindow.claim(A, request(A));
    const send = vi.fn(() => Promise.resolve());
    const addExtraPolicy = () => {
      if (policy === "managed") f.world.attached.add("arn:aws:iam::aws:policy/ReadOnlyAccess");
      else f.world.inline.add("unrecognized-inline-policy");
    };
    if (timing === "before") addExtraPolicy();
    let authorizationReads = 0;
    const authorize = () => {
      if (++authorizationReads === 2 && timing === "during") addExtraPolicy();
      return Promise.resolve();
    };

    await expect(
      serialStackRequest.run(request(A), () => verifiedWindowCall(port, h.lease, send, () => false, true, authorize)),
    ).rejects.toThrow(/unexpected policy|exact deploy grant changed/);
    expect(send).not.toHaveBeenCalled();
    expect((await f.raw.roleTags())[markerKey(A)]).toBe(markerValue(A));
    expect(h.lease.verificationFailure).toMatch(/marker was retained/);
  });

  it.each([
    ["account", "outside", 44],
    ["window", "wardensec:window:sticky", 25],
  ])(
    "rechecks %s tag capacity at the signed grant transport after the opening CAS",
    async (_ceiling, prefix, count) => {
      const f = await fixture();
      f.beforeTransport((action, target) => {
        if (action === "attach" && target === f.grant)
          for (let i = 0; i < count; i++) f.world.tags.set(`${prefix}-${i}`, "present");
      });
      const result = await openWindow(f.makePort(), "admin");
      expect(result.ok).toBe(false);
      expect(f.world.attached.has(f.grant)).toBe(false);
      expect(f.world.calls.filter((call) => call.startsWith("AttachRolePolicy"))).toEqual([
        "AttachRolePolicy Wardensec-Deploy-Fuse",
      ]);
    },
  );

  it("retains the fuse through park and final close, with one full server-dated settlement", async () => {
    const f = await fixture();
    const p = f.makePort();
    const h = await held(p);
    await expect(h.park()).resolves.toBeUndefined();
    expect([...f.world.attached]).toEqual([f.fuse]);
    expect((await f.journal.read())?.state.phase).toBe("parked");
    await expect(p.detachPolicy(f.fuse)).rejects.toThrow(/removal|authorize/);
    // Simulate a grant that became visible after the complete detached read.
    f.world.attached.add(f.grant);
    const sweep = gateWindowMaintenance(
      f.raw,
      f.legacy,
      () => 60_000,
      undefined,
      () => Promise.resolve(),
      f.journal,
    );
    expect(await sweep.frozenWindow(false)).toBeNull();
    f.world.attached.delete(f.grant);

    await h.reopen();
    const outcome = await h.finish();
    expect(outcome.state).toBe("released");
    expect([...f.world.attached]).toEqual([f.fuse]);
    expect(f.world.calls).not.toContain("DetachRolePolicy Wardensec-Deploy-Fuse");
    const done = (await f.journal.read())?.state;
    expect(done?.phase).toBe("released");
    expect((done?.sample?.second ?? 0) - (done?.sample?.first ?? 0)).toBeGreaterThanOrEqual(SERIAL_SAMPLE_GAP_MS);
  });

  it.each([true, false])("holds a lost detach until its signed request settles, visible = %s", async (visible) => {
    const f = await fixture();
    const p = f.makePort();
    const h = await held(p);
    f.signOffset(2000);
    f.afterSign((action, target) => {
      if (action !== "detach" || target !== f.grant) return;
      if (visible) f.world.attached.delete(target);
      throw new Error("lost IAM reply");
    });
    await expect(h.park()).rejects.toThrow("lost IAM reply");
    const pending = (await f.journal.read())?.state.pending;
    expect(pending?.state).toBe("unknown");
    const attempt = f.signed.find((entry) => entry.action === "detach");
    expect(pending?.lastSignedAmzDate).toBe(attempt?.at);
    expect(attempt).toBeDefined();
    if (!attempt) throw new Error("no signed detach");
    f.afterSign(undefined);
    f.world.nowMs = attempt.at + SERIAL_IAM_WINDOW_MS;
    await expect(p.serialWindow.reconcile()).rejects.toThrow(/settling/);
    await expect(h.park()).rejects.toThrow(/settling/);
    expect((await f.journal.read())?.state.pending?.id).toBe(attempt.id);
    f.world.nowMs = attempt.at + SERIAL_IAM_WINDOW_MS + 1000;
    const roleTags = f.raw.roleTags;
    vi.spyOn(f.raw, "roleTags").mockImplementationOnce(() => {
      f.world.nowMs += 6000;
      return roleTags();
    });
    await p.serialWindow.reconcile();
    expect((await f.journal.read())?.state.pending).toBeNull();
    expect(f.signed.filter((entry) => entry.action === "detach").map(({ id }) => id)).toEqual(
      visible ? [attempt.id] : [attempt.id, attempt.id],
    );
    await h.park();
    expect([...f.world.attached]).toEqual([f.fuse]);
  });

  it("keeps the earlier ambiguous detach when its retry is definitely refused", async () => {
    const f = await fixture();
    const port = f.makePort();
    const h = await held(port);
    f.afterSign((action) => {
      if (action === "detach") throw new Error("lost IAM reply");
    });
    await expect(h.park()).rejects.toThrow("lost IAM reply");
    const lost = (await f.journal.read())?.state.pending;
    if (!lost?.lastSignedAmzDate) throw new Error("detach did not record a signed date");
    f.world.nowMs = lost.lastSignedAmzDate + SERIAL_IAM_WINDOW_MS + 1000;
    f.afterSign((action) => {
      if (action === "detach") throw new AwsCallError("iam", "DetachRolePolicy", "AccessDenied", 403);
    });
    await expect(port.serialWindow.reconcile()).rejects.toMatchObject({ code: "AccessDenied" });
    expect((await f.journal.read())?.state.pending).toMatchObject({ id: lost.id, state: "unknown" });
  });

  it("checks the live fuse before the stack send and persists the exact request claim", async () => {
    const f = await fixture();
    const h = await held(f.makePort());
    const send = vi.fn(() => Promise.resolve());
    const start = () => {
      f.world.fuseDocument(fuseDocumentText(FUSE_TEMPLATE_DEADLINE_S));
      return serialStackRequest.run(request(A), () => dispatchCloudFormation(send, () => false));
    };
    const out = await h.operate(
      A,
      start,
      () => Promise.resolve({ value: 1, settled: true }),
      f.raw.sleep,
      undefined,
      request(A),
    );
    expect(out.state).toBe("retained");
    expect(send).not.toHaveBeenCalled();
    // The request never left this process, so its claim does not read as one that may be in flight.
    expect((await f.journal.read())?.state.claims[0]?.state).toBe("granted");
  });

  it.each([
    "the caller's own check",
    "the held budget",
    "the role admission",
    "a sleep past the lease",
    "a ten minute sleep within the lease",
    "a request without a signature date",
    "the transport",
    "the transport, after a short sleep",
  ] as const)(
    "leaves a claim that may be in flight only when the request reached the wire, stopped by %s",
    async (stop) => {
      const f = await fixture();
      const h = await held(f.makePort());
      const wire = vi.fn();
      const refuse = () => {
        throw new Error("stopped here");
      };
      type Send = (args: unknown) => Promise<unknown>;
      // The SDK's own order: every middleware the caller added, then the transport.
      class ExecuteChangeSetCommand {
        readonly added: ((next: Send) => Send)[] = [];
        readonly middlewareStack = { add: (step: (next: Send) => Send) => void this.added.push(step) };
      }
      class CloudFormationClient {
        send({ added }: ExecuteChangeSetCommand) {
          const transport: Send = () => {
            wire();
            return Promise.reject(new Error("the answer was lost"));
          };
          return added.reduceRight(
            (next, step) => step(next),
            transport,
          )({
            request: {
              headers: stop === "a request without a signature date" ? {} : { "x-amz-date": amzDate(f.world.nowMs) },
            },
          });
        }
      }
      const aws = runtimeAwsCaller({
        region: REGION,
        loader: () => Promise.resolve({ CloudFormationClient, ExecuteChangeSetCommand }),
        credentials: CREDS,
        allow: [["cloudformation", "ExecuteChangeSet"]],
      });
      // The time of day moves on. The journal's own clock stood still, as it does while a laptop's lid is closed.
      const asleep = async (minutes: number) => {
        f.world.nowMs += minutes * 60_000;
        await Promise.resolve();
      };
      const send = () =>
        aws.call(
          "cloudformation",
          "ExecuteChangeSet",
          { StackName: A.stack, ClientRequestToken: A.token },
          z.unknown(),
          stop === "the caller's own check" ? { beforeSend: refuse } : {},
        );
      const stopped = {
        "the caller's own check": send,
        "the held budget": () => heldDispatchCheck.run(refuse, send),
        "the role admission": () => freshRoleAdmission.run(() => Promise.reject(new Error("stopped here")), send),
        "a sleep past the lease": () => freshRoleAdmission.run(() => asleep(21), send),
        "a ten minute sleep within the lease": () => freshRoleAdmission.run(() => asleep(10), send),
        "a request without a signature date": send,
        "the transport": send,
        "the transport, after a short sleep": () => freshRoleAdmission.run(() => asleep(4), send),
      }[stop];
      const out = await h.operate(
        A,
        async () => void (await stopped()),
        () => Promise.resolve({ value: 1, settled: true }),
        f.raw.sleep,
        undefined,
        request(A),
      );
      const sent = stop.startsWith("the transport");
      expect(out.state, JSON.stringify(out)).toBe("retained");
      if (stop === "a sleep past the lease")
        expect(out).toMatchObject({
          error: { message: expect.stringContaining("its lease ended before the CloudFormation request was sent") },
          started: false,
        });
      if (stop === "a ten minute sleep within the lease" || stop === "a request without a signature date")
        expect(out).toMatchObject({
          error: { message: expect.stringContaining("was not signed and sent in time") },
          started: false,
        });
      expect(wire, JSON.stringify(out)).toHaveBeenCalledTimes(sent ? 1 : 0);
      expect((await f.journal.read())?.state.claims[0]?.state).toBe(sent ? "submitting" : "granted");
    },
  );

  it("never takes back a claim that was already submitted when the next attempt is refused", async () => {
    const f = await fixture();
    const h = await held(f.makePort());
    const send = vi.fn(() => Promise.reject(new Error("the answer was lost")));
    const attempt = () => serialStackRequest.run(request(A), () => dispatchCloudFormation(send, () => false));
    const start = async () => {
      await attempt().catch(() => undefined);
      expect((await f.journal.read())?.state.claims[0]?.state).toBe("submitting");
      // The fuse stops reading back, so the second attempt ends before anything leaves.
      f.world.fuseDocument(fuseDocumentText(FUSE_TEMPLATE_DEADLINE_S));
      await attempt();
    };
    const out = await h.operate(
      A,
      start,
      () => Promise.resolve({ value: 1, settled: true }),
      f.raw.sleep,
      undefined,
      request(A),
    );
    expect(out.state).toBe("retained");
    expect(send).toHaveBeenCalledOnce();
    expect((await f.journal.read())?.state.claims[0]?.state).toBe("submitting");
  });

  it("judges the sweep's leases by a server time read after its slow role checks", async () => {
    const f = await fixture();
    await held(f.makePort());
    // Six seconds of checks, past the five a server time may be old.
    const slow = async () => {
      f.world.nowMs += 6_000;
      await Promise.resolve();
    };
    const page = vi.fn(() => Promise.resolve());
    const ring = gateWindowMaintenance(f.raw, f.legacy, () => 60_000, undefined, page, f.journal, slow);
    await expect(ring.sweepRing()).resolves.not.toThrow();
    expect(page).not.toHaveBeenCalled();
    expect(f.world.attached.has(f.grant)).toBe(true);
  });

  it("recovers an abandoned window when its own authority reads take six seconds", async () => {
    const f = await fixture();
    await held(f.makePort());
    f.world.nowMs += 26 * 60_000;
    const released = await recoverSerialWindow(f.raw, f.journal, {
      execution: randomUUID(),
      verify: async () => {
        f.world.nowMs += 6_000;
        await Promise.resolve();
      },
      terminal: () => Promise.resolve(),
      receipt: () => Promise.resolve("b".repeat(64)),
    });
    expect(released.state).toMatchObject({ phase: "released", lease: null });
    expect([...f.world.attached]).toEqual([f.fuse]);
  });

  it("recovers an expired window on its own when listing the role's tags takes six seconds", async () => {
    const f = await fixture();
    await held(f.makePort());
    f.world.nowMs += 26 * 60_000;
    const execution = randomUUID();
    let lists = 0;
    const slow: WindowPort = {
      ...f.raw,
      roleTags: () => {
        if (++lists === 1) f.world.nowMs += 6_000;
        return f.raw.roleTags();
      },
    };
    const recoverExpired = vi.fn(() =>
      recoverSerialWindow(f.raw, f.journal, {
        execution: randomUUID(),
        verify: () => Promise.resolve(),
        terminal: () => Promise.resolve(),
        receipt: () => Promise.resolve("b".repeat(64)),
      }),
    );
    const left = await f.journal.read();
    if (!left) throw new Error("missing journal");
    const port = f.makePort(left, slow, execution, undefined, { recoverExpired });
    await port.serialWindow?.now();
    expect(recoverExpired).toHaveBeenCalledOnce();
    expect((await f.journal.read())?.state).toMatchObject({ phase: "released", lease: null, owner: execution });
    expect([...f.world.attached]).toEqual([f.fuse]);
  });

  it("holds an accepted request unknown when the window cannot record it, and never sends it again", async () => {
    const f = await fixture();
    const h = await held(
      f.makePort(undefined, undefined, undefined, undefined, {
        sealClose: () => Promise.resolve(),
        settlesInProcess: true,
      }),
    );
    // The lease ends while CloudFormation is answering.
    const send = vi.fn(() => {
      f.world.nowMs = h.lease.expires * 1000;
      return Promise.resolve();
    });
    const wait = vi.fn(() => Promise.resolve({ value: 1, settled: true }));
    const out = await h.operate(
      A,
      () => serialStackRequest.run(request(A), () => dispatchCloudFormation(send, () => true)),
      wait,
      f.raw.sleep,
      undefined,
      request(A),
    );
    expect(out).toMatchObject({ state: "retained", started: true, ambiguous: true });
    expect("error" in out && out.error).toMatchObject({
      code: "CFN_OUTCOME_UNKNOWN",
      target: A.stack,
      cause: { message: expect.stringContaining("no longer has live authority") as string },
    });
    expect(send).toHaveBeenCalledOnce();
    expect(wait).not.toHaveBeenCalled();
  });

  it("dispatches the same approved request after reopen and rejects a changed request", async () => {
    const f = await fixture();
    const h = await held(f.makePort());
    const success = vi.fn(() => Promise.resolve());
    expect(
      (
        await h.operate(
          A,
          () => serialStackRequest.run(request(A), () => dispatchCloudFormation(success, () => false)),
          () => Promise.resolve({ value: 1, settled: true }),
          f.raw.sleep,
          undefined,
          request(A),
        )
      ).state,
    ).toBe("settled");
    expect(success).toHaveBeenCalledOnce();
    await h.park();
    const raced = await Promise.allSettled([h.reopen(), h.reopen()]);
    expect(raced.map(({ status }) => status).sort()).toEqual(["fulfilled", "rejected"]);
    const changed = vi.fn(() => Promise.resolve());
    expect(
      (
        await h.operate(
          B,
          () => serialStackRequest.run(request(A), () => dispatchCloudFormation(changed, () => false)),
          () => Promise.resolve({ value: 2, settled: true }),
          f.raw.sleep,
          undefined,
          request(B),
        )
      ).state,
    ).toBe("retained");
    expect(changed).not.toHaveBeenCalled();
  });

  // The live defect on Wardensec-DeployV2: the grants were attached at 06:25:01-19Z, the stack send went at 06:25:22Z
  // and CloudFormation was refused an action only the last grant allowed. Each send, after the first attach and after
  // a reopen, comes only once the last newly attached grant has had its propagation time.
  it("sends each stack operation only after IAM propagation of the grants its window attached", async () => {
    const f = await fixture();
    f.beforeTransport((action) => {
      if (action === "attach") f.world.nowMs += 3_000;
    });
    const sentAt: number[] = [];
    const lastAttach = () => Math.max(...f.signed.filter(({ action }) => action === "attach").map(({ at }) => at));
    const h = await held(f.makePort());
    const send = vi.fn(() => {
      sentAt.push(f.world.nowMs);
      return Promise.resolve();
    });
    const operate = (ref: OperationRef) =>
      h.operate(
        ref,
        () => serialStackRequest.run(request(ref), () => dispatchCloudFormation(send, () => false)),
        () => Promise.resolve({ value: 1, settled: true }),
        f.raw.sleep,
        undefined,
        request(ref),
      );
    expect((await operate(A)).state).toBe("settled");
    expect(sentAt[0]).toBeGreaterThanOrEqual(lastAttach() + GRANT_PROPAGATION_MS);
    await h.park();
    await h.reopen();
    expect((await operate(B)).state).toBe("settled");
    expect(sentAt[1]).toBeGreaterThanOrEqual(lastAttach() + GRANT_PROPAGATION_MS);
  });

  it.each([false, true])("repairs a stripped grant only from its verified record, replaced = %s", async (replaced) => {
    const f = await fixture();
    const h = await held(f.makePort());
    const denied = new Error("AccessDenied");
    const send = vi.fn(() => Promise.resolve());
    send.mockImplementationOnce(() => {
      f.world.attached.delete(f.grant);
      if (replaced) f.world.tags.set(h.lease.key.replace(":admin:", ":targets:admin:"), "different record");
      return Promise.reject(denied);
    });
    const result = await h.operate(
      A,
      () => serialStackRequest.run(request(A), () => dispatchCloudFormation(send, (error) => error === denied)),
      () => Promise.resolve({ value: 1, settled: true }),
      f.raw.sleep,
      undefined,
      request(A),
    );
    expect(result.state).toBe(replaced ? "retained" : "settled");
    expect(f.world.attached.has(f.grant)).toBe(!replaced);
    expect(send).toHaveBeenCalledTimes(replaced ? 1 : 2);
  });

  it("changes only the v2 role's sweep ownership when a late lease tag appears without a journal lease", async () => {
    const f = await fixture();
    const late = "wardensec:window:admin:00000000000000ff";
    const source = await held(f.makePort());
    const record = f.world.tags.get(source.lease.key.replace(":admin:", ":targets:admin:"));
    if (!record) throw new Error("missing lease attachment record");
    expect((await source.finish()).state).toBe("released");
    f.world.tags.set(late, String(Math.floor(f.world.nowMs / 1000) + 300));
    f.world.tags.set(late.replace(":admin:", ":targets:admin:"), record);
    f.world.attached.add(f.grant);
    const page = vi.fn(() => Promise.resolve());
    const sweep = gateWindowMaintenance(f.raw, f.legacy, () => 60_000, undefined, page, f.journal);
    await expect(sweep.sweepRing()).rejects.toThrow(/unowned deployment policy/);
    expect(page).toHaveBeenCalledOnce();
    expect([...f.world.attached]).toEqual([f.fuse]);
  });

  it("reports a v2 inline grant when the only managed attachment is the retained fuse", async () => {
    const f = await fixture();
    f.world.attached.add(f.fuse);
    f.world.inline.add("unrecognized-inline-policy");
    const report = vi.fn();
    const sweep = gateWindowMaintenance(
      f.raw,
      f.legacy,
      () => 60_000,
      report,
      () => Promise.resolve(),
      f.journal,
    );
    await expect(sweep.sweepRing()).rejects.toThrow(/another complete sweep/);
    expect(report).toHaveBeenCalledWith(expect.objectContaining({ attached: false, foreign: 1 }));
    expect([...f.world.attached]).toEqual([f.fuse]);
  });

  it("keeps the grant of a running marked stack even with no journal lease", async () => {
    const f = await fixture();
    f.world.tags.set(markerKey(A), markerValue(A));
    f.world.stack(A.region, A.stack, "UPDATE_IN_PROGRESS");
    f.world.attached.add(f.fuse);
    f.world.attached.add(f.grant);
    const page = vi.fn(() => Promise.resolve());
    const sweep = gateWindowMaintenance(f.raw, f.legacy, () => 60_000, undefined, page, f.journal);
    await sweep.sweepRing();
    expect(f.world.attached.has(f.grant)).toBe(true);
    expect(page).not.toHaveBeenCalled();
  });

  it("keeps recovery fenced when a grant appears after the first complete empty read", async () => {
    const f = await fixture();
    const h = await held(f.makePort());
    f.world.nowMs = h.lease.expires * 1000 + 1000;
    const writes: SerialRecord["phase"][] = [];
    f.onWrite((state) => writes.push(state.phase));
    const receipt = vi.fn(() => Promise.resolve("b".repeat(64)));
    const raw: WindowPort = {
      ...f.raw,
      sleep: async (ms) => {
        await f.raw.sleep(ms);
        if (ms === SERIAL_SAMPLE_GAP_MS) f.world.attached.add(f.grant);
      },
    };

    await expect(
      recoverSerialWindow(raw, f.journal, {
        execution: randomUUID(),
        verify: () => Promise.resolve(),
        terminal: () => Promise.resolve(),
        receipt,
      }),
    ).rejects.toThrow(/complete recovery inventory did not read empty/);
    expect(writes).toContain("recovery");
    expect(writes).not.toContain("released");
    expect(receipt).not.toHaveBeenCalled();
    expect((await f.journal.read())?.state.phase).toBe("recovery");
    expect(f.world.attached.has(f.grant)).toBe(true);
  });

  it("fences a gone recovery only after settlement and stops the prior recoverer", async () => {
    const f = await fixture();
    const h = await held(f.makePort());
    const expiredAt = h.lease.expires * 1000;
    f.world.nowMs = expiredAt;
    let secondRead: (() => void) | undefined;
    const atSecondRead = new Promise<void>((resolve) => {
      secondRead = resolve;
    });
    let proceed: (() => void) | undefined;
    const paused = new Promise<void>((resolve) => {
      proceed = resolve;
    });
    const first = randomUUID();
    const authority = {
      execution: first,
      verify: (_head: SerialHead) => Promise.resolve(),
      terminal: async (head: SerialHead) => {
        if (head.state.owner === first) {
          secondRead?.();
          await paused;
        }
      },
      receipt: () => Promise.resolve("b".repeat(64)),
    };
    f.world.nowMs += 1000;
    const abandoned = recoverSerialWindow(f.raw, f.journal, authority);
    const failure = expect(abandoned).rejects.toThrow(/changed/);
    await atSecondRead;
    const terminal = vi.fn(() => Promise.resolve());
    const successor = { ...authority, execution: randomUUID(), terminal };
    await expect(recoverSerialWindow(f.raw, f.journal, successor)).rejects.toThrow(/settling/);
    expect(terminal).not.toHaveBeenCalled();
    f.world.nowMs += SERIAL_SAMPLE_GAP_MS + 1000;
    expect((await recoverSerialWindow(f.raw, f.journal, successor)).state.phase).toBe("released");
    proceed?.();
    await failure;
    expect([...f.world.attached]).toEqual([f.fuse]);
  });

  it("raises and reads the fuse before grants and extends it on a live renewal", async () => {
    const f = await fixture();
    const p = f.makePort();
    const h = await held(p);
    const sequence = f.world.calls;
    const fuseAttach = sequence.indexOf("AttachRolePolicy Wardensec-Deploy-Fuse");
    const firstGrant = sequence.indexOf("AttachRolePolicy Wardensec-Deploy-1");
    expect(firstGrant).toBeGreaterThan(fuseAttach);
    expect(sequence.slice(fuseAttach, firstGrant)).toContain("GetPolicyVersion Wardensec-Deploy-Fuse");
    // Shorten the still-live deadline enough to cross the normal extension hysteresis.
    f.world.fuseDocument(fuseDocumentText(h.lease.expires + 1800));
    const prior = await readFuse(p, f.fuse);
    f.world.nowMs += 180_000;
    await renewLease(p, h.lease);
    const now = await readFuse(p, f.fuse);
    expect("deadlineS" in now && "deadlineS" in prior && now.deadlineS > prior.deadlineS).toBe(true);
  });

  it.each([
    ["a runtime guarded read", dispatchCloudFormation],
    [
      "the applier's dispatchWindowQuery client",
      <T>(send: () => Promise<T>) =>
        dispatchWindowQuery("DescribeStacks", send, REGION, { StackName: "wardensec-base" }),
    ],
  ] as const)("renews inside the window when the journal authority's evidence is %s", async (_, read) => {
    const f = await fixture();
    const reads = vi.fn(() => Promise.resolve({}));
    const evidence = async () => {
      await read(reads, () => false);
    };
    const p = f.makePort(undefined, undefined, undefined, undefined, { evidence, sealClose: () => Promise.resolve() });
    const h = await held(p);
    const before = h.lease.expires;
    const signed = f.signed.length;
    reads.mockClear();
    f.world.nowMs += 180_000;
    await withWindowDispatch(p, h.lease, () => renewLease(p, h.lease));
    const head = await f.journal.read();
    expect(h.lease.expires).toBeGreaterThan(before);
    expect(f.world.tags.get(h.lease.key)).toBe(String(h.lease.expires));
    expect(head?.state).toMatchObject({ pending: null, lease: { until: h.lease.expires * 1000 } });
    expect(f.signed.slice(signed).map(({ action }) => action)).toContain("tag");
    expect(reads).toHaveBeenCalled();
  });

  it("checks capacity again for a key-adding tag, without sending it when the role filled", async () => {
    const f = await fixture();
    const h = await held(f.makePort());
    const prior = f.world.calls.filter((call) => call.startsWith("TagRole")).length;
    f.beforeTransport((action, target) => {
      if (action === "tag" && target.includes(markerKey(A)))
        for (let i = 0; i < 44; i++) f.world.tags.set(`foreign-${i}`, "present");
    });
    await expect(h.mark(A)).rejects.toThrow();
    expect(f.world.tags.has(markerKey(A))).toBe(false);
    expect(f.world.calls.filter((call) => call.startsWith("TagRole"))).toHaveLength(prior);
  });

  it("uses the signed request header and authenticated response date from the real SDK transport", async () => {
    const f = await fixture();
    const dates: unknown[] = [];
    const date = new Date(f.world.nowMs).toUTCString();
    const { handler, sent } = stubRequestHandler((req) => {
      if (req.method === "GET") return { status: 200, headers: { date, "content-length": "2" }, body: "{}" };
      const params = new URLSearchParams(req.body);
      expect(params.get("RoleName")).toBe("Wardensec-DeployV2");
      if (params.get("Action") === "DetachRolePolicy")
        return {
          status: 200,
          body: "<DetachRolePolicyResponse><ResponseMetadata><RequestId>request</RequestId></ResponseMetadata></DetachRolePolicyResponse>",
        };
      expect(dates).toEqual([date, req.headers["x-amz-date"]]);
      return {
        status: 200,
        body: "<TagRoleResponse><ResponseMetadata><RequestId>request</RequestId></ResponseMetadata></TagRoleResponse>",
      };
    });
    const aws = runtimeAwsCaller({
      region: REGION,
      allow: [
        ["iam", "TagRole"],
        ["iam", "DetachRolePolicy"],
        ["s3", "GetObject"],
      ],
      loader: realSdkLoader(handler).loader,
      credentials: { accessKeyId: "example-test-identity", secretAccessKey: "example-offline-value" },
    });
    await aws.call("s3", "GetObject", { Bucket: BUCKET, Key: "deploy-window.json" }, z.unknown(), {
      singleAttempt: true,
      s3ResponseDate: (value) => dates.push(value),
    });
    const raw = callerWindowPort({ aws, roleGeneration: "2", account: f.world.account, partition: "aws" });
    await expect(raw.tagRole({ "wardensec:hosting": "eks" })).rejects.toThrow(/reservation/);
    await expect(
      iamReservation.run(
        () => Promise.resolve(),
        () => raw.detachPolicy(f.fuse),
      ),
    ).rejects.toThrow(/role-deleting/);
    const check = Object.assign(() => Promise.resolve(), {
      signed: (value: unknown) => {
        dates.push(value);
        return Promise.resolve();
      },
    });
    await iamReservation.run(check, () => raw.tagRole({ "wardensec:hosting": "eks" }));
    expect(sent).toHaveLength(2);
    expect(dates[1]).toMatch(/^\d{8}T\d{6}Z$/);
  });
  it("keeps legacy full close and fails closed when the installed journal reader sees protocol 2", async () => {
    const f = await fixture();
    await expect(f.legacy.read()).rejects.toThrow(/conflicting evidence/);
    await expect(journalWindowPort(f.raw, f.legacy).detachPolicy(f.fuse)).rejects.toThrow(/removal/);
    const old = new WindowWorld();
    const h = await held(old.port());
    await expect(h.park()).rejects.toThrow(/cannot park/);
    const send = vi.fn(() => Promise.resolve("sent"));
    expect(await verifiedWindowCall(old.port(), h.lease, send, () => false)).toBe("sent");
    expect((await h.finish()).state).toBe("released");
    expect(old.attached.size).toBe(0);
  });
});
