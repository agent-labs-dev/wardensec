import { randomUUID } from "node:crypto";
import { describe, expect, it } from "vitest";
import { iamClient } from "../awslite/svc/iam.js";
import { lambdaCloseWindow } from "../gate/window-close-authority.js";
import { windowIamTransport } from "../gate/window-port.js";
import { WindowWorld } from "./__fixtures__/deploy-window.js";
import { WindowJournalHold, WindowSettling, WindowUnconfirmed } from "./deploy-window.js";
import { serialEstateDigest, serialPhysicalRole, serialRoleArn, serialRoleIntent } from "./serial-window-authority.js";
import {
  finalizingClaims,
  observeRecoveryClose,
  sample1Inspector,
  sealRecoveryClose,
  sealSample1,
} from "./window-close.js";
import { closeCredentialDigest, lambdaCloseAuthority, lambdaRemainingTime } from "./window-close-authority.js";
import {
  closeJournalBytes,
  closeManifest,
  encodeInitialVersion,
  firstReceipt,
  packOwnedKeys,
  readWindowCloseEvidence,
  unpackOwnedKeys,
  untagRoleBytes,
  WINDOW_CLOSE_GAP_MS,
  windowCloseBytes,
  windowCloseDigest,
} from "./window-close-wire.js";
import { awaitCloseGap, closeActiveJournal, enterCloseProtocol, retrySettling } from "./window-close-writer.js";
import { iamReservation } from "./window-context.js";
import {
  type CloseHead,
  closeWindowBlobs,
  closeWindowJournal,
  serialWindowJournal,
  WindowJournalConflict,
  type WindowJournalStore,
  windowJournal,
} from "./window-journal.js";

const scope = { account: "111122223333", install: "abcd2345", partition: "aws", region: "us-east-1" };
const bucket = `wardensec-release-${scope.account}-${scope.install}`;
const roleArn = serialRoleArn(scope.account, scope.partition);
const roleId = "AROAEXAMPLEEXAMPLE01";
const recreatedRoleId = "AROAEXAMPLEEXAMPLE02";
const roleName = "Wardensec-DeployV2";
const role = serialPhysicalRole(roleArn, roleId);
const families = ["admin", "gate", "retire", "stack", "targets:admin", "targets:gate", "targets:retire"];
const keys = families.map((family, index) => `wardensec:window:${family}:${String(index).padStart(16, "0")}`);
const pairs = keys.map((key) => [key, "vérifié"] as const);
const tag = "wardensec:window:admin:0000000000000000";
const start = Date.parse("2026-01-01T00:00:00Z");

async function fixture() {
  const state = {
    server: start,
    elapsed: 0,
    delay: 0,
    loseReply: false,
    skipHook: false,
    alterBody: false,
    omitKey: false,
    failInventory: false,
    roleId,
    approvalRoleId: roleId,
    recreateOnSign: false,
    recreateAfterSend: false,
    sends: 0,
    inventoryReads: 0,
    expires: start + 1_200_000,
  };
  const table = new Map<string, Buffer[]>();
  const write = (key: string, bytes: Uint8Array, expected: string | null) => {
    const versions = table.get(key) ?? [];
    if ((versions.length === 0 ? null : `"${versions.length}"`) !== expected) return { ok: false as const };
    versions.push(Buffer.from(bytes));
    table.set(key, versions);
    if (state.loseReply) {
      state.loseReply = false;
      throw new Error("lost response");
    }
    return { ok: true as const, etag: `"${versions.length}"`, versionId: String(versions.length) };
  };
  const store: WindowJournalStore = {
    getObject(_, key, { versionId }) {
      const versions = table.get(key) ?? [];
      const version = versionId ?? String(versions.length);
      const bytes = versions[Number(version) - 1];
      state.elapsed += state.delay;
      const date = new Date(state.server);
      return Promise.resolve(
        bytes
          ? { body: bytes, etag: `"${version}"`, versionId: version, date: date.toUTCString(), lastModified: date }
          : null,
      );
    },
    putObjectIfAbsent(_, key, bytes) {
      return Promise.resolve(write(key, bytes, null));
    },
    putObjectIfMatch(_, key, bytes, etag) {
      return Promise.resolve(write(key, bytes, etag));
    },
  };
  const journal = closeWindowJournal(store, bucket, () => state.elapsed);
  const blobs = closeWindowBlobs(store, bucket);
  const owner = randomUUID();
  const epoch = randomUUID();
  const tags = new Map([...pairs, ["wardensec:hosting", "ecs"]]);
  const manifest = await blobs.save(
    windowCloseBytes({ tags: Object.fromEntries(pairs), epochs: [epoch], requests: [] }),
  );
  const before = await journal.replace(null, {
    run: randomUUID(),
    plan: "a".repeat(64),
    scope: serialEstateDigest(scope),
    role,
    owner,
    epoch,
    initialVersion: encodeInitialVersion("original version"),
    phase: "closing",
    manifest,
    lease: { key: tag, issued: start - 10_000, until: start + 1_200_000, firstAttach: null, parkUntil: null },
    claims: [],
    pending: null,
    sample: null,
    frozen: null,
    final: null,
  });
  const port = () => ({
    journal: closeWindowJournal(store, bucket, () => state.elapsed),
    blobs: closeWindowBlobs(store, bucket),
    scope,
    approval: () =>
      Promise.resolve({
        kind: "expiring-session" as const,
        id: "approval-address",
        roleArn,
        roleId: state.approvalRoleId,
        issued: start - 10_000,
        expires: state.expires,
        approvalExpires: state.expires,
        iamHost: "iam.amazonaws.com",
      }),
    inventory: () => {
      state.inventoryReads += 1;
      if (state.failInventory) return Promise.reject(new Error("the second IAM page did not read"));
      return Promise.resolve({
        roleArn,
        roleId: state.roleId,
        tags: Object.fromEntries(tags),
        fuse: "fuse-version-and-document",
        nonFuseGrants: [],
        inlinePolicies: [],
      });
    },
    async untag(request: readonly string[]) {
      const guard = iamReservation.getStore();
      const amzDate = new Date(state.server).toISOString().replace(/[:-]|\.\d{3}/g, "");
      const body = untagRoleBytes(roleName, request).toString() + (state.alterBody ? "&Extra=1" : "");
      if (state.recreateOnSign) state.roleId = state.approvalRoleId = recreatedRoleId;
      if (!state.skipHook)
        await guard?.signed?.(amzDate, { method: "POST", hostname: "iam.amazonaws.com", path: "/", body });
      state.sends += 1;
      for (const key of request) if (!state.omitKey || key !== tag) tags.delete(key);
      if (state.recreateAfterSend) state.roleId = recreatedRoleId;
    },
  });
  const seal = () => sealSample1(port(), before, owner, async (retained) => windowCloseBytes(retained.epochs));
  const claim = async (sealed: CloseHead) => {
    const id = randomUUID();
    const inspected = await sample1Inspector(port(), id).inspectSample1ForClaim(sealed);
    return finalizingClaims(port()).claimFinalizing(inspected, id, randomUUID());
  };
  return { state, table, store, journal, blobs, tags, port, seal, claim, before };
}

describe("protocol-3 deploy window close", () => {
  it("rejects a sealed receipt with a different RoleId despite consistent content addresses", async () => {
    const f = await fixture();
    const sealed = await f.seal();
    const s = sealed.state.sample;
    if (!s || "kind" in s) throw new Error("expected a Sample-1 receipt");
    const [, goodSource, name, owned] = readWindowCloseEvidence(
      closeManifest,
      JSON.parse((await f.blobs.get(s.manifest)).toString()),
    );
    const receipt = readWindowCloseEvidence(firstReceipt, JSON.parse((await f.blobs.get(s.firstRead)).toString()));
    const read: unknown = JSON.parse((await f.blobs.get(goodSource[15])).toString());
    if (!Array.isArray(read)) throw new Error("expected a Sample-1 inventory");
    // Keep the admitted journal, live role and approval intact. Make the sealed evidence internally consistent.
    read[5] = recreatedRoleId;
    const source = [...goodSource];
    source[8] = recreatedRoleId;
    source[15] = await f.blobs.save(windowCloseBytes(read));
    const values = windowCloseDigest(windowCloseBytes(["owned-map-v3", source, owned]));
    const manifest = await f.blobs.save(windowCloseBytes(["manifest-v3", source, name, owned]));
    const firstRead = await f.blobs.save(
      windowCloseBytes(["sample1-v3", s.id, source, manifest, values, s.keys, receipt[6]]),
    );
    const forged = closeJournalBytes({
      ...sealed.state,
      revision: randomUUID(),
      manifest,
      sample: { ...s, manifest, firstRead, values },
    });
    expect((await f.store.putObjectIfMatch(bucket, "deploy-window.json", forged, sealed.etag)).ok).toBe(true);
    const head = await f.journal.read();
    if (!head) throw new Error("expected the forged journal head");
    f.state.server += WINDOW_CLOSE_GAP_MS + 2000;
    await expect(f.claim(head)).rejects.toThrow(
      "sealed deployment manifest, request or original journal binding changed",
    );
    expect(f.state.inventoryReads).toBe(1);
    expect(f.state.sends).toBe(0);
  });

  it("binds the Lambda deadline, issue observation and actual credential pair to each invocation", async () => {
    const f = await fixture();
    const token = "fixture first token";
    let currentToken = token;
    let remaining = 300_000;
    const credentials = () => ({ accessKeyId: "ASIAFIXTUREEXAMPLE", sessionToken: currentToken });
    const context = { getRemainingTimeInMillis: () => remaining };
    const first = lambdaCloseAuthority({ journal: f.journal, invocationStart: f.before, credentials, context });
    const second = lambdaCloseAuthority({ journal: f.journal, invocationStart: f.before, credentials, context });
    expect(first.execution).not.toBe(second.execution);
    expect(await first.verify(f.before, start + 500_000)).toEqual({
      kind: "lambda-managed",
      issued: start,
      expires: start - 1000 + remaining,
      credentialDigest: closeCredentialDigest(credentials().accessKeyId, token),
    });
    expect((await first.verify(f.before, start + 200_000)).expires).toBe(start + 200_000);
    for (const invalid of [60_000, 900_001, Number.NaN, Infinity]) {
      remaining = invalid;
      await expect(first.verify(f.before, start + 500_000)).rejects.toThrow("invocation deadline");
    }
    remaining = 300_000;
    currentToken = "fixture rotated token";
    await expect(first.verify(f.before, start + 500_000)).rejects.toThrow("credentials or invocation deadline changed");
    expect(() =>
      lambdaCloseAuthority({
        journal: f.journal,
        invocationStart: f.before,
        credentials,
        context,
        startCredentialDigest: closeCredentialDigest("ASIAFIXTUREEXAMPLE", "an earlier pair"),
      }),
    ).toThrow("changed during its first journal read");
    expect(lambdaRemainingTime({ getRemainingTimeInMillis: () => "120000" })).toBeNaN();
    const missing = lambdaCloseAuthority({ journal: f.journal, invocationStart: f.before, credentials, context: {} });
    await expect(missing.verify(f.before, start + 500_000)).rejects.toThrow("invocation deadline");
  });

  it("preserves canonical seven-family key order, rejects proof tags and makes exact Query bytes", () => {
    const packed = packOwnedKeys(keys);
    expect(packed).toHaveLength(12 * 7);
    expect(unpackOwnedKeys(packed)).toEqual(keys);
    for (const invalid of [[...keys].reverse(), [tag, tag], [`wardensec:window:proof:0000000000000000`]]) {
      expect(() => packOwnedKeys(invalid)).toThrow("invalid or unordered owned keys");
    }
    expect(() => unpackOwnedKeys(`${packed}=`)).toThrow();
    expect(() => unpackOwnedKeys(Buffer.from([7, 0, 0, 0, 0, 0, 0, 0, 0]).toString("base64url"))).toThrow();
    expect(untagRoleBytes(roleName, [tag]).toString()).toBe(
      "Action=UntagRole&Version=2010-05-08&RoleName=Wardensec-DeployV2&TagKeys.member.1=wardensec%3Awindow%3Aadmin%3A0000000000000000",
    );
  });

  it("requires 61 authenticated seconds before the second pages and closes from a fresh execution", async () => {
    const f = await fixture();
    const sealed = await f.seal();
    f.state.server += WINDOW_CLOSE_GAP_MS + 1000;
    await expect(f.claim(sealed)).rejects.toThrow();
    expect(f.state.inventoryReads).toBe(1);
    f.state.server += 1000;
    const finalizer = await f.claim(sealed);
    expect(Object.keys(finalizer)).toEqual(["complete"]);
    expect((await finalizer.complete()).outcome).toBe("released");
    expect(f.tags).toEqual(new Map([["wardensec:hosting", "ecs"]]));
    expect((await f.journal.read())?.state).toMatchObject({ phase: "released", pending: null, lease: null });
  });

  it("accounts for RTT in the gap and refuses a stale server-clock observation", async () => {
    const f = await fixture();
    f.state.delay = 900;
    const sealed = await f.seal();
    f.state.server += WINDOW_CLOSE_GAP_MS + 2000;
    await expect(f.claim(sealed)).rejects.toThrow();
    f.state.delay = 5001;
    await expect(f.claim(sealed)).rejects.toThrow("server time is stale");
    expect(f.state.inventoryReads).toBe(1);
  });

  it("rejects the old epoch and a competing stale claim and accepts only the exact lost CAS", async () => {
    const f = await fixture();
    const sealed = await f.seal();
    f.state.server += WINDOW_CLOSE_GAP_MS + 2000;
    const a = randomUUID();
    const b = randomUUID();
    const first = await sample1Inspector(f.port(), a).inspectSample1ForClaim(sealed);
    const stale = await sample1Inspector(f.port(), b).inspectSample1ForClaim(sealed);
    const closer = finalizingClaims(f.port());
    if (!sealed.state.epoch) throw new Error("the sealed opener epoch is missing");
    await expect(closer.claimFinalizing(first, a, sealed.state.epoch)).rejects.toThrow("finalizing fence");
    f.state.loseReply = true;
    // The second-read object already exists after deterministic preparation by another contender at this time.
    const observed = await f.port().inventory();
    f.state.loseReply = false;
    await f.blobs.save(
      windowCloseBytes([
        "read2-v3",
        f.state.server - 1000,
        sealed.version,
        sealed.etag,
        observed.roleArn,
        observed.roleId,
        observed.fuse,
        pairs,
      ]),
    );
    f.state.loseReply = true;
    const handle = await closer.claimFinalizing(first, a, randomUUID());
    await expect(closer.claimFinalizing(stale, b, randomUUID())).rejects.toThrow("Another execution");
    expect(f.state.sends).toBe(0);
    await handle.complete();
    expect(f.state.sends).toBe(1);
  });

  it("requires exact request bytes at the signing hook and leaves a durable submitting record without final absence", async () => {
    const f = await fixture();
    const sealed = await f.seal();
    f.state.server += WINDOW_CLOSE_GAP_MS + 2000;
    const finalizer = await f.claim(sealed);
    f.state.alterBody = true;
    await expect(finalizer.complete()).rejects.toThrow("signed IAM request does not match");
    expect(f.state.sends).toBe(0);
    expect((await f.journal.read())?.state).toMatchObject({ phase: "finalizing", pending: null });
    f.state.alterBody = false;
    f.state.omitKey = true;
    await expect(finalizer.complete()).rejects.toThrow("complete inventory differs");
    expect((await f.journal.read())?.state).toMatchObject({
      phase: "finalizing",
      pending: { state: "submitting", attempts: 1 },
    });
    await expect(finalizer.complete()).rejects.toThrow();
    expect(f.state.sends).toBe(1);
  });

  it.each(["before seal", "between samples", "at signing", "at final readback"] as const)(
    "holds when the same ARN has a recreated RoleId %s",
    async (boundary) => {
      const f = await fixture();
      const close = async () => {
        if (boundary === "before seal") f.state.roleId = recreatedRoleId;
        const sealed = await f.seal();
        f.state.server += WINDOW_CLOSE_GAP_MS + 2000;
        if (boundary === "between samples") f.state.roleId = f.state.approvalRoleId = recreatedRoleId;
        const finalizer = await f.claim(sealed);
        if (boundary === "before seal" || boundary === "between samples") return;
        f.state.recreateOnSign = boundary === "at signing";
        f.state.recreateAfterSend = boundary === "at final readback";
        await finalizer.complete();
      };
      await expect(close()).rejects.toThrow(/complete inventory differs|approval, role, lease/);
      expect(f.state.sends).toBe(boundary === "at final readback" ? 1 : 0);
      expect((await f.journal.read())?.state.phase).not.toBe("released");
    },
  );

  it.each(["manifest", "firstRead", "request"] as const)(
    "holds restart if the durable %s is unreadable",
    async (kind) => {
      const f = await fixture();
      const sealed = await f.seal();
      f.state.server += WINDOW_CLOSE_GAP_MS + 2000;
      const sample = sealed.state.sample;
      if (!sample || "kind" in sample) throw new Error("fixture did not seal");
      const firstReceipt = JSON.parse((await f.blobs.get(sample.firstRead)).toString());
      f.table.delete(`gate/window-receipts/${kind === "request" ? firstReceipt[6] : sample[kind]}`);
      await expect(f.claim(sealed)).rejects.toThrow("immutable deployment window evidence");
      expect(f.state.sends).toBe(0);
      expect(f.state.inventoryReads).toBe(1);
    },
  );

  it("keeps the read-only recovery close distinct from ordinary release", async () => {
    const f = await fixture();
    f.tags.clear();
    const fenced = await f.journal.replace(f.before, {
      ...f.before.state,
      phase: "recovery",
      lease: null,
    });
    const displaced = randomUUID();
    const recover = await sealRecoveryClose(
      {
        ...f.port(),
        verify: () =>
          Promise.resolve({
            sourceEpoch: displaced,
            terminal: windowCloseBytes(["both terminal reads"]),
            settledAfter: start - 1000,
            expires: start + 1_500_000,
          }),
      },
      fenced,
      fenced.state.owner,
    );
    f.state.server += WINDOW_CLOSE_GAP_MS + 2000;
    const pages: string[] = [];
    const observer = {
      ...f.port(),
      verify: () => Promise.resolve(),
      page: (receipt: string) => {
        pages.push(receipt);
        return Promise.resolve();
      },
    };
    await expect(observeRecoveryClose(observer, recover, recover.state.owner)).rejects.toThrow("independent recovery");
    const result = await observeRecoveryClose(observer, recover, randomUUID());
    expect(result.outcome).toBe("recoveredClosed");
    expect(pages).toEqual([result.head.state.final]);
    expect(f.state.sends).toBe(0);
  });

  it("checks the real Lambda IAM Query bytes after signing and before transport", async () => {
    const seen: string[] = [];
    const iam = iamClient({
      region: scope.region,
      credentials: () => ({ accessKeyId: "ASIAEXAMPLEKEY123456", secretAccessKey: "fixture-key-not-for-use" }),
      now: () => new Date(start),
      transport: windowIamTransport((wire) => {
        seen.push(wire.body.toString());
        return Promise.resolve({
          status: 200,
          headers: {},
          body: Buffer.from(
            "<UntagRoleResponse><ResponseMetadata><RequestId>fixture</RequestId></ResponseMetadata></UntagRoleResponse>",
          ),
        });
      }),
    });
    const exact = untagRoleBytes(roleName, keys).toString();
    const deny = Object.assign(() => Promise.resolve(), {
      signed(date: unknown, wire?: { body?: unknown }) {
        expect(date).toBe("20260101T000000Z");
        expect(String(wire?.body)).toBe(exact);
        expect(seen).toEqual([]);
        return Promise.reject(new Error("the fence was replaced"));
      },
    });
    await expect(iamReservation.run(deny, () => iam.untagRole(roleName, keys))).rejects.toThrow("fence was replaced");
    expect(seen).toEqual([]);
  });

  it("leaves the reserve in the canonical journal and legacy readers hold on protocol 3", async () => {
    const f = await fixture();
    const sealed = await f.seal();
    expect(
      closeJournalBytes({ ...sealed.state, initialVersion: encodeInitialVersion("x".repeat(1024)) }).byteLength + 768,
    ).toBeLessThanOrEqual(4096);
    expect(() => encodeInitialVersion("x".repeat(1025))).toThrow("version is unreadable");
    await expect(serialWindowJournal(f.store, bucket).read()).rejects.toThrow();
    await expect(windowJournal(f.store, bucket).read()).rejects.toThrow();
  });

  it("hands off a released journal to the Lambda's approved next run on the same physical role", async () => {
    const f = await fixture();
    f.table.delete("deploy-window.json");
    const old = serialWindowJournal(f.store, bucket, () => f.state.elapsed);
    const prior = f.before.state;
    const initial = await old.admit({
      run: prior.run,
      owner: prior.owner,
      plan: prior.plan,
      scope: prior.scope,
      role: serialRoleIntent(scope),
    });
    const bound = await old.replace(initial, { ...initial.state, role, initialVersion: initial.version });
    const promoted = await enterCloseProtocol(f.port(), bound, initial.version, () => Promise.resolve());
    const closing = await f.journal.replace(promoted, {
      ...prior,
      initialVersion: encodeInitialVersion(initial.version),
    });
    const sealed = await sealSample1(f.port(), closing, prior.owner, async (retained) =>
      windowCloseBytes(retained.epochs),
    );
    f.state.server += WINDOW_CLOSE_GAP_MS + 2000;
    await (await f.claim(sealed)).complete();
    const released = await f.journal.read();
    if (!released) throw new Error("released fixture is missing");
    expect(released.state.phase).toBe("released");

    const nextRun = { run: randomUUID(), plan: "b".repeat(64) };
    const world = new WindowWorld();
    const checked: unknown[] = [];
    const adapter = await lambdaCloseWindow({
      scope,
      raw: { ...world.port(), roleGeneration: "2" },
      s3: {
        ...f.store,
        async getObject(bucket, key, options) {
          const value = await f.store.getObject(bucket, key, {
            maxBytes: options?.maxBytes ?? 4096,
            ...(options?.versionId === undefined ? {} : { versionId: options.versionId }),
          });
          if (!value) throw new Error("fixture object is absent");
          return {
            ...value,
            date: new Date(f.state.server),
            storageClass: "STANDARD",
            contentType: null,
            checksumSha256: null,
            objectLockMode: null,
            objectLockRetainUntil: null,
          };
        },
      } as Parameters<typeof lambdaCloseWindow>[0]["s3"],
      iam: {
        getRole: (name) => {
          expect(name).toBe(roleName);
          return Promise.resolve({
            roleName,
            roleId,
            arn: roleArn,
            path: "/",
            createDate: new Date(start),
            assumeRolePolicyDocument: null,
            description: null,
            maxSessionDuration: null,
            permissionsBoundaryArn: null,
            tags: [],
            lastUsedDate: null,
          });
        },
      },
      cfn: {
        describeStacks: (name) => {
          expect(name).toBe("wardensec-base");
          return Promise.resolve({
            next: null,
            items: [
              {
                stackId: `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/wardensec-base/fixture`,
                stackName: "wardensec-base",
                stackStatus: "CREATE_COMPLETE",
                creationTime: new Date(start),
                lastUpdatedTime: null,
                changeSetId: null,
                roleArn: null,
                enableTerminationProtection: false,
                driftStatus: null,
                capabilities: [],
                tags: [],
                parameters: [
                  { key: "InstallId", value: scope.install },
                  { key: "DeployJournalVersion", value: initial.version },
                ],
                outputs: [{ key: "DeployRoleArn", value: roleArn, exportName: null }],
              },
            ],
          });
        },
      },
      credentials: () => ({ accessKeyId: "ASIAFIXTUREEXAMPLE", sessionToken: "fixture token" }),
      context: { getRemainingTimeInMillis: () => 300_000 },
      nextRun,
      verifyApproval: ({ run, plan }) => {
        checked.push({ run, plan });
        return Promise.resolve({ id: "next-approval", expires: f.state.server + 300_000 });
      },
    });
    const writer = await adapter.writer();
    if (!writer.serialWindow) throw new Error("the Lambda adapter has no serial writer");
    await writer.serialWindow.now();
    expect(checked).toContainEqual(nextRun);
    expect((await adapter.journal.read())?.state).toMatchObject({
      ...nextRun,
      role,
      phase: "released",
      final: released.state.final,
    });
    expect((await adapter.journal.read())?.state.owner).not.toBe(released.state.owner);
    expect(world.calls.every((call) => !/^(?:tag|untag|attach|detach)/i.test(call))).toBe(true);
  });

  it("promotes a verified idle admission and preserves its original version under a bounded base-update reservation", async () => {
    const f = await fixture();
    f.table.clear();
    const old = serialWindowJournal(f.store, bucket, () => f.state.elapsed);
    const first = await old.admit({
      run: randomUUID(),
      owner: randomUUID(),
      role,
      plan: "d".repeat(64),
      scope: serialEstateDigest(scope),
    });
    const bound = await old.replace(first, { ...first.state, initialVersion: first.version });
    await enterCloseProtocol(f.port(), bound, first.version, (head) => {
      expect(head.state.role).toBe(role);
      return Promise.resolve();
    });
    const port = f.port();
    const compatible = closeActiveJournal({
      ...port,
      blobs: {
        ...port.blobs,
        get: (key) => {
          f.state.elapsed += 6000;
          return port.blobs.get(key);
        },
      },
    });
    const previous = await compatible.read();
    if (!previous) throw new Error("the promoted journal could not be read");
    const baseUpdate = {
      id: randomUUID(),
      stackId: `arn:aws:cloudformation:us-east-1:${scope.account}:stack/wardensec-base/a`,
      changeSetId: `arn:aws:cloudformation:us-east-1:${scope.account}:changeSet/wd-base-update-a/b`,
      token: "wd-base-update-a",
    };
    const reserved = await compatible.replace(previous, { ...previous.state, baseUpdate });
    expect(compatible.clock(reserved).lower).toBe(f.state.server - 1000);
    expect(reserved.state.initialVersion).toBe(first.version);
    expect(reserved.state.baseUpdate).toEqual(baseUpdate);
    const version = await f.journal.read();
    expect(version?.state.baseUpdate).toMatchObject({
      stackHash: expect.stringMatching(/^[a-f0-9]{64}$/),
      changeSetHash: expect.stringMatching(/^[a-f0-9]{64}$/),
    });
    expect(version?.state.initialVersion).toBe(encodeInitialVersion(first.version));
    expect(JSON.stringify(version?.state)).not.toContain(baseUpdate.stackId);
  });
});

describe("the close's settle: a fresh journal clock, a bounded wait, and a retry of the settle refusal only", () => {
  const GAP = WINDOW_CLOSE_GAP_MS;
  const first = 1_000_000;
  /** A journal whose successive reads give these server-time lower bounds. */
  const clocked = (lowers: number[]) => {
    let read = 0;
    const journal = {
      read: () => Promise.resolve({ read: read++ }),
      clock: (head: { read: number }) => ({ lower: lowers[Math.min(head.read, lowers.length - 1)] ?? 0, upper: 0 }),
    };
    return journal as unknown as Parameters<typeof awaitCloseGap>[0];
  };
  const sleeper = () => {
    const slept: number[] = [];
    return { slept, sleep: (ms: number) => Promise.resolve(void slept.push(ms)) };
  };

  it("waits by requireGap's measure, announces once, and only ever longer", async () => {
    const { slept, sleep } = sleeper();
    const announced: number[] = [];
    await awaitCloseGap(
      clocked([first + 1000, first + GAP - 500, first + GAP]),
      first,
      sleep,
      (u) => void announced.push(u),
    );
    expect(announced).toEqual([first + GAP + 1000]);
    expect(slept).toEqual([GAP + 2000, 3500]);
  });

  it("neither announces nor sleeps once the gap already holds, and stops after three rounds", async () => {
    const done = sleeper();
    const quiet: number[] = [];
    await awaitCloseGap(clocked([first + GAP]), first, done.sleep, (u) => void quiet.push(u));
    expect([quiet, done.slept]).toEqual([[], []]);
    const stuck = sleeper();
    await awaitCloseGap(clocked([first]), first, stuck.sleep, (u) => void quiet.push(u));
    expect(stuck.slept).toHaveLength(3);
    expect(quiet).toHaveLength(1);
  });

  it("retries a WindowSettling after a fresh clock read, at most three attempts", async () => {
    const { slept, sleep } = sleeper();
    let attempts = 0;
    const out = await retrySettling(clocked([first + GAP - 3000]), sleep, () =>
      ++attempts < 2 ? Promise.reject(new WindowSettling(first + GAP + 1000)) : Promise.resolve("closed"),
    );
    expect([out, attempts, slept]).toEqual(["closed", 2, [6000]]);
    let refused = 0;
    await expect(
      retrySettling(clocked([first]), sleep, () => {
        refused += 1;
        return Promise.reject(refused > 5 ? new Error("unbounded") : new WindowSettling(first + GAP + 1000));
      }),
    ).rejects.toBeInstanceOf(WindowSettling);
    expect(refused).toBe(3);
  });

  it.each([
    ["a journal hold", new WindowJournalHold("held")],
    ["a journal conflict", new WindowJournalConflict("changed")],
    ["an unconfirmed write", new WindowUnconfirmed()],
    ["any other failure", new Error("unread")],
  ])("never retries %s", async (_what, error) => {
    const { slept, sleep } = sleeper();
    let attempts = 0;
    await expect(
      retrySettling(clocked([first]), sleep, () => {
        attempts += 1;
        return Promise.reject(error);
      }),
    ).rejects.toBe(error);
    expect([attempts, slept]).toEqual([1, []]);
  });
});
