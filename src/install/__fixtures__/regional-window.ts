import { randomUUID } from "node:crypto";
import { fusePolicyArn, markerRef, openWindow, type WindowPort, windowDeployRoleName } from "../deploy-window.js";
import { serialEstateDigest, serialPhysicalRole, serialRoleArn } from "../serial-window-authority.js";
import { encodeInitialVersion, untagRoleBytes } from "../window-close-wire.js";
import {
  awaitCloseGap,
  closeWindowInventory,
  closeWindowWriter,
  completeSealedClose,
  retrySettling,
} from "../window-close-writer.js";
import {
  dispatchCloudFormation,
  iamReservation,
  serialStackRequest,
  serialStackRequestBytes,
} from "../window-context.js";
import { closeWindowBlobs, closeWindowJournal, type WindowJournalStore, windowJournal } from "../window-journal.js";
import { announceWindowSettling } from "../window-settling.js";
import { WindowWorld } from "./deploy-window.js";

/** A fresh admission with real protocol-3 writer, per-operation request claims and finalizing readbacks. */
export async function regionalWindow(
  world: WindowWorld,
  install: string,
  region: string,
  lifetimeMs = 3_600_000,
  monotonic = () => world.nowMs,
) {
  const scope = { account: world.account, region, install, partition: "aws" };
  const bucket = `wardensec-release-${scope.account}-${install}`;
  const role = { roleArn: serialRoleArn(scope.account, scope.partition), roleId: "AROAEXAMPLEEXAMPLE01" };
  const objects = new Map<string, { body: Buffer; lastModified: Date }[]>();
  const phases = new Set<string>();
  const write = (key: string, bytes: Uint8Array, etag: string | null) => {
    const versions = objects.get(key) ?? [];
    if ((versions.length ? `"${versions.length}"` : null) !== etag) return { ok: false as const };
    versions.push({ body: Buffer.from(bytes), lastModified: new Date(world.nowMs) });
    objects.set(key, versions);
    if (key === "deploy-window.json") phases.add(JSON.parse(Buffer.from(bytes).toString("utf8")).phase);
    return { ok: true as const, versionId: String(versions.length), etag: `"${versions.length}"` };
  };
  const store: WindowJournalStore = {
    getObject(_, key, { versionId }) {
      const versions = objects.get(key) ?? [];
      const version = versionId ?? String(versions.length);
      const found = versions[Number(version) - 1];
      return Promise.resolve(
        found
          ? { ...found, etag: `"${version}"`, versionId: version, date: new Date(world.nowMs).toUTCString() }
          : null,
      );
    },
    putObjectIfAbsent: (_, key, bytes) => Promise.resolve(write(key, bytes, null)),
    putObjectIfMatch: (_, key, bytes, etag) => Promise.resolve(write(key, bytes, etag)),
  };
  const journal = closeWindowJournal(store, bucket, monotonic);
  const execution = randomUUID();
  const start = world.nowMs;
  await journal.replace(null, {
    run: randomUUID(),
    plan: "a".repeat(64),
    scope: serialEstateDigest(scope),
    role: serialPhysicalRole(role.roleArn, role.roleId),
    owner: execution,
    epoch: null,
    initialVersion: encodeInitialVersion("initial-version"),
    phase: "admitted",
    manifest: null,
    lease: null,
    claims: [],
    pending: null,
    sample: null,
    frozen: null,
    final: null,
  });
  world.tags.set("wardensec:hosting", "ecs");
  const base = world.port();
  async function transport(send: () => Promise<void>, keys?: readonly string[]) {
    const guard = iamReservation.getStore();
    if (!guard?.signed) throw new Error("Missing IAM reservation");
    await guard();
    await guard.signed(
      new Date(world.nowMs).toISOString().replace(/[:-]|\.\d{3}/g, ""),
      keys
        ? {
            method: "POST",
            hostname: "iam.amazonaws.com",
            path: "/",
            body: untagRoleBytes("Wardensec-DeployV2", keys).toString(),
          }
        : undefined,
    );
    await send();
  }
  const raw: WindowPort = {
    ...base,
    roleGeneration: "2",
    tagRole: (tags) => transport(() => base.tagRole(tags)),
    untagRole: (keys) => transport(() => base.untagRole(keys), keys),
    attachPolicy: (arn) => transport(() => base.attachPolicy(arn)),
    detachPolicy: (arn) => transport(() => base.detachPolicy(arn)),
  };
  const approval = () =>
    Promise.resolve({
      kind: "expiring-session" as const,
      ...role,
      id: "approved-setup",
      issued: start - 1000,
      expires: start + lifetimeMs,
      approvalExpires: start + lifetimeMs,
      iamHost: "iam.amazonaws.com",
    });
  const port = {
    journal,
    scope,
    blobs: closeWindowBlobs(store, bucket),
    approval,
    inventory: closeWindowInventory(raw, () => Promise.resolve(role)),
  };
  const window: WindowPort = {
    ...raw,
    openingPort: () =>
      closeWindowWriter(port, raw, {
        execution,
        verify: approval,
        async afterSeal(head) {
          if (!head.state.sample) throw new Error("missing first sample");
          await awaitCloseGap(journal, head.state.sample.first, raw.sleep, (until) =>
            announceWindowSettling(raw, until),
          );
          await retrySettling(journal, raw.sleep, () => completeSealedClose(port, raw, head, randomUUID()));
        },
      }),
  };
  return {
    window,
    phases,
    journal,
    close: { ...port, readRole: () => Promise.resolve(role) },
    legacy: windowJournal(store, bucket),
    roleName: windowDeployRoleName(window),
    roleArn: role.roleArn,
    markers: () => world.markers().map((key) => markerRef(key, world.tags.get(key) ?? "")),
    send<T>(region: string, action: string, input: Readonly<Record<string, unknown>>, send: () => Promise<T>) {
      return serialStackRequest.run(serialStackRequestBytes(region, action, input), () =>
        dispatchCloudFormation(send, () => false),
      );
    },
  };
}

/** The opening request was signed, but the lease tags never appeared on the role. */
export async function timedOutOpening() {
  const world = new WindowWorld();
  const serial = await regionalWindow(world, "abcd2345", "us-east-1");
  const fuse = fusePolicyArn(world.policyArns, "ecs");
  world.attached.add(fuse);
  world.failing.set("TagRole", "TimeoutError");
  const opened = await openWindow(serial.window, "admin");
  world.failing.delete("TagRole");
  const head = await serial.journal.read();
  if (opened.ok || head?.state.phase !== "opening" || head.state.pending?.state !== "unknown")
    throw new Error("The opening tag write did not time out.");
  return { ...serial, world, fuse, head };
}
