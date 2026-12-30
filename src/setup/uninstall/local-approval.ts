import { createHash, randomUUID } from "node:crypto";
import { join } from "node:path";
import { z } from "zod";
import { removalStackDigest } from "../../authority/kernel/kinds/removal-stacks.js";
import { parseInventory, savedInventory } from "../../footprint/record.js";
import { isNamespaceInventory, type NamespaceInventory } from "../../footprint/uninstall-namespace.js";
import { kubernetesEvidenceNote, type UninstallPlanInput, uninstallPlan } from "../../footprint/uninstall-plan.js";
import { RETIRING_PARAMETERS } from "../../install/release-parameters.js";
import {
  type RemovalEvidence,
  readRemovalEvidence,
  type StackEvidence,
  validStackEvidence,
} from "../../install/removal-evidence.js";
import { removalRunRef, stackRows } from "../../install/removal-stack-binding.js";
import type { RemovalScope, RemovalTargets } from "../../install/removal-target.js";
import { LockedStorage } from "../../install/stopped-storage-record.js";
import { ValidationSnapshot } from "../../install/validation-records.js";
import { type BatchRecorder, versionProof } from "../../install/version-delete.js";

export { versionProof } from "../../install/version-delete.js";

import { ECS_TASK_FAMILIES } from "../../model/ecs-task-families.js";
import { redactString } from "../../redact/log-text.js";
import { inventoryForV010, sameSteps } from "./approval-inventory.js";
import type { NamesIo } from "./names.js";

export class PreviousApprovalVersion extends Error {
  constructor() {
    super(
      "This machine has a version 1 uninstall approval. It records no signed deadline or stack resource identities, so Warden cannot resume it.",
    );
  }
}

const hash = (value: unknown) => createHash("sha256").update(JSON.stringify(value)).digest("hex");
const Saved = z
  .object({
    v: z.literal(2),
    window_protocol: z.literal(1).optional(),
    freeze_release: z.literal(true).optional(),
    until_ms: z.number().int().positive(),
    binding: z
      .object({
        authority: z.string(),
        digest: z.string().regex(/^[a-f0-9]{64}$/),
        ref: z.string().regex(/^[a-f0-9]{64}$/),
        from: z.number().int().nonnegative(),
      })
      .optional(),
    evidence: z.unknown(),
    scope: z.object({ account: z.string(), install: z.string(), region: z.string(), partition: z.string() }),
    targets: z.record(z.string(), z.string().nullable()),
    run: z.string().regex(/^[0-9A-HJKMNP-TV-Z]{26}$/),
    inventory: z.unknown(),
    defend: z.object({ on: z.boolean(), live_items: z.literal(0) }),
    trail: z
      .object({
        place: z.object({ account: z.string(), region: z.string() }),
        arn: z.string(),
        warden_created: z.boolean(),
        other_trails: z.number().int().nonnegative().nullable(),
      })
      .nullable()
      .optional(),
    identities: z.array(z.tuple([z.string().max(4096), z.string().max(4096).nullable()])).max(50000),
    steps: z.string().regex(/^[a-f0-9]{64}$/),
    fence_attachments: z
      .array(z.string().regex(/^(role|user|group) [A-Za-z0-9_+=,.@-]{1,128}$/))
      .nullable()
      .optional(),
    state_notification: z.boolean().optional(),
    validation: ValidationSnapshot.nullable().optional(),
  })
  .strict();

/** What v0.1.0's strict reader would refuse in the approval itself, kept beside it for the same run. */
const Beside = z.strictObject({
  organization: z.boolean().optional(),
  whole: z.strictObject({ inventory: z.unknown(), steps: Saved.shape.steps }).optional(),
});

const immutable = (io: NamesIo, path: string, text: string) => {
  const old = io.read(path);
  if (old === text) return;
  if (old !== null || !io.writeNew) throw new Error("the previous removal approval differs");
  try {
    io.writeNew(path, text);
  } catch (e) {
    if (io.read(path) !== text) throw e;
  }
};
/** Keep the first zero-concurrency readback for the same removal and immutable provider revision set. */
export function writerFence(io: NamesIo, dir: string, scope: RemovalScope, run: () => string) {
  return (identity: string, revision: string, observed: number, reset: boolean): number => {
    const key = hash([scope, run(), identity]);
    const path = join(dir, scope.install, `uninstall-writer-${key}`);
    const old = io.read(path);
    const revisionKey = hash(revision);
    const match = old?.match(/^([a-f0-9]{64}) (\d{1,16})$/);
    if (!reset && match?.[1] === revisionKey) {
      const prior = Number(match[2]);
      if (Number.isSafeInteger(prior) && prior > 0 && prior <= observed) return prior;
    }
    const tmp = `${path}.${randomUUID()}.tmp`;
    io.write(tmp, `${revisionKey} ${observed}`);
    io.rename(tmp, path);
    return observed;
  };
}
export function endingNoticeReceipt(io: NamesIo, dir: string, scope: RemovalScope, run: string, topic: string) {
  const path = join(dir, scope.install, `uninstall-notice-${hash([scope, run, topic])}`);
  const read = () => {
    const value = io.read(path);
    return value === null ? null : /^accepted [A-Za-z0-9-]+$/.test(value) ? "accepted" : "unknown";
  };
  return {
    reserve(): "reserved" | "accepted" | "unknown" {
      const existing = read();
      if (existing) return existing;
      if (!io.writeNew) throw new Error("The removal notice cannot be recorded");
      try {
        io.writeNew(path, "attempted");
        return "reserved";
      } catch (error) {
        const concurrent = read();
        if (concurrent) return concurrent;
        throw error;
      }
    },
    accepted(messageId: string) {
      if (!/^[A-Za-z0-9-]+$/.test(messageId)) throw new Error("The removal notice receipt is unreadable");
      const temporary = `${path}.${randomUUID()}.tmp`;
      io.write(temporary, `accepted ${messageId}`);
      io.rename(temporary, path);
    },
  };
}
export function recordRemovalStarted(io: NamesIo, dir: string, at: number) {
  const path = join(dir, "removal-started");
  if (io.read(path) !== null) return;
  const date = new Date(at).toISOString();
  try {
    immutable(io, path, date);
  } catch (error) {
    if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(io.read(path) ?? "")) throw error;
  }
}

export const approvalFile = (dir: string, install: string) => join(dir, install, "uninstall-approval");
export function localApproval(io: NamesIo, dir: string, scope: RemovalScope, targets: RemovalTargets) {
  const file = approvalFile(dir, scope.install);
  const besideFile = (run: string) => join(dir, scope.install, `uninstall-${run}-organization`);
  const readable = (value: unknown) => {
    const inventory = parseInventory(value);
    return inventory && kubernetesEvidenceNote(inventory) === null && inventory.install_id === scope.install
      ? inventory
      : null;
  };
  const read = () => {
    const text = io.read(file);
    if (text === null) return null;
    if (text.length > 16 * 1024 * 1024) throw new Error("local approval is too large");
    const row: unknown = JSON.parse(text);
    if (typeof row === "object" && row !== null && "v" in row && row.v === 1) throw new PreviousApprovalVersion();
    const data = Saved.parse(row);
    const inventory = readable(data.inventory);
    if (
      !inventory ||
      (data.binding &&
        (data.binding.from >= data.until_ms ||
          removalStackDigest(stackRows(targets, scope.region)) !== data.binding.digest)) ||
      data.scope.account !== scope.account ||
      data.scope.install !== scope.install ||
      data.scope.region !== scope.region ||
      data.scope.partition !== scope.partition ||
      Object.keys(targets).length !== Object.keys(data.targets).length ||
      Object.entries(targets).some(([name, id]) => data.targets[name] !== id)
    )
      throw new Error("local approval scope changed");
    const kept = io.read(besideFile(data.run));
    if (kept !== null && kept.length > 16 * 1024 * 1024) throw new Error("local approval is too large");
    // Without this file nothing says the install stands alone, so the organization's policies are read at the end. No
    // later run writes it again: what the first one knew of the member accounts is lost with it.
    const beside = kept === null ? null : Beside.parse(JSON.parse(kept));
    const input: UninstallPlanInput = {
      inventory,
      stack_targets: targets,
      defend: data.defend,
      trail: data.trail,
      ...(data.fence_attachments === undefined ? {} : { fence_attachments: data.fence_attachments }),
      ...(data.state_notification === undefined ? {} : { state_notification: data.state_notification }),
      ...(beside?.organization === undefined ? {} : { organization: beside.organization }),
    };
    // The hash was approved: it decides which of the two sequences this removal is, never the release that resumes it.
    let approved = [input, { ...input, earlier_steps: true as const }]
      .map((i) => ({ inventory, plan: uninstallPlan(i), earlierSteps: i.earlier_steps === true }))
      .find((p) => p.plan.refusal === null && hash(p.plan.steps) === data.steps);
    if (beside?.whole) {
      const whole = readable(beside.whole.inventory);
      const plan = whole && uninstallPlan({ ...input, inventory: whole });
      if (!plan || plan.refusal !== null || hash(plan.steps) !== beside.whole.steps)
        throw new Error("the saved plan could not be reproduced");
      // v0.1.0 can have approved this run itself after a first save here was cut short: its own file then stands.
      // Where v0.1.0 cannot number the steps, the approval's hash is of these.
      if (approved ? sameSteps(plan.steps, approved.plan.steps) : beside.whole.steps === data.steps)
        approved = { inventory: whole, plan, earlierSteps: false };
    }
    if (approved === undefined) throw new Error("the saved plan could not be reproduced");
    const evidence = readRemovalEvidence(data.evidence, Object.keys(targets));
    if (!evidence) throw new Error("the removal identities could not be read");
    return {
      ...approved,
      windowProtocol: data.window_protocol,
      freezeRelease: data.freeze_release === true,
      identities: data.identities,
      run: data.run,
      until_ms: data.until_ms,
      evidence,
      binding: data.binding && {
        ...data.binding,
        tokenRef: removalRunRef(data.binding.ref, data.binding.digest, data.binding.from, data.until_ms),
      },
      validation: data.validation,
    };
  };
  return {
    read,
    confirmedAttempt(run: string, update?: { ref: string; id: string }) {
      if (!/^[0-9A-HJKMNP-TV-Z]{26}$/.test(run)) throw new Error("missing removal run");
      const path = join(dir, scope.install, `uninstall-${run}-attempt`);
      const shape = z
        .object({ ref: z.string().regex(/^[0-9a-f]{64}$/), id: z.string().regex(/^[0-9a-f]{32}$/) })
        .strict();
      if (update) {
        const pending = `${path}.${randomUUID()}.tmp`;
        io.write(pending, JSON.stringify(shape.parse(update)));
        io.rename(pending, path);
      }
      return shape.parse(JSON.parse(io.read(path) ?? "null"));
    },
    stateVersion(run: string, version?: string) {
      const path = join(dir, scope.install, `uninstall-${run}-state-version`);
      const prior = io.read(path);
      if (prior === null && version !== undefined) immutable(io, path, version);
      const held = prior ?? version;
      if (held === undefined || held === "null" || !/^[!-~]{1,1024}$/.test(held))
        throw new Error("the original state bucket version is unavailable");
      return held;
    },
    namespace(run: string) {
      const path = join(dir, scope.install, `uninstall-${run}-namespace`);
      const text = io.read(path);
      if (text === null) return undefined;
      const row: unknown = JSON.parse(text);
      if (!isNamespaceInventory(row)) throw new Error("namespace inventory unread");
      return row;
    },
    observe(run: string, row: NamespaceInventory) {
      const path = join(dir, scope.install, `uninstall-${run}-namespace`);
      const tmp = `${path}.${randomUUID()}`;
      io.write(tmp, JSON.stringify(row));
      io.rename(tmp, path);
    },
    save(
      input: UninstallPlanInput,
      run: string,
      identities: ReadonlyMap<string, string | null>,
      until_ms: number,
      evidence: RemovalEvidence,
      now: number,
      validation?: ValidationSnapshot | null,
      binding?: { authority: string; digest: string; ref: string; from: number },
    ) {
      const plan = uninstallPlan(input);
      const previous = read();
      if (previous?.run === run) {
        if (
          previous.until_ms !== until_ms ||
          previous.binding?.digest !== binding?.digest ||
          previous.binding?.ref !== binding?.ref ||
          previous.binding?.from !== binding?.from ||
          hash(previous.plan.steps) !== hash(plan.steps) ||
          previous.evidence.roleId !== evidence.roleId ||
          Object.keys(previous.evidence.stacks).length !== Object.keys(evidence.stacks).length ||
          Object.entries(evidence.stacks).some(
            ([name, stack]) => previous.evidence.stacks[name]?.digest !== stack.digest,
          ) ||
          hash([...previous.identities].sort()) !== hash([...identities].sort())
        )
          throw new Error("the previous removal approval differs");
        return;
      }
      if (previous !== null && now < previous.until_ms) throw new Error("a previous signed removal is still in force");
      const forV010 = inventoryForV010(input.inventory, scope.account);
      const numbered = uninstallPlan({ ...input, inventory: forV010, earlier_steps: true }).steps;
      // Where v0.1.0 would still number the work otherwise, it must refuse this approval, not resume other steps.
      const readableThere = sameSteps(numbered, plan.steps);
      const beside = Beside.parse({
        // An earlier approval may have seen member stacks that its removal has since deleted.
        organization: plan.handoff !== undefined || previous?.plan.handoff !== undefined,
        ...(hash(forV010) !== hash(input.inventory)
          ? { whole: { inventory: savedInventory(input.inventory), steps: hash(plan.steps) } }
          : {}),
      });
      const data = Saved.parse({
        v: 2,
        window_protocol: 1,
        freeze_release: true,
        until_ms,
        binding,
        evidence,
        scope,
        targets,
        run,
        inventory: savedInventory(forV010),
        defend: input.defend,
        trail: input.trail,
        fence_attachments: input.fence_attachments,
        identities: [...identities],
        validation,
        steps: hash(readableThere ? numbered : plan.steps),
        ...(input.state_notification === undefined ? {} : { state_notification: input.state_notification }),
      });
      // First, so an approval never stands without it.
      const pending = `${besideFile(run)}.${randomUUID()}.tmp`;
      immutable(io, pending, JSON.stringify(beside));
      io.rename(pending, besideFile(run));
      if (io.read(file) === null) immutable(io, file, JSON.stringify(data));
      else {
        const tmp = `${file}.${randomUUID()}`;
        immutable(io, tmp, JSON.stringify(data));
        io.rename(tmp, file);
      }
    },
    step(run: string, n: number) {
      const path = join(dir, scope.install, `uninstall-${run}-step-${n}`);
      return {
        result() {
          const old = io.read(path);
          if (old !== null && old !== "removed" && old !== "absent")
            throw new Error("the local step receipt is invalid");
          return old;
        },
        record(out: "removed" | "absent") {
          immutable(io, path, out);
        },
      };
    },
  };
}

const LeftStackName = z.string().regex(/^[A-Za-z][A-Za-z0-9-]{0,127}$/);
const LeftStackId = z
  .string()
  .regex(/^arn:aws[a-z-]*:cloudformation:[a-z0-9-]+:[0-9]{12}:stack\/[A-Za-z0-9-]+\/[0-9a-f-]+$/);
const LeftInPlace = z.discriminatedUnion("category", [
  z.strictObject({
    category: z.literal("stack"),
    stack: LeftStackName,
    id: LeftStackId,
    reason: z
      .string()
      .regex(/^[ -~]{1,1024}$/)
      .optional(),
  }),
  z.strictObject({
    category: z.literal("resource"),
    reason: z.literal("not-listed").optional(),
    stack: LeftStackName,
    stackId: LeftStackId.optional(),
    logical: z.union([z.string().regex(/^[A-Za-z][A-Za-z0-9]{0,254}$/), z.literal("(logical ID withheld)")]),
    kind: z.union([z.string().regex(/^(?:[A-Za-z0-9]{1,80}::){2}[A-Za-z0-9]{1,80}$/), z.literal("type withheld")]),
    id: z.union([z.string().regex(/^[A-Za-z0-9/][A-Za-z0-9._:/@+=|_-]{0,252}$/), z.literal("(physical ID withheld)")]),
  }),
]);
export type LeftInPlace = z.infer<typeof LeftInPlace>;

const Stopped = z
  .object({
    binding: z.string(),
    window_protocol: z.literal(1).optional(),
    freeze_release: z.literal(true).optional(),
    stacks: z.unknown(),
    identities: Saved.shape.identities,
    validation: Saved.shape.validation,
    versions: z.array(z.string().length(64)).max(50000),
    locked: LockedStorage.optional(),
    kubeWriters: z.array(z.string().max(320)).max(256).optional(),
    names: z.array(z.string().length(64)).max(50000),
    resources: z.array(z.string().length(64)).max(50000),
    leftInPlace: z.array(LeftInPlace).max(50000).optional(),
  })
  .strict();
export const nameProof = (row: Pick<import("./names.js").NameRow, "verb" | "kind" | "name" | "source">) =>
  hash(
    row.source
      ? [row.verb, row.kind, row.name, row.source.stackId, row.source.logical]
      : [row.verb, row.kind, row.name],
  );
export const resourceProof = (r: { stack: string; logical: string; kind: string; name: string }) =>
  hash([r.stack, r.logical, r.kind, r.name]);
export const stoppedApprovalFile = (dir: string, install: string) => join(dir, install, "uninstall-stopped-approval");
export function stoppedApproval(io: NamesIo, dir: string, scope: RemovalScope, targets: RemovalTargets) {
  const file = stoppedApprovalFile(dir, scope.install);
  const binding = hash([
    scope.partition,
    scope.account,
    scope.region,
    scope.install,
    targets["wardensec-release"] ? RETIRING_PARAMETERS : null,
    Object.entries(targets).sort(([a], [b]) => a.localeCompare(b)),
  ]);
  const kubeReceipt = (id: string) => ({
    path: `${file}-kube-${hash([binding, id])}`,
    text: JSON.stringify([binding, id]),
  });
  const lateDir = `${file}-left`;
  const lateShape = z.strictObject({ binding: z.literal(binding), row: LeftInPlace });
  const latePath = (key: string) => join(lateDir, key, "record");
  return {
    lateLeft() {
      return io
        .dirs(lateDir)
        .filter((key) => /^[0-9a-f]{64}$/.test(key))
        .flatMap((key) => {
          const raw = io.read(latePath(key));
          if (raw === null) return [];
          const stored = lateShape.parse(JSON.parse(raw));
          if (hash(stored.row) !== key) throw new Error("the left-in-place record changed");
          return [stored.row];
        });
    },
    appendLeft(rows: readonly LeftInPlace[]) {
      for (const row of rows) {
        const record = lateShape.parse({ binding, row });
        const key = hash(record.row);
        io.mkdir(join(lateDir, key));
        immutable(io, latePath(key), JSON.stringify(record));
      }
    },
    // Each additional UID gets an immutable receipt in the same stack scope. A retry consults only
    // the live identities, so concurrent approvals cannot overwrite one another or restore an absent target.
    approvedKubeObject(id: string) {
      const receipt = kubeReceipt(id);
      const saved = io.read(receipt.path);
      if (saved !== null && saved !== receipt.text) throw new Error("Invalid additional Kubernetes object approval.");
      return saved === receipt.text;
    },
    extendKubeInventory(additions: readonly string[]) {
      for (const id of additions) {
        const receipt = kubeReceipt(id);
        immutable(io, receipt.path, receipt.text);
      }
    },
    currentProtocol() {
      const raw = io.read(file);
      if (raw === null) return null;
      if (raw.length > 16 * 1024 * 1024) throw new Error("stopped removal journal too large");
      return z.object({ window_protocol: z.literal(1) }).safeParse(JSON.parse(raw)).success;
    },
    read() {
      const raw = io.read(file);
      if (raw === null) return null;
      if (raw.length > 16 * 1024 * 1024) throw new Error("stopped removal journal too large");
      const saved = Stopped.parse(JSON.parse(raw));
      if (saved.binding !== binding) throw new Error("stopped removal journal scope changed");
      const names = Object.keys(targets).filter((name) => targets[name] !== null);
      if (!validStackEvidence(saved.stacks, names) || Object.keys(saved.stacks).length !== names.length)
        throw new Error("the stack membership journal is incomplete");
      const note = saved.freeze_release ? io.read(file + "-freeze") : null;
      const freeze =
        note === null
          ? null
          : z
              .strictObject({
                binding: z.literal(binding),
                version: z.string().min(1),
                versions: z.array(z.string().length(64)).max(50000).optional(),
              })
              .parse(JSON.parse(note));
      const frozenProof = freeze && versionProof({ Key: "deploy-window.json", VersionId: freeze.version });
      if (freeze?.versions && (!frozenProof || !freeze.versions.includes(frozenProof)))
        throw new Error("The release inventory does not include its frozen journal version.");
      const versions =
        freeze?.versions ?? (frozenProof ? [...new Set([...saved.versions, frozenProof])] : saved.versions);
      return { ...saved, stacks: saved.stacks, versions, frozen_version: freeze?.version };
    },
    confirmFreeze(version: string, versions: string[]) {
      immutable(io, file + "-freeze", JSON.stringify({ binding, version, versions: versions.sort() }));
    },
    save(
      identities: Map<string, string | null>,
      versions: string[],
      resources: string[],
      names: string[],
      stacks: Record<string, StackEvidence>,
      validation?: ValidationSnapshot | null,
      locked?: LockedStorage,
      kubeWriters?: string[],
      freezeRelease = false,
      leftInPlace: readonly LeftInPlace[] = [],
    ) {
      io.mkdir(join(dir, scope.install));
      immutable(
        io,
        file,
        JSON.stringify(
          Stopped.parse({
            binding,
            window_protocol: 1,
            freeze_release: freezeRelease || undefined,
            identities: [...identities],
            versions,
            resources,
            names,
            stacks,
            validation,
            locked,
            kubeWriters,
            leftInPlace: leftInPlace.length === 0 ? undefined : leftInPlace,
          }),
        ),
      );
    },
  };
}

/** The request is durable before AWS receives the batch. Without the matching reply every item is unresolved. */
export function batchRecorder(io: NamesIo, dir: string): BatchRecorder {
  const receipt = (install: string, arn: string) => join(dir, install, "uninstall-batches", `revision-${hash(arn)}`);
  const revisionAccepted = (install: string, arn: string) => io.read(receipt(install, arn)) === JSON.stringify(arn);
  const delegation = (install: string, zone: string) =>
    join(dir, install, "uninstall-batches", `delegation-${hash(zone)}`);
  const putIn = (path: string, file: string, record: unknown) => {
    try {
      if (!io.writeNew) throw new Error();
      io.mkdir(path);
      io.writeNew(file, JSON.stringify(record));
    } catch {
      const error = new Error("The local batch report could not be saved.");
      error.name = "LocalBatchReportUnwritten";
      throw error;
    }
  };
  const record: BatchRecorder = (install, target, items) => {
    const path = join(dir, install, "uninstall-batches");
    const base = join(path, randomUUID());
    const safe = (s: string) =>
      redactString(s.slice(0, 2048))
        .replace(/[^ -~]/g, "?")
        .slice(0, 240);
    if (!/^[a-z2-7]{8}$/.test(install)) throw new Error("invalid install");
    const put = (file: string, record: unknown) => putIn(path, file, record);
    put(`${base}.request`, {
      target: safe(target),
      items: items.map((item) => ({ id: hash(item), label: safe(item) })),
    });
    return (outcomes) => {
      put(`${base}.reply`, outcomes);
      for (const [index, arn] of items.entries()) {
        if (
          outcomes[index] !== "removal accepted" ||
          !Object.values(ECS_TASK_FAMILIES).includes(target) ||
          !arn.startsWith("arn:aws:ecs:") ||
          arn.split("/").at(-1)?.split(":")[0] !== target ||
          revisionAccepted(install, arn)
        )
          continue;
        try {
          put(receipt(install, arn), arn);
        } catch (e) {
          if (!revisionAccepted(install, arn)) throw e;
        }
      }
    };
  };
  record.revisionAccepted = revisionAccepted;
  const delegationRecord = (install: string, zone: string) => {
    try {
      const v = JSON.parse(io.read(delegation(install, zone)) ?? "null") as Record<string, unknown> | null;
      if (v?.zone !== zone || typeof v.ttl !== "number" || !Number.isSafeInteger(v.ttl) || v.ttl < 0) return null;
      const at = typeof v.at === "number" && Number.isSafeInteger(v.at) && v.at > 0 ? v.at : null;
      return { at, ttl: v.ttl };
    } catch {
      return null;
    }
  };
  const setDelegation = (install: string, zone: string, at: number | null, ttl: number) => {
    if (!/^[a-z2-7]{8}$/.test(install)) throw new Error("invalid install");
    const parent = join(dir, install, "uninstall-batches");
    const file = delegation(install, zone);
    const value = { zone, at, ttl };
    if (io.read(file) === null) {
      putIn(parent, file, value);
      return;
    }
    const tmp = `${file}.${randomUUID()}.tmp`;
    io.write(tmp, JSON.stringify(value));
    io.rename(tmp, file);
  };
  record.delegationWithdrawnAt = (install, zone) => {
    const saved = delegationRecord(install, zone);
    return saved?.at == null ? null : { at: saved.at, ttl: saved.ttl };
  };
  record.delegationTtl = (install, zone) => delegationRecord(install, zone)?.ttl ?? null;
  record.resetDelegationWithdrawal = (install, zone, positiveTtl) => {
    const old = delegationRecord(install, zone);
    const ttl = positiveTtl === undefined ? old?.ttl : Math.max(old?.ttl ?? 0, positiveTtl);
    if (ttl !== undefined && (old?.at !== null || old.ttl !== ttl)) setDelegation(install, zone, null, ttl);
  };
  record.recordDelegationWithdrawn = setDelegation;
  return record;
}

const OWN_FAILURES = new Set([
  "missing journal",
  "the approved stack changed",
  "the retained-resource journal is unavailable",
]);

/** Why a local journal step failed, never echoing file contents: one of Warden's own reasons, a filesystem code, or a fixed phrase. */
export function journalFailure(error: unknown): string {
  if (error instanceof Error && error.constructor === Error && OWN_FAILURES.has(error.message)) return error.message;
  const code = (error as { code?: unknown } | null)?.code;
  if (typeof code === "string" && /^E[A-Z]{2,}$/.test(code)) return `filesystem error ${code}`;
  return "a journal file could not be read or written";
}
