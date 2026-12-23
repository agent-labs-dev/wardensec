import { createHash, randomUUID } from "node:crypto";
import { join } from "node:path";
import { z } from "zod";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { BASE_DEPLOY_STACK, RELEASE_FOUNDATION_STACK, RELEASE_STACK, STACK_NAMES } from "../../install/contract.js";
import {
  reconcileUnconfirmedWindow,
  WindowJournalHold,
  type WindowPort,
  WindowUnconfirmed,
} from "../../install/deploy-window.js";
import { callerWindowPort } from "../../install/deploy-window-caller.js";
import { journalWindowPort } from "../../install/journal-window-port.js";
import { localWindowWrites } from "../../install/local-window-writes.js";
import type { RemovalScope } from "../../install/removal-target.js";
import {
  serialDigest,
  serialEstateDigest,
  serialRoleIntent,
  serialRunId,
} from "../../install/serial-window-authority.js";
import {
  SERIAL_SAMPLE_GAP_MS,
  SerialWindowJournalFound,
  serialJournalIdle,
  WINDOW_JOURNAL_KEY,
  WindowJournalConflict,
} from "../../install/window-journal.js";
import {
  callerCloseWindowJournal,
  callerFuseLock,
  callerSerialWindowJournal,
  callerWindowJournal,
  readSerialWindowEstate,
} from "../../install/window-journal-caller.js";
import { startReleaseFoundationDrain } from "../a02.js";
import { type Described, describeOneStack } from "../stack-reads.js";
import { versionProof } from "./local-approval.js";
import type { NamesIo } from "./names.js";
import { ADMINISTRATOR_REMOVAL_GUIDE } from "./read-report.js";
import {
  emptyApprovedRelease,
  listReleaseVersions,
  type ReleaseExit,
  verifyReleaseBucketEmpty,
} from "./release-exit.js";

export const EARLIER_PREVIEW =
  "This install was created by an earlier preview release. Use that release's removal command or the administrator teardown.";
export const JOURNAL_DELETED = `The deployment journal was deleted while its earlier versions remain, so this removal cannot prove which writers have stopped. Do not resume warden uninstall: remove this install with the administrator removal. ${ADMINISTRATOR_REMOVAL_GUIDE}`;
const intentSchema = z.strictObject({
  nonce: z.string().uuid(),
  stack: z.string(),
  versions: z.array(z.string().length(64)).max(50000),
});
const intentFile = (dir: string, scope: RemovalScope, run: string) =>
  join(dir, scope.install, `uninstall-window-freeze-${run}`);

const serialRemovalProof = z.strictObject({
  base: z.string().startsWith("arn:"),
  // The approved release store's stack ARN, or its name when A02 stopped before making it and a read proved it absent.
  release: z.union([z.string().startsWith("arn:"), z.literal(RELEASE_STACK)]),
  role: z.string().regex(/^[0-9a-f]{64}$/),
  version: z.string().min(1),
});
const serialProofFile = (dir: string, scope: RemovalScope, run: string) => `${intentFile(dir, scope, run)}-serial`;
const WINDOW_EVIDENCE_KEY = /^gate\/window-receipts\/([a-f0-9]{64})$/;

export async function freezeRemovalWindow(
  aws: AwsCaller,
  scope: RemovalScope,
  stack: string,
  local: { dir: string; files: NamesIo },
  inspected: ReleaseExit,
  run = "stopped",
  /**
   * A stopped protocol-3 removal also admits the window's content-addressed evidence that its fenced recovery of
   * setup's held window wrote after an earlier run recorded this freeze intent: only an object at a window-receipt
   * address, in one version, whose bytes the closer's own reader verifies hash to it. The freeze inventory names it.
   */
  evidence = false,
) {
  if (run !== "stopped" && !/^[0-9A-HJKMNP-TV-Z]{26}$/.test(run)) throw new Error("Invalid removal run.");
  const file = intentFile(local.dir, scope, run);
  local.files.mkdir(join(local.dir, scope.install));
  const stored = local.files.read(file);
  const intent =
    stored === null
      ? { nonce: randomUUID(), stack, versions: inspected.versions.map(versionProof) }
      : intentSchema.parse(JSON.parse(stored));
  if (intent.stack !== stack) throw new Error("The original release stack changed after the freeze intent.");
  if (stored === null) {
    if (!local.files.writeNew) throw new Error("The freeze intent could not be persisted.");
    local.files.writeNew(file, JSON.stringify(intent));
  }
  const journal = callerWindowJournal(aws, scope.account, scope.install, scope.region);
  const allowed = new Set(intent.versions);
  const inventoryDigest = (proofs: string[]) =>
    createHash("sha256").update(JSON.stringify(proofs.sort())).digest("hex");
  const changed = () =>
    new Error("The release version inventory changed during the freeze. No deletion was authorized.");
  const receipts = callerCloseWindowJournal(aws, scope.account, scope.install, scope.region).blobs;
  const list = async () => {
    const listing = await listReleaseVersions(aws, scope, inspected.bucket);
    for (const v of listing.versions) {
      if (v.Key === WINDOW_JOURNAL_KEY || allowed.has(versionProof(v))) continue;
      const digest = evidence ? WINDOW_EVIDENCE_KEY.exec(v.Key)?.[1] : undefined;
      if (digest === undefined || listing.versions.filter((o) => o.Key === v.Key).length !== 1) throw changed();
      await receipts.get(digest).catch(() => {
        throw changed();
      });
    }
    return listing;
  };
  const frozenInventory = (approved: ReleaseExit, version: string, digest?: string) => {
    const prior = approved.versions.filter((v) => v.Key !== WINDOW_JOURNAL_KEY || v.VersionId !== version);
    if (
      prior.length + 1 !== approved.versions.length ||
      (digest ? inventoryDigest(prior.map(versionProof)) !== digest : prior.some((v) => !allowed.has(versionProof(v))))
    )
      throw new Error("The frozen inventory could not be verified. No deletion was authorized.");
    return { version, approved };
  };
  try {
    let orphanedHistory = false;
    for (let attempt = 0; attempt < 3; attempt++) {
      const base = await journal.read().catch(async (error: unknown) => {
        if (!(error instanceof SerialWindowJournalFound)) throw error;
        const estate = await readSerialWindowEstate(aws, scope);
        if (!estate) throw error;
        const serial = estate.journal;
        const head = await serial.read();
        if (!head) throw new WindowJournalHold("The serial removal could not verify its deployment journal.");
        await estate.verify(head);
        const listing = await list();
        if (!listing.versions.some(({ Key, VersionId }) => Key === WINDOW_JOURNAL_KEY && VersionId === head.version))
          throw new WindowJournalHold("The serial journal head is missing from the release version inventory.");
        if (
          head.state.frozen?.id !== intent.nonce &&
          (head.state.frozen || head.state.baseUpdate || !serialJournalIdle(head.state))
        )
          throw new WindowJournalHold("The serial deploy role still holds a window, a base update or another removal.");
        const frozen = head.state.frozen
          ? head
          : await serial.replace(head, {
              ...head.state,
              phase: "frozen",
              final: null,
              sample: null,
              frozen: { id: intent.nonce, inventory: inventoryDigest(listing.versions.map(versionProof)) },
            });
        await estate.verify(frozen);
        const verified = frozenInventory(await list(), frozen.version, frozen.state.frozen?.inventory);
        const proof = {
          base: estate.base.id,
          release: stack,
          role: frozen.state.role,
          version: frozen.version,
        };
        const path = serialProofFile(local.dir, scope, run);
        const prior = local.files.read(path);
        if (prior === null) {
          if (!local.files.writeNew) throw new WindowJournalHold("The serial removal receipt could not be saved.");
          local.files.writeNew(path, JSON.stringify(proof));
        } else if (JSON.stringify(serialRemovalProof.parse(JSON.parse(prior))) !== JSON.stringify(proof)) {
          throw new WindowJournalHold("The serial removal receipt does not match this freeze.");
        }
        return verified;
      });
      if (base && "approved" in base) return base;
      const listing = await list();
      if (base?.state.frozen) {
        if (base.state.frozen !== intent.nonce) throw new Error("Another removal froze the deployment journal.");
        return frozenInventory(listing, base.version, base.state.freezeInventory);
      }
      const history = listing.versions.filter((v) => v.Key === WINDOW_JOURNAL_KEY);
      orphanedHistory = !base && history.length > 0;
      if (base ? !history.some((v) => v.VersionId === base.version) : orphanedHistory) continue;
      try {
        const digest = inventoryDigest(listing.versions.map(versionProof));
        const version = await journal.freeze(intent.nonce, base, digest);
        return frozenInventory(await list(), version, digest);
      } catch (error) {
        if (!(error instanceof WindowJournalConflict)) throw error;
      }
    }
    // Earlier journal versions with no current one: no resume can prove who may still write, so none is offered.
    if (orphanedHistory) throw new Error(JOURNAL_DELETED);
    throw new Error("The deployment journal kept changing during removal. Resume warden uninstall.");
  } catch (error) {
    if (error instanceof WindowUnconfirmed) {
      const port = callerWindowPort({
        aws,
        account: scope.account,
        partition: scope.partition,
        recordWrite: localWindowWrites(local.dir, scope.account, scope.partition, local.files),
      });
      await reconcileUnconfirmedWindow(port, (arns) => {
        if (!local.files.writeNew) throw new Error("The orphan cleanup receipt could not be persisted.");
        local.files.writeNew(
          join(local.dir, scope.install, `uninstall-window-cleanup-${randomUUID()}`),
          JSON.stringify({ stack, arns }),
        );
        return Promise.resolve();
      });
    }
    throw error;
  }
}

const supplemental = z.strictObject({
  stack: z.string(),
  version: z.string().min(1),
  versions: z.array(z.string().length(64)).max(50000),
});

/** The signed stack phase runs before the administrator captures version approval for the release drain. */
export async function signedReleaseVersions(
  aws: AwsCaller,
  scope: RemovalScope,
  stack: string | null | undefined,
  run: string,
  local: { dir: string; files: NamesIo },
  bucket: string,
): Promise<readonly string[]> {
  if (!stack || !/^[0-9A-HJKMNP-TV-Z]{26}$/.test(run))
    throw new Error("The signed removal scope could not be verified.");
  const path = join(local.dir, scope.install, `uninstall-release-versions-${run}`);
  const saved = local.files.read(path);
  if (saved !== null) {
    const prior = supplemental.parse(JSON.parse(saved));
    if (prior.stack !== stack) throw new Error("The release version approval belongs to a different stack.");
    return prior.versions;
  }
  const listing = await listReleaseVersions(aws, scope, bucket);
  const frozen = await freezeRemovalWindow(aws, scope, stack, local, listing, run);
  const receipt = supplemental.parse({
    stack,
    version: frozen.version,
    versions: frozen.approved.versions.map(versionProof),
  });
  if (!local.files.writeNew) throw new Error("The version approval could not be persisted.");
  local.files.writeNew(path, JSON.stringify(receipt));
  return receipt.versions;
}

export function hasWindowProtocol(raw: string): boolean {
  if (raw.length > 16 * 1024 * 1024) throw new Error("The stored uninstall approval is too large.");
  try {
    return z.object({ window_protocol: z.literal(1) }).safeParse(JSON.parse(raw)).success;
  } catch {
    return false;
  }
}

export function signedRemovalWindow(
  raw: WindowPort,
  aws: AwsCaller,
  scope: RemovalScope,
  stack: string | null | undefined,
  run: () => string,
  local: { dir: string; files: NamesIo },
  originalProtocol: boolean,
): WindowPort {
  const fencedRaw: WindowPort = {
    ...raw,
    fuse: {
      ...raw.fuse,
      lock: raw.fuse.lock ?? callerFuseLock(aws, scope.account, scope.install, scope.region),
      lockNow: raw.now,
      lockSleep: raw.sleep,
    },
  };
  const journal = journalWindowPort(
    fencedRaw,
    callerWindowJournal(aws, scope.account, scope.install, scope.region),
    true,
  );
  const localOnly = () => {
    if (originalProtocol || !stack) return true;
    const id = run();
    if (!/^[0-9A-HJKMNP-TV-Z]{26}$/.test(id)) throw new Error("The signed deployment window has no removal run.");
    const text = local.files.read(join(local.dir, scope.install, `uninstall-release-versions-${id}`));
    if (text === null) return false;
    const note = supplemental.parse(JSON.parse(text));
    if (
      note.stack !== stack ||
      !note.versions.includes(versionProof({ Key: WINDOW_JOURNAL_KEY, VersionId: note.version }))
    )
      throw new Error("The frozen release version could not be verified against its removal approval.");
    return true;
  };
  const selected = () => (localOnly() ? fencedRaw : journal);
  return {
    ...fencedRaw,
    localOnly,
    tagRole: (tags, prepare) => selected().tagRole(tags, prepare),
    untagRole: (keys, markers) => selected().untagRole(keys, markers),
    attachPolicy: (arn, owner, prepare) => selected().attachPolicy(arn, owner, prepare),
    detachPolicy: (arn, owner) => selected().detachPolicy(arn, owner),
  };
}

export function serialBase(found: ReadonlyMap<string, Described>): boolean {
  return (
    found
      .get(STACK_NAMES.base)
      ?.Parameters?.some(
        ({ ParameterKey, ParameterValue }) => ParameterKey === "DeployJournalVersion" && !!ParameterValue,
      ) ?? false
  );
}

export function serialRemovalOrder(found: ReadonlyMap<string, Described>): ReadonlyMap<string, Described> {
  const policies = found.get(BASE_DEPLOY_STACK);
  const foundation = found.get(RELEASE_FOUNDATION_STACK);
  if ((!policies || !serialBase(found)) && !foundation) return found;
  // The base-deploy stack owns the retained fuse. Its policy can go once the role has been deleted.
  const ordered = new Map(found);
  if (policies && serialBase(found)) {
    ordered.delete(BASE_DEPLOY_STACK);
    ordered.set(BASE_DEPLOY_STACK, policies);
  }
  if (foundation) {
    ordered.delete(RELEASE_FOUNDATION_STACK);
    ordered.set(RELEASE_FOUNDATION_STACK, foundation);
  }
  return ordered;
}

/**
 * The release store is gone, proven by one unambiguous read, or this throws and nothing that depends on it runs. `ref`
 * is the approved store's stack ARN, which CloudFormation still describes DELETE_COMPLETE, or, for a store A02 never
 * made, its name, which only CloudFormation's own "Stack does not exist" proves absent. A paginated or empty page, a
 * description of another stack, any other error, AccessDenied or a timeout is never "gone".
 */
export async function releaseStoreGone(aws: AwsCaller, ref: string, held: string): Promise<void> {
  const byArn = ref.startsWith("arn:");
  let read: Described | null;
  try {
    read = await describeOneStack(aws, ref, true, true);
  } catch (error) {
    const code =
      error instanceof AwsCallError
        ? error.code
        : error instanceof Error && error.name !== "ZodError" && !error.message.includes("\n")
          ? error.message
          : "an ambiguous or partial answer";
    throw new WindowJournalHold(`${RELEASE_STACK} could not be read (${code}), so its removal is not proven. ${held}`);
  }
  if (read === null && !byArn) return;
  if (
    read === null ||
    read.StackName !== RELEASE_STACK ||
    (byArn && read.StackId !== ref) ||
    read.StackStatus !== "DELETE_COMPLETE"
  )
    throw new WindowJournalHold(`${RELEASE_STACK} still stands or did not read back as removed. ${held}`);
}

export function readSerialRemovalProof(local: { dir: string; files: NamesIo }, scope: RemovalScope, run: string) {
  const raw = local.files.read(serialProofFile(local.dir, scope, run));
  if (raw === null) throw new WindowJournalHold("The protocol-3 removal freeze receipt could not be read.");
  return serialRemovalProof.parse(JSON.parse(raw));
}

async function checkUnboundRole(aws: AwsCaller, scope: RemovalScope) {
  if (scope.deployRoleSuffix !== "V2")
    throw new WindowJournalHold("The release foundation does not have a fresh admission.");
  const base = await describeOneStack(aws, STACK_NAMES.base, false, true);
  if (base && base.StackStatus !== "DELETE_COMPLETE")
    throw new WindowJournalHold("The deployment admission still has a base stack or a pending proposal.");
  try {
    await aws.call("iam", "GetRole", { RoleName: "Wardensec-DeployV2" }, z.unknown());
    throw new WindowJournalHold("A physical deploy role still exists for the unbound admission.");
  } catch (error) {
    if (!(error instanceof AwsCallError && error.httpStatus === 404 && /^NoSuchEntity(?:Exception)?$/.test(error.code)))
      throw error;
  }
}

export async function freezeUnboundAdmission(aws: AwsCaller, scope: RemovalScope, id: string, inspected: ReleaseExit) {
  await checkUnboundRole(aws, scope);
  const journal = callerSerialWindowJournal(aws, scope.account, scope.install, scope.region);
  let current = await journal.read();
  if (!current) {
    if (inspected.versions.some(({ Key }) => Key === WINDOW_JOURNAL_KEY))
      throw new WindowJournalHold("An earlier deployment admission version is still present.");
    const plan = serialDigest([id]);
    current = await journal.admit({
      plan,
      run: serialRunId(plan),
      owner: randomUUID(),
      scope: serialEstateDigest(scope),
      role: serialRoleIntent(scope),
    });
  } else if (current.state.phase !== "frozen") {
    throw new WindowJournalHold(
      "The earlier deployment admission needs exact CloudFormation proposal and terminal evidence before its foundation may be removed.",
    );
  }
  if (
    (!serialJournalIdle(current.state) && current.state.phase !== "frozen") ||
    current.state.role !== serialRoleIntent(scope) ||
    current.state.scope !== serialEstateDigest(scope) ||
    current.state.initialVersion !== undefined ||
    current.state.baseUpdate
  )
    throw new WindowJournalHold("The release foundation no longer holds a verified unbound admission.");
  const frozen =
    current.state.phase === "frozen"
      ? current
      : await journal.replace(current, {
          ...current.state,
          phase: "frozen",
          final: null,
          sample: null,
          frozen: { id: randomUUID(), inventory: serialDigest(inspected.versions.map(versionProof).sort()) },
        });
  const listed = await listReleaseVersions(aws, scope, inspected.bucket);
  const allowed = new Set(inspected.versions.map(versionProof));
  if (listed.versions.some((v) => v.Key !== WINDOW_JOURNAL_KEY && !allowed.has(versionProof(v))))
    throw new WindowJournalHold("The unbound foundation acquired objects outside its approved removal.");
  return { version: frozen.version, approved: listed };
}

/** The last approved administrator step changes custody to drain, then removes only approved versions. */
export async function emptySerialFoundation(input: {
  readonly aws: AwsCaller;
  readonly scope: RemovalScope;
  readonly id: string;
  readonly frozenVersion: string;
  readonly approvedVersions: readonly string[];
  readonly window: WindowPort;
  readonly sleep: (ms: number) => Promise<void>;
  readonly beforeWrite: () => void;
}) {
  const { aws, scope, id, window, sleep } = input;
  const bucket = `wardensec-release-${scope.account}-${scope.install}`;
  const unchanged = async () => {
    // The store and the base are proven gone by unambiguous reads; a partial or failed read stops here.
    const [foundation, base] = await Promise.all([
      describeOneStack(aws, RELEASE_FOUNDATION_STACK, false, true),
      describeOneStack(aws, STACK_NAMES.base, true, true),
      releaseStoreGone(aws, RELEASE_STACK, "The release foundation stays."),
    ]);
    if (
      !foundation ||
      foundation.StackId !== id ||
      foundation.RoleARN !== undefined ||
      foundation.Parameters?.find(({ ParameterKey }) => ParameterKey === "InstallId")?.ParameterValue !==
        scope.install ||
      foundation.Outputs?.find(({ OutputKey }) => OutputKey === "ReleaseBucketName")?.OutputValue !== bucket ||
      (base !== null && base.StackStatus !== "DELETE_COMPLETE")
    )
      throw new WindowJournalHold("The original release foundation is not the last approved stack standing.");
    input.beforeWrite();
    return foundation;
  };
  const foundation = await unchanged();
  const stage = (row: Described) =>
    row.Parameters?.find(({ ParameterKey }) => ParameterKey === "ReleaseCustodyStage")?.ParameterValue;
  if (stage(foundation) !== "drain") {
    const unbound = stage(foundation) === "admit";
    const journal = unbound
      ? callerSerialWindowJournal(aws, scope.account, scope.install, scope.region)
      : callerCloseWindowJournal(aws, scope.account, scope.install, scope.region).journal;
    const frozen = await journal.read();
    if (
      !frozen ||
      frozen.version !== input.frozenVersion ||
      frozen.state.scope !== serialEstateDigest(scope) ||
      frozen.state.phase !== "frozen" ||
      frozen.state.pending ||
      frozen.state.lease ||
      frozen.state.baseUpdate
    )
      throw new WindowJournalHold(
        "The approved deployment freeze could not be verified before entering the final drain.",
      );
    if (unbound) {
      if (frozen.state.role !== serialRoleIntent(scope))
        throw new WindowJournalHold("The frozen admission already named a physical role.");
      const settles = frozen.modified + SERIAL_SAMPLE_GAP_MS + 1000;
      await sleep(Math.max(0, settles - journal.clock(frozen).lower));
      if (journal.clock(await journal.current(frozen)).lower < settles)
        throw new WindowJournalHold("The abandoned admission has not settled by the verified server clock.");
      await checkUnboundRole(aws, scope);
    }
    await startReleaseFoundationDrain(
      { aws, region: scope.region, window, sleep, confirm: async () => true },
      foundation,
      async () => {
        await unchanged();
        await journal.current(frozen);
      },
    );
  }
  const verifyDrain = async () => {
    if (stage(await unchanged()) !== "drain")
      throw new WindowJournalHold("The administrator-owned release foundation is no longer sealed against new writes.");
  };
  const live = await listReleaseVersions(aws, scope, bucket);
  const allowed = new Set(input.approvedVersions);
  if (live.versions.some((version) => !allowed.has(versionProof(version))))
    throw new WindowJournalHold("The release foundation acquired versions outside its approved drain.");
  await emptyApprovedRelease(aws, scope, live, verifyDrain);
  await verifyReleaseBucketEmpty(aws, scope, bucket);
}

export function serialFoundationRemoval(input: {
  readonly aws: AwsCaller;
  readonly scope: RemovalScope;
  readonly targets: Readonly<Record<string, string | null>>;
  readonly local: { dir: string; files: NamesIo };
  readonly run: () => string;
  readonly window: WindowPort;
  readonly sleep: (ms: number) => Promise<void>;
  readonly beforeWrite: () => void;
}) {
  const { aws, scope, local } = input;
  const bucket = `wardensec-release-${scope.account}-${scope.install}`;
  const foundation = input.targets[RELEASE_FOUNDATION_STACK];
  const release = input.targets[RELEASE_STACK];
  const base = input.targets[STACK_NAMES.base];
  if (!foundation || !release || !base)
    throw new WindowJournalHold("The approved fresh release foundation and repository stack identities are missing.");
  return {
    async beforeRoleDeletion() {
      input.beforeWrite();
      await releaseStoreGone(
        aws,
        release,
        "The approved release repositories must finish removal before freezing the deployment journal.",
      );
      await releaseStoreGone(
        aws,
        RELEASE_STACK,
        "The approved release repositories must finish removal before freezing the deployment journal.",
      );
      const run = input.run();
      await signedReleaseVersions(aws, scope, release, run, local, bucket);
      const latest = await describeOneStack(aws, base, true, true);
      if (!latest || latest.StackId !== base)
        throw new WindowJournalHold("The approved deploy-role base could not be read.");
      const baseParameters = Object.fromEntries(
        (latest.Parameters ?? []).map(({ ParameterKey, ParameterValue }) => [ParameterKey ?? "", ParameterValue ?? ""]),
      );
      const proof = readSerialRemovalProof(local, scope, run);
      await detachSerialFuseForBaseDeletion({
        aws,
        scope,
        stackId: base,
        baseParameters,
        local,
        run,
        frozenVersion: proof.version,
      });
    },
    async drain() {
      const run = input.run();
      const frozen = readSerialRemovalProof(local, scope, run);
      const approvedVersions = await signedReleaseVersions(aws, scope, release, run, local, bucket);
      await emptySerialFoundation({ ...input, id: foundation, frozenVersion: frozen.version, approvedVersions });
    },
  };
}

/** The stopped and signed role-deleting step alone may remove the retained fuse. */
export async function detachSerialFuseForBaseDeletion(input: {
  aws: AwsCaller;
  scope: RemovalScope;
  stackId: string;
  baseParameters: Readonly<Record<string, string>>;
  local: { dir: string; files: NamesIo };
  run: string;
  frozenVersion: string;
}) {
  const { aws, scope, stackId, baseParameters, local, run, frozenVersion } = input;
  if (!baseParameters.DeployJournalVersion) return;
  const saved = local.files.read(serialProofFile(local.dir, scope, run));
  if (saved === null) throw new WindowJournalHold("The original serial removal freeze receipt is missing.");
  const proof = serialRemovalProof.parse(JSON.parse(saved));
  if (proof.base !== stackId || proof.version !== frozenVersion || baseParameters.InstallId !== scope.install)
    throw new WindowJournalHold("The serial removal freeze does not authorize deletion of this role.");
  const hosting = baseParameters.Hosting;
  if (hosting !== "eks" && hosting !== "ecs")
    throw new WindowJournalHold("The serial deploy role's installation hosting could not be read.");
  const verifyRemoval = () =>
    releaseStoreGone(
      aws,
      proof.release,
      "The original release store must finish removal before the deploy role is deleted.",
    );
  const raw = callerWindowPort({ aws, account: scope.account, partition: scope.partition, roleGeneration: "2" });
  if (!raw.detachFuseForRemoval) throw new WindowJournalHold("The role-deleting removal port is unavailable.");
  await raw.detachFuseForRemoval({ roleDigest: proof.role, install: scope.install, hosting, verifyRemoval });
}
