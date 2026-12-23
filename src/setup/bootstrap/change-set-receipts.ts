import { createHash } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, opendirSync, openSync, readdirSync, readSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import { CloudFormationProposalApprovalMismatch } from "../../install/cfn-reconciliation.js";
import { INSTALL_ID_PATTERN } from "../../model/install-id.js";
import { canonicalJson, type Json } from "../../release/canon.js";
import { REMOVED_INSTALL, removedInstall } from "../cleanup-receipt.js";
import { type NamesIo, nodeNamesIo } from "../names-io.js";
import { raiseSetupRefusal } from "../refusal.js";

// The original CREATE receipt of a bootstrap change set: what AWS answered this install's own approved request, kept in
// the install's journal the moment CloudFormation answers, before any wait. A later session reads it to prove that a
// change set it finds on a review shell is the one this install made, and nothing else.

export interface BootstrapChangeSetReceipt {
  readonly stack: string;
  readonly name: string;
  /** The approved request's commitment (bootstrapCreateToken: the name, the role and every parameter). */
  readonly token: string;
  readonly changeSetId: string;
  readonly stackId: string;
  readonly approvalSha?: string | undefined;
  readonly declined?: true | undefined;
}

type ProposalRequest = Readonly<Record<string, unknown>> & { ClientToken: string; StackName: string };
const SavedProposal = z.strictObject({
  request: z.custom<ProposalRequest>((value) => {
    if (!value || typeof value !== "object" || Array.isArray(value)) return false;
    const request = value as Record<string, unknown>;
    return (
      typeof request.ClientToken === "string" &&
      request.ClientToken.length > 0 &&
      typeof request.StackName === "string" &&
      request.StackName.length > 0
    );
  }),
  started: z.number().finite(),
});
export type SavedBootstrapProposal = z.infer<typeof SavedProposal>;

export function bootstrapProposalIntent(
  scope: Readonly<Record<string, unknown>>,
  stack: string,
  request: Readonly<Record<string, unknown>>,
) {
  const { ClientToken: _token, ...argumentsWithoutToken } = request;
  // A CREATE keeps its name-based lookup across assignment of its ARN. Updates retain the approved ARN.
  const StackName = request.ChangeSetType === "CREATE" ? stack : (request.StackName ?? stack);
  return canonicalJson(JSON.parse(JSON.stringify({ scope, request: { ...argumentsWithoutToken, StackName } })) as Json);
}

const indexedProposal = z.strictObject({
  body: z.string(),
  digest: z.string().regex(/^[a-f0-9]{64}$/),
});
const proposalBody = z.strictObject({ intent: z.string(), saved: SavedProposal });
const baseIntent = z.strictObject({
  scope: z.record(z.string(), z.unknown()),
  request: z.looseObject({ StackName: z.string().min(1) }),
});
const digest = (bytes: string) => createHash("sha256").update(bytes).digest("hex");
const ackBody = z.strictObject({
  intentDigest: z.string().regex(/^[a-f0-9]{64}$/),
  clientToken: z.string().min(1),
  changeSetId: z.string().min(1),
  stackId: z.string().min(1),
});

function checkProposalIntent(intent: string, request: ProposalRequest, expectedStackId?: string) {
  const parsed: unknown = JSON.parse(intent);
  const retired = Array.isArray(parsed) ? z.tuple([z.string(), z.string()]).parse(parsed) : null;
  const base = baseIntent.parse(retired ? JSON.parse(retired[0]) : parsed);
  // The index uses the logical stack name so a CREATE can be located after its shell acquires an ARN.
  // The receipt digest additionally covers the exact wire StackName and token.
  const stack = base.request.StackName;
  const { account, region } = base.scope;
  const expectedArn = `arn:aws:cloudformation:${region}:${account}:stack/${stack}/`;
  if (
    (expectedStackId !== undefined &&
      request.StackName !== expectedStackId &&
      !(request.ChangeSetType === "CREATE" && request.StackName === stack && !stack.startsWith("arn:"))) ||
    (request.StackName !== stack &&
      !(typeof account === "string" && typeof region === "string" && request.StackName.startsWith(expectedArn)))
  )
    throw raiseSetupRefusal(
      "BOOTSTRAP_PROPOSAL_APPROVAL_MISMATCH",
      "APPROVED",
      new CloudFormationProposalApprovalMismatch(),
    );
  const rebuilt = bootstrapProposalIntent(base.scope, stack, {
    ...request,
    StackName: stack.startsWith("arn:") ? request.StackName : stack,
  });
  const key = retired ? JSON.stringify([rebuilt, retired[1]]) : rebuilt;
  if (digest(key) !== digest(intent))
    throw raiseSetupRefusal(
      "BOOTSTRAP_PROPOSAL_APPROVAL_MISMATCH",
      "APPROVED",
      new CloudFormationProposalApprovalMismatch(),
    );
  return base;
}

function readIndexedProposal(bytes: string, intent?: string, expectedStackId?: string) {
  try {
    const receipt = indexedProposal.parse(JSON.parse(bytes));
    if (digest(receipt.body) !== receipt.digest)
      throw raiseSetupRefusal(
        "BOOTSTRAP_PROPOSAL_APPROVAL_MISMATCH",
        "APPROVED",
        new CloudFormationProposalApprovalMismatch(),
      );
    const { intent: savedIntent, saved } = proposalBody.parse(JSON.parse(receipt.body));
    if (intent !== undefined && savedIntent !== intent)
      throw raiseSetupRefusal(
        "BOOTSTRAP_PROPOSAL_APPROVAL_MISMATCH",
        "APPROVED",
        new CloudFormationProposalApprovalMismatch(),
      );
    const base = checkProposalIntent(savedIntent, saved.request, expectedStackId);
    return { intent: savedIntent, saved, base };
  } catch (error) {
    if (error instanceof CloudFormationProposalApprovalMismatch) throw error;
    // The former format has no digest. It cannot establish an approved request on restart.
    throw raiseSetupRefusal(
      "BOOTSTRAP_PROPOSAL_APPROVAL_MISMATCH",
      "APPROVED",
      new CloudFormationProposalApprovalMismatch(error),
    );
  }
}

/** AWS's own reply to one saved proposal, bound to that proposal's intent and sent token. */
export interface BootstrapProposalAck {
  readonly clientToken: string;
  readonly changeSetId: string;
  readonly stackId: string;
}

export interface BootstrapReceipts {
  acknowledgeProposal?(intent: string, ack: BootstrapProposalAck): void;
  findAcknowledged?(intent: string): BootstrapProposalAck | null;
  /**
   * Every reply kept for one stack and change-set name, whatever its token: the older receipts and the write-once
   * replies. Throws when any kept reply cannot be read, so an unread one is never taken as none.
   */
  keptReplies?(stack: string, name: string): readonly BootstrapProposalAck[];
  recordIntent?(request: Readonly<Record<string, unknown>>): boolean;
  hasIntent?(request: Readonly<Record<string, unknown>>): boolean;
  discardIntent?(request: Readonly<Record<string, unknown>>): void;
  findProposal?(intent: string, expectedStackId?: string, logicalName?: string): SavedBootstrapProposal | null;
  claimProposal?(intent: string, saved: SavedBootstrapProposal): boolean;
  recordProposal?(request: Readonly<Record<string, unknown>>, started: number): boolean;
  proposalStarted?(request: Readonly<Record<string, unknown>>): number | null;
  record(receipt: BootstrapChangeSetReceipt): void;
  find(stack: string, name: string, token: string): BootstrapChangeSetReceipt | null;
  /** As find, but a receipt that is kept and cannot be read throws instead of reading as none. */
  findKept?(stack: string, name: string, token: string): BootstrapChangeSetReceipt | null;
  /** Every CREATE receipt kept under one stack name; null when the journal could not be read whole. */
  forStack?(stack: string): readonly BootstrapChangeSetReceipt[] | null;
  /** Keeps the drawn install id and the stack A02 is about to create, before its first CloudFormation write. */
  reserveInstall?(reservation: InstallReservation): void;
  /**
   * Marks the saved CREATE proposals for one change-set name on one stack as spent once their shell was read back
   * deleted, as a refused request is, so the next attempt makes a fresh proposal instead of reading a gone one.
   */
  retireProposals?(stack: string, changeSetName: string): void;
}

/** The install id A02 drew and the stack it is about to create, kept before the first CloudFormation write. */
export interface InstallReservation {
  readonly installId: string;
  readonly stack: string;
  readonly account: string;
  readonly region: string;
  readonly release: string;
}

const Reservation = z.strictObject({
  installId: z.string().regex(INSTALL_ID_PATTERN),
  stack: z.string().min(1),
  account: z.string().regex(/^[0-9]{12}$/),
  region: z.string().min(1),
  release: z.string().regex(/^[a-f0-9]{64}$/),
});
/** The file the journal's install id lives in (src/setup/eks-access.ts keptInstallId reads it). */
export const RESERVED_INSTALL_ID_FILE = "install-id";
const RESERVATION_FILE = "install-reservation.json";

function exists(error: unknown) {
  return (error as NodeJS.ErrnoException).code === "EEXIST";
}

/** The reservation kept before A02's first write, or null when there is none or it cannot be read as one. */
export function reservedBootstrapInstall(dir: string, injectedIo?: NamesIo): InstallReservation | null {
  const io = injectedIo ?? nodeNamesIo();
  try {
    const bytes = io.read(join(dir, "bootstrap-change-sets", RESERVATION_FILE));
    return bytes === null ? null : Reservation.parse(JSON.parse(bytes));
  } catch {
    return null;
  }
}

const Receipt = z.strictObject({
  stack: z.string().min(1),
  name: z.string().min(1),
  token: z.string().min(1),
  changeSetId: z.string().min(1),
  stackId: z.string().min(1),
  approvalSha: z
    .string()
    .regex(/^[a-f0-9]{64}$/)
    .optional(),
  declined: z.literal(true).optional(),
});

const keyOf = (stack: string, name: string, token: string) =>
  createHash("sha256").update(`${stack}\n${name}\n${token}`).digest("hex");
/** Whether a CloudFormation ARN's resource is `<kind>/<name>/<id>`. */
const arnNames = (arn: string, kind: string, name: string) => {
  const [type, named] = (arn.split(":")[5] ?? "").split("/");
  return type === kind && named === name;
};

export function bootstrapMutationReceipt(
  scope: { name: string; templateSha256: string; installId: string },
  operation: string,
  request: Readonly<Record<string, unknown>>,
) {
  return { operation, approval: scope.name, template: scope.templateSha256, install: scope.installId, request };
}

/** Receipts under `<journal>/bootstrap-change-sets/`, one file per approved request, replaced on a new create. */
export function bootstrapChangeSetReceipts(dir: string, injectedIo?: NamesIo): BootstrapReceipts {
  const io = injectedIo ?? nodeNamesIo();
  const parent = join(dir, "bootstrap-change-sets");
  const intentPath = (bytes: string) =>
    join(parent, `${createHash("sha256").update(bytes).digest("hex")}.request.json`);
  const proposalPath = (bytes: string) =>
    join(parent, `${createHash("sha256").update(bytes).digest("hex")}.proposal.json`);
  const proposalStarted = (request: Readonly<Record<string, unknown>>) => {
    const bytes = JSON.stringify(request);
    const stored = io.read(proposalPath(bytes));
    if (stored === null) return null;
    const saved = z.object({ request: z.string(), started: z.number().finite() }).parse(JSON.parse(stored));
    if (saved.request !== bytes) throw new Error("The recorded proposal request does not match the approval.");
    return saved.started;
  };
  const indexedPath = (intent: string) =>
    join(parent, `${createHash("sha256").update(intent).digest("hex")}.proposal-intent.json`);
  const ackPath = (intent: string) => join(parent, `${digest(intent)}.proposal-ack.json`);
  const ackBytes = (intent: string, ack: BootstrapProposalAck) => {
    const body = JSON.stringify(
      ackBody.parse({
        intentDigest: digest(intent),
        clientToken: ack.clientToken,
        changeSetId: ack.changeSetId,
        stackId: ack.stackId,
      }),
    );
    return JSON.stringify({ body, digest: digest(body) });
  };
  const readAck = (stored: string) => {
    const envelope = indexedProposal.parse(JSON.parse(stored));
    if (digest(envelope.body) !== envelope.digest) throw new Error("The saved proposal reply was altered.");
    return ackBody.parse(JSON.parse(envelope.body));
  };
  const readKept = (path: string): BootstrapChangeSetReceipt | null => {
    if (injectedIo !== undefined) {
      const bytes = io.read(path);
      return bytes === null ? null : Receipt.parse(JSON.parse(bytes));
    }
    try {
      return readReceipt(path);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw error;
    }
  };
  const findKept = (stack: string, name: string, token: string) => {
    const parsed = readKept(join(parent, `${keyOf(stack, name, token)}.json`));
    if (parsed === null) return null;
    if (parsed.stack !== stack || parsed.name !== name || parsed.token !== token)
      throw new Error("The saved receipt is for another request.");
    return parsed;
  };
  const findProposal = (intent: string, expectedStackId?: string, logicalName?: string) => {
    const bytes = io.read(indexedPath(intent));
    if (bytes !== null) {
      const { base, saved } = readIndexedProposal(bytes, intent, expectedStackId);
      if (
        expectedStackId === undefined &&
        saved.request.ChangeSetType !== "CREATE" &&
        !base.request.StackName.startsWith("arn:")
      )
        throw raiseSetupRefusal(
          "BOOTSTRAP_PROPOSAL_APPROVAL_MISMATCH",
          "APPROVED",
          new CloudFormationProposalApprovalMismatch(),
        );
      return saved;
    }
    if (expectedStackId === undefined || logicalName === undefined) return null;

    // Earlier UPDATE receipts used the logical name. Only the independently approved ARN can recover one.
    const parsed: unknown = JSON.parse(intent);
    const retired = Array.isArray(parsed) ? z.tuple([z.string(), z.string()]).parse(parsed) : null;
    const base = baseIntent.parse(retired ? JSON.parse(retired[0]) : parsed);
    if (base.request.StackName !== expectedStackId) return null;
    const legacy = bootstrapProposalIntent(base.scope, logicalName, { ...base.request, StackName: logicalName });
    const oldIntent = retired ? JSON.stringify([legacy, retired[1]]) : legacy;
    const old = io.read(indexedPath(oldIntent));
    return old === null ? null : readIndexedProposal(old, oldIntent, expectedStackId).saved;
  };
  return {
    proposalStarted,
    findProposal,
    acknowledgeProposal(intent, ack) {
      const write = io.writeNew;
      if (!write) throw new Error("The bootstrap journal cannot keep AWS's reply to a proposal.");
      const bytes = ackBytes(intent, ack);
      io.mkdir(parent);
      try {
        write(ackPath(intent), bytes);
      } catch (error) {
        // Write-once: a second reply for one proposal is never taken over the first.
        if (!exists(error) || io.read(ackPath(intent)) !== bytes) throw error;
      }
    },
    findAcknowledged(intent) {
      const stored = io.read(ackPath(intent));
      if (stored === null) return null;
      const body = readAck(stored);
      if (body.intentDigest !== digest(intent)) throw new Error("The saved proposal reply is for another request.");
      return { clientToken: body.clientToken, changeSetId: body.changeSetId, stackId: body.stackId };
    },
    keptReplies(stack, name) {
      let files: string[];
      try {
        files = readdirSync(parent);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
        throw error;
      }
      const replies: BootstrapProposalAck[] = [];
      for (const file of files.sort()) {
        const path = join(parent, file);
        if (/^[0-9a-f]{64}\.json$/.test(file)) {
          const receipt = readKept(path);
          if (receipt === null || file !== `${keyOf(receipt.stack, receipt.name, receipt.token)}.json`)
            throw new Error("A saved receipt could not be read where it was kept.");
          if (receipt.stack === stack && receipt.name === name)
            replies.push({ clientToken: receipt.token, changeSetId: receipt.changeSetId, stackId: receipt.stackId });
        } else if (file.endsWith(".proposal-ack.json")) {
          const stored = io.read(path);
          if (stored === null) throw new Error("A saved proposal reply could not be read.");
          const body = readAck(stored);
          if (file !== `${body.intentDigest}.proposal-ack.json`) throw new Error("A saved proposal reply was moved.");
          // A write-once reply names its stack and change set only by their ARNs.
          if (arnNames(body.stackId, "stack", stack) && arnNames(body.changeSetId, "changeSet", name))
            replies.push({ clientToken: body.clientToken, changeSetId: body.changeSetId, stackId: body.stackId });
        }
      }
      return replies;
    },
    forStack: (stack) => recordedBootstrapCreates(dir)?.filter((r) => r.stack === stack) ?? null,
    reserveInstall(reservation) {
      const checked = Reservation.parse(reservation);
      if (removedInstall(dir, { exists: (path) => io.read(path) !== null, read: (path) => io.read(path) ?? "" }))
        throw new Error(REMOVED_INSTALL);
      if (!io.writeNew) throw new Error("The bootstrap journal cannot keep the install id before the first write.");
      // The id first, where every later reader (resume, recovery, uninstall) looks for it; then the stack it is for.
      io.mkdir(dir);
      const idFile = join(dir, RESERVED_INSTALL_ID_FILE);
      try {
        io.writeNew(idFile, `${checked.installId}\n`);
      } catch (error) {
        if (!exists(error) || io.read(idFile)?.trim() !== checked.installId)
          throw new Error("The local journal already keeps a different install id.");
      }
      io.mkdir(parent);
      const file = join(parent, RESERVATION_FILE);
      try {
        io.writeNew(file, JSON.stringify(checked));
      } catch (error) {
        const held = exists(error) ? reservedBootstrapInstall(dir, io) : null;
        if (
          held === null ||
          held.installId !== checked.installId ||
          held.account !== checked.account ||
          held.region !== checked.region
        )
          throw new Error("The local journal already reserves a different install.");
      }
    },
    retireProposals(stack, changeSetName) {
      const write = io.writeNew;
      if (!write) throw new Error("The bootstrap journal cannot persist a CloudFormation request.");
      for (const name of proposalFiles(parent)) {
        const bytes = io.read(join(parent, name));
        if (bytes === null) continue;
        const { intent, saved, base } = readIndexedProposal(bytes);
        if (
          base.request.StackName !== stack ||
          saved.request.ChangeSetType !== "CREATE" ||
          saved.request.ChangeSetName !== changeSetName
        )
          continue;
        // The same bytes the submitting door writes for a refused request (src/setup/bootstrap/door.ts).
        const spent = { operation: "CreateChangeSet", intent, request: saved.request, preEffectRefusal: true };
        const path = intentPath(JSON.stringify(spent));
        try {
          write(path, JSON.stringify(spent));
        } catch (error) {
          if (!exists(error) || io.read(path) !== JSON.stringify(spent)) throw error;
        }
      }
    },
    claimProposal(intent, saved) {
      io.mkdir(parent);
      if (!io.writeNew) throw new Error("The bootstrap journal cannot persist a proposal request.");
      try {
        const checked = SavedProposal.parse(saved);
        checkProposalIntent(intent, checked.request);
        const body = JSON.stringify({ intent, saved: checked });
        io.writeNew(indexedPath(intent), JSON.stringify({ body, digest: digest(body) }));
        return true;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST" || !findProposal(intent)) throw error;
        return false;
      }
    },
    recordProposal(request, started) {
      const bytes = JSON.stringify(request);
      io.mkdir(parent);
      if (!io.writeNew) throw new Error("The bootstrap journal cannot persist a proposal request.");
      try {
        io.writeNew(proposalPath(bytes), JSON.stringify({ request: bytes, started }));
        return true;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST" || proposalStarted(request) === null) throw error;
        return false;
      }
    },
    hasIntent(request) {
      const bytes = JSON.stringify(request);
      const found = io.read(intentPath(bytes));
      if (found === null) return false;
      if (found !== bytes) throw new Error("The saved CloudFormation request could not be verified.");
      return true;
    },
    discardIntent(request) {
      const bytes = JSON.stringify(request);
      const path = intentPath(bytes);
      if (io.read(path) !== bytes || !io.unlink)
        throw new Error("The saved CloudFormation request could not be released.");
      io.unlink(path);
    },
    recordIntent(request) {
      const bytes = JSON.stringify(request);
      // The name is content-addressed so concurrent attempts never replace one another's saved request.
      const path = intentPath(bytes);
      io.mkdir(parent);
      if (!io.writeNew) throw new Error("The bootstrap journal cannot persist a CloudFormation request.");
      try {
        io.writeNew(path, bytes);
        return true;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST" || io.read(path) !== bytes) throw error;
        return false;
      }
    },
    record(receipt) {
      const path = join(parent, `${keyOf(receipt.stack, receipt.name, receipt.token)}.json`);
      io.mkdir(parent);
      io.write(`${path}.tmp`, JSON.stringify(Receipt.parse(receipt)));
      io.rename(`${path}.tmp`, path);
    },
    find(stack, name, token) {
      try {
        return findKept(stack, name, token);
      } catch {
        return null;
      }
    },
    findKept,
  };
}

const MAX_RECEIPT_ENTRIES = 256;

function proposalFiles(parent: string): string[] {
  try {
    return readdirSync(parent).filter((f) => /^[a-f0-9]{64}\.proposal-intent\.json$/.test(f));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw error;
  }
}
const MAX_RECEIPT_BYTES = 8 * 1024;

function readReceiptBytes(path: string, limit: number): string {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > limit) throw new Error("Invalid receipt file");
    const bytes = Buffer.alloc(limit + 1);
    let offset = 0;
    while (offset < bytes.length) {
      const count = readSync(fd, bytes, offset, bytes.length - offset, null);
      if (count === 0) break;
      offset += count;
    }
    if (offset > limit) throw new Error("Receipt exceeds the read limit");
    return bytes.toString("utf8", 0, offset);
  } finally {
    closeSync(fd);
  }
}

function readReceipt(path: string): BootstrapChangeSetReceipt {
  return Receipt.parse(JSON.parse(readReceiptBytes(path, MAX_RECEIPT_BYTES)));
}

export function recordedBootstrapProposal(
  dir: string,
  scope: { approval: string; account: string; region: string; stack: string; stackId: string; proposalName: string },
): SavedBootstrapProposal | null {
  const parent = join(dir, "bootstrap-change-sets");
  try {
    if (!lstatSync(parent).isDirectory()) return null;
    const files = opendirSync(parent);
    let match: SavedBootstrapProposal | null = null;
    try {
      for (let seen = 0; ; seen += 1) {
        const file = files.readSync();
        if (file === null) return match;
        if (seen >= MAX_RECEIPT_ENTRIES) return null;
        if (!/^[a-f0-9]{64}\.proposal-intent\.json$/.test(file.name)) continue;
        if (!file.isFile()) return null;
        const { intent, saved, base } = readIndexedProposal(readReceiptBytes(join(parent, file.name), 256 * 1024));
        if (file.name !== `${digest(intent)}.proposal-intent.json`) return null;
        if (
          base.scope.approval !== scope.approval ||
          base.scope.account !== scope.account ||
          base.scope.region !== scope.region ||
          base.request.StackName !== scope.stack ||
          saved.request.ChangeSetType !== "CREATE" ||
          saved.request.ChangeSetName !== scope.proposalName ||
          (saved.request.StackName !== scope.stack && saved.request.StackName !== scope.stackId)
        )
          continue;
        if (match !== null) return null;
        match = saved;
      }
    } finally {
      files.closeSync();
    }
  } catch {
    return null;
  }
}

/** A null result means the local evidence was ambiguous. Never use a partial scan as proof. */
export function recordedBootstrapCreates(dir: string): readonly BootstrapChangeSetReceipt[] | null {
  const parent = join(dir, "bootstrap-change-sets");
  let files: ReturnType<typeof opendirSync>;
  try {
    if (!lstatSync(parent).isDirectory()) return null;
    files = opendirSync(parent);
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "ENOENT" ? [] : null;
  }
  const records: BootstrapChangeSetReceipt[] = [];
  try {
    try {
      for (let seen = 0; ; seen++) {
        const file = files.readSync();
        if (file === null) break;
        if (seen >= MAX_RECEIPT_ENTRIES) return null;
        if (!/^[0-9a-f]{64}\.json$/.test(file.name)) continue;
        if (!file.isFile()) return null;
        const receipt = readReceipt(join(parent, file.name));
        if (file.name !== `${keyOf(receipt.stack, receipt.name, receipt.token)}.json`) return null;
        records.push(receipt);
      }
    } finally {
      files.closeSync();
    }
  } catch {
    return null;
  }
  return records;
}

/** Receipts held in memory: one setup process's, and the tests'. */
export function memoryChangeSetReceipts(): BootstrapReceipts & {
  readonly all: BootstrapChangeSetReceipt[];
  readonly reservations: InstallReservation[];
} {
  const held = new Map<string, BootstrapChangeSetReceipt>();
  const reservations: InstallReservation[] = [];
  return {
    get all() {
      return [...held.values()];
    },
    reservations,
    forStack: (stack) => [...held.values()].filter((r) => r.stack === stack),
    reserveInstall: (reservation) => {
      const first = reservations[0];
      if (first !== undefined && first.installId !== reservation.installId)
        throw new Error("The local journal already reserves a different install.");
      reservations.push(Reservation.parse(reservation));
    },
    record: (receipt) => void held.set(keyOf(receipt.stack, receipt.name, receipt.token), { ...receipt }),
    find: (stack, name, token) => held.get(keyOf(stack, name, token)) ?? null,
    findKept: (stack, name, token) => held.get(keyOf(stack, name, token)) ?? null,
    keptReplies: (stack, name) =>
      [...held.values()]
        .filter((r) => r.stack === stack && r.name === name)
        .map((r) => ({ clientToken: r.token, changeSetId: r.changeSetId, stackId: r.stackId })),
  };
}
