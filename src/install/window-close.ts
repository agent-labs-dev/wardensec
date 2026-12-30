import { randomUUID } from "node:crypto";
import { parseCanonical } from "../authority/kernel/canon.js";
import {
  definiteIamRefusal,
  SERIAL_DEPLOY_ROLE_NAME,
  WINDOW_TAG_PREFIX,
  WindowJournalHold,
  WindowSettling,
} from "./deploy-window.js";
import { s as schema } from "./schema-lite.js";
import { type SerialEstate, serialEstateDigest, serialPhysicalRole, serialRoleArn } from "./serial-window-authority.js";
import { type CloseAuthority, signedCloseCredential } from "./window-close-authority.js";
import {
  closeManifest,
  exactObject,
  type FirstReceipt,
  firstReceipt,
  type Journal,
  literal,
  type Manifest,
  milliseconds,
  type Pairs,
  packOwnedKeys,
  predicate,
  type RecoverySample,
  readWindowCloseEvidence,
  type Sample,
  type Source,
  tuple,
  untagRoleBytes,
  WINDOW_CLOSE_GAP_MS,
  windowCloseBytes,
  windowCloseDigest,
} from "./window-close-wire.js";
import { iamReservation, type SignedIamRequest } from "./window-context.js";
import type { CloseHead, closeWindowJournal } from "./window-journal.js";

type Store = ReturnType<typeof closeWindowJournal>;
type ProofStore = { get(digest: string): Promise<Buffer>; save(bytes: Uint8Array): Promise<string> };
type Observed = {
  readonly roleArn: string;
  readonly roleId: string;
  readonly tags: Readonly<Record<string, string>>;
  readonly fuse: string;
  readonly nonFuseGrants: readonly string[];
  readonly inlinePolicies: readonly string[];
};
type ReadOnly = {
  readonly journal: Store;
  readonly blobs: ProofStore;
  readonly scope: SerialEstate;
  /** Reads the whole inventory and verifies the attached fuse's exact document and physical role. */
  readonly inventory: (taggedDeadline?: number) => Promise<Observed>;
};
type Approval = CloseAuthority & {
  readonly id: string;
  readonly roleArn: string;
  readonly roleId: string;
  readonly approvalExpires: number;
  readonly iamHost: string;
};
export type Closing = ReadOnly & {
  /** Revalidate exact approval, revocation, principal, original version and current invocation identity. */
  readonly approval: (state: Journal, execution: string) => Promise<Approval>;
};
type CloseMaterial = {
  readonly sample: Sample;
  readonly source: Source;
  readonly pairs: Pairs;
  readonly keys: readonly string[];
  readonly payload: string;
  readonly body: Buffer;
  readonly fuse: string;
};

export const CLOSE_MARGIN_MS = 60_000;
export const CLOSE_SIGNED_HORIZON_MS = 900_000;
const hold = (message: string) => new WindowJournalHold(message);
const digest = (value: unknown) => windowCloseDigest(windowCloseBytes(value));

function ownedPairs(tags: Observed["tags"]): Pairs {
  return Object.keys(tags)
    .filter((key) => key.startsWith(WINDOW_TAG_PREFIX))
    .sort()
    .map((key) => [key, tags[key] ?? ""]);
}

function checkedInventory(state: Journal, observation: Observed, pairs: Pairs) {
  if (
    state.role !== serialPhysicalRole(observation.roleArn, observation.roleId) ||
    !observation.fuse ||
    observation.inlinePolicies.length !== 0 ||
    observation.nonFuseGrants.length !== 0 ||
    !windowCloseBytes(ownedPairs(observation.tags)).equals(windowCloseBytes(pairs))
  )
    throw hold("The deploy role's complete inventory differs from the sealed evidence.");
  return observation.fuse;
}

async function live(port: Closing, expected: CloseHead, execution: string, required = CLOSE_MARGIN_MS) {
  const { journal, scope } = port;
  const verified = await journal.current(expected);
  const approval = await port.approval(verified.state, execution);
  const current = await journal.current(verified);
  const time = journal.clock(current);
  if (
    current.state.scope !== serialEstateDigest(scope) ||
    approval.roleArn !== serialRoleArn(scope.account, scope.partition) ||
    current.state.role !== serialPhysicalRole(approval.roleArn, approval.roleId) ||
    !approval.id ||
    !Number.isSafeInteger(approval.issued) ||
    approval.issued < 0 ||
    approval.issued > (approval.kind === "lambda-managed" ? time.upper : time.lower) ||
    !Number.isSafeInteger(approval.expires) ||
    !Number.isSafeInteger(approval.approvalExpires) ||
    !current.state.lease ||
    time.upper + CLOSE_MARGIN_MS >= approval.expires ||
    time.upper + required >= Math.min(current.state.lease.until, approval.approvalExpires)
  )
    throw hold("The deploy window's approval, role, lease or invocation deadline is unreadable or expired.");
  return { current, time, approval };
}

async function verifiedBlob(blobs: ProofStore, address: string) {
  const bytes = await blobs.get(address);
  if (windowCloseDigest(bytes) !== address) throw hold("The immutable deploy window evidence changed.");
  return bytes;
}

async function save(blobs: ProofStore, bytes: Buffer) {
  const address = windowCloseDigest(bytes);
  if ((await blobs.save(bytes)) !== address || !(await verifiedBlob(blobs, address)).equals(bytes))
    throw hold("The immutable deploy window evidence did not read back.");
  return address;
}

function decodeBlob(bytes: Buffer) {
  const decoded = parseCanonical(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  if (!decoded.ok) throw hold("The immutable deploy window evidence is not canonical.");
  return decoded.value;
}

const retainedManifest = exactObject({
  tags: schema.record(schema.string(), schema.string()),
  epochs: schema
    .array(schema.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/))
    .min(1),
  requests: schema.array(schema.string().regex(/^[0-9a-f]{64}$/)),
});

export async function readRetainedManifest(blobs: ProofStore, address: string, epoch: string | null) {
  const value = readWindowCloseEvidence(retainedManifest, decodeBlob(await verifiedBlob(blobs, address)));
  if ((epoch !== null && value.epochs.at(-1) !== epoch) || new Set(value.epochs).size !== value.epochs.length)
    throw hold("The original deployment manifest is missing a verified retained epoch.");
  const pairs = Object.keys(value.tags)
    .sort()
    .map((key) => [key, value.tags[key] ?? ""] as const);
  packOwnedKeys(pairs.map(([key]) => key));
  return { ...value, pairs };
}

/** Seal only the original execution's reconciled, complete, cumulative inventory. */
export async function sealSample1(
  port: Closing,
  head: CloseHead,
  execution: string,
  terminal: (manifest: Awaited<ReturnType<typeof readRetainedManifest>>) => Promise<Uint8Array>,
) {
  const { journal, blobs, scope } = port;
  const expected = await journal.current(head);
  const prior = expected.state;
  if (
    prior.phase !== "closing" ||
    prior.owner !== execution ||
    !prior.epoch ||
    !prior.manifest ||
    prior.pending ||
    !prior.lease ||
    prior.claims.some((claim) => claim.state !== "reconciled")
  )
    throw hold("The original deployment has not reconciled every operation and detached its grant.");
  const original = await readRetainedManifest(blobs, prior.manifest, prior.epoch);
  const retained = original.pairs;
  const keys = retained.map(([key]) => key);
  const packed = packOwnedKeys(keys);
  const before = await live(port, expected, execution, WINDOW_CLOSE_GAP_MS + CLOSE_MARGIN_MS);
  if (before.approval.issued !== prior.lease.issued) throw hold("The opening deployment's sign-in changed.");
  const terminalEpochEvidence = await terminal(original);
  const observed = await port.inventory(prior.lease.until);
  const fuse = checkedInventory(prior, observed, retained);
  const after = await live(port, expected, execution, WINDOW_CLOSE_GAP_MS + CLOSE_MARGIN_MS);
  if (before.approval.id !== after.approval.id || before.approval.issued !== after.approval.issued)
    throw hold("The deployment approval changed during the first inventory read.");
  const first = Math.ceil(after.time.upper);
  const terminalRead = await save(
    blobs,
    windowCloseBytes(["terminal-epochs-v3", prior.manifest, decodeBlob(Buffer.from(terminalEpochEvidence))]),
  );
  const read = await save(
    blobs,
    windowCloseBytes([
      "read-v3",
      first,
      expected.version,
      expected.etag,
      observed.roleArn,
      observed.roleId,
      fuse,
      retained,
    ]),
  );
  const { approval } = after;
  const source: Source = [
    prior.run,
    scope.install,
    prior.plan,
    scope.partition,
    scope.account,
    scope.region,
    approval.id,
    observed.roleArn,
    observed.roleId,
    "2",
    prior.epoch,
    prior.revision,
    expected.version,
    expected.etag,
    terminalRead,
    read,
  ];
  const id = randomUUID();
  const values = digest(["owned-map-v3", source, retained]);
  const manifest = await save(
    blobs,
    windowCloseBytes(
      readWindowCloseEvidence(closeManifest, ["manifest-v3", source, SERIAL_DEPLOY_ROLE_NAME, retained]),
    ),
  );
  const payload = await save(blobs, untagRoleBytes(SERIAL_DEPLOY_ROLE_NAME, keys));
  const firstRead = await save(
    blobs,
    windowCloseBytes(
      readWindowCloseEvidence(firstReceipt, ["sample1-v3", id, source, manifest, values, packed, payload]),
    ),
  );
  const latest = await live(port, expected, execution, WINDOW_CLOSE_GAP_MS + CLOSE_MARGIN_MS);
  if (latest.approval.id !== approval.id || latest.approval.issued !== prior.lease.issued)
    throw hold("The deployment approval changed before sealing.");
  return journal.replace(latest.current, {
    ...prior,
    phase: "sample1",
    manifest,
    claims: [],
    sample: {
      id,
      sourceEpoch: prior.epoch,
      first,
      second: null,
      keys: packed,
      values,
      firstRead,
      secondRead: null,
      manifest,
    },
  });
}

/** The manifest a sealed window was opened under: its close names the terminal proof, and that proof the manifest. */
export async function sealedRetainedManifest(blobs: ProofStore, sealed: Sample) {
  const [, source] = readWindowCloseEvidence(closeManifest, decodeBlob(await verifiedBlob(blobs, sealed.manifest)));
  const terminal = decodeBlob(await verifiedBlob(blobs, source[14]));
  if (!Array.isArray(terminal) || terminal[0] !== "terminal-epochs-v3" || typeof terminal[1] !== "string")
    throw hold("The sealed deployment has no readable terminal proof.");
  return readRetainedManifest(blobs, terminal[1], sealed.sourceEpoch);
}

async function material(port: Closing, head: CloseHead, approval: Approval): Promise<CloseMaterial> {
  const s = head.state.sample;
  if (!s || "kind" in s) throw hold("The deploy window has no ordinary close sample.");
  const [manifestBytes, firstBytes] = await Promise.all([
    verifiedBlob(port.blobs, s.manifest),
    verifiedBlob(port.blobs, s.firstRead),
  ]);
  const manifest: Manifest = readWindowCloseEvidence(closeManifest, decodeBlob(manifestBytes));
  const receipt: FirstReceipt = readWindowCloseEvidence(firstReceipt, decodeBlob(firstBytes));
  const [, source, role, pairs] = manifest;
  const payload = receipt[6];
  const keys = pairs.map(([key]) => key);
  const packed = packOwnedKeys(keys);
  const values = digest(["owned-map-v3", source, pairs]);
  const { scope } = port;
  const body = untagRoleBytes(role, keys);
  const original = await port.journal.readVersion(source[12]);
  if (
    !original ||
    original.state.phase !== "closing" ||
    original.etag !== source[13] ||
    original.state.revision !== source[11] ||
    original.state.run !== source[0] ||
    original.state.plan !== source[2] ||
    original.state.epoch !== source[10] ||
    original.state.role !== head.state.role ||
    original.state.scope !== head.state.scope ||
    original.state.pending !== null ||
    original.state.claims.some((c) => c.state !== "reconciled") ||
    original.state.lease?.key !== head.state.lease?.key ||
    original.state.lease?.until !== head.state.lease?.until ||
    original.state.initialVersion !== head.state.initialVersion ||
    (head.state.phase === "sample1" &&
      (head.state.previous !== original.state.revision || head.state.owner !== original.state.owner)) ||
    source[0] !== head.state.run ||
    source[1] !== scope.install ||
    source[2] !== head.state.plan ||
    source[3] !== scope.partition ||
    source[4] !== scope.account ||
    source[5] !== scope.region ||
    source[6] !== approval.id ||
    source[7] !== approval.roleArn ||
    source[8] !== approval.roleId ||
    source[10] !== s.sourceEpoch ||
    packed !== s.keys ||
    values !== s.values ||
    windowCloseDigest(body) !== payload ||
    !windowCloseBytes(["sample1-v3", s.id, source, s.manifest, values, packed, payload]).equals(firstBytes)
  )
    throw hold("The sealed deployment manifest, request or original journal binding changed.");
  const [terminal, first, request] = await Promise.all([
    verifiedBlob(port.blobs, source[14]),
    verifiedBlob(port.blobs, source[15]),
    verifiedBlob(port.blobs, payload),
  ]);
  const terminalEvidence = decodeBlob(terminal);
  const firstEvidence = decodeBlob(first);
  const priorManifest =
    original.state.manifest && (await readRetainedManifest(port.blobs, original.state.manifest, source[10]));
  if (
    !request.equals(body) ||
    !priorManifest ||
    !windowCloseBytes(priorManifest.pairs).equals(windowCloseBytes(pairs)) ||
    !Array.isArray(terminalEvidence) ||
    terminalEvidence.length !== 3 ||
    terminalEvidence[0] !== "terminal-epochs-v3" ||
    terminalEvidence[1] !== original.state.manifest ||
    !Array.isArray(firstEvidence) ||
    typeof firstEvidence[6] !== "string" ||
    !windowCloseBytes([
      "read-v3",
      s.first,
      original.version,
      original.etag,
      source[7],
      source[8],
      firstEvidence[6],
      pairs,
    ]).equals(first)
  )
    throw hold("The sealed deployment request, terminal proof or first read is unreadable.");
  if (s.secondRead) {
    const receipt = await verifiedBlob(port.blobs, s.secondRead);
    const read2 = readWindowCloseEvidence(
      tuple([
        literal("read2-v3"),
        milliseconds,
        schema.string(),
        schema.string(),
        schema.string(),
        schema.string(),
        schema.string(),
        predicate((value): value is unknown => value !== undefined),
      ]),
      decodeBlob(receipt),
    );
    const sampled = await port.journal.readVersion(read2[2]);
    const firstSample = sampled?.state.sample;
    if (
      !sampled ||
      sampled.state.phase !== "sample1" ||
      sampled.state.owner === head.state.owner ||
      sampled.state.previous !== original.state.revision ||
      sampled.state.role !== head.state.role ||
      !firstSample ||
      "kind" in firstSample ||
      !windowCloseBytes({ ...s, second: null, secondRead: null }).equals(windowCloseBytes(firstSample)) ||
      !windowCloseBytes([
        "read2-v3",
        s.second,
        sampled.version,
        sampled.etag,
        source[7],
        source[8],
        firstEvidence[6],
        pairs,
      ]).equals(receipt)
    )
      throw hold("The sealed deployment has lost its second observation's exact lineage.");
  }
  return { sample: s, source, pairs, keys, payload, body, fuse: firstEvidence[6] };
}

function requireGap(first: number, secondLower: number) {
  const second = Math.floor(secondLower);
  if (second - Math.ceil(first) < WINDOW_CLOSE_GAP_MS) throw new WindowSettling(first + WINDOW_CLOSE_GAP_MS + 1000);
  return second;
}

export function sample1Inspector(port: Closing, execution: string) {
  return {
    async inspectSample1ForClaim(expectedHead: CloseHead) {
      const { current, time, approval } = await live(port, expectedHead, execution);
      if (current.state.phase !== "sample1" || current.state.owner === execution)
        throw hold("Only a fresh authorized execution can inspect a sealed deploy window.");
      const sealed = await material(port, current, approval);
      requireGap(sealed.sample.first, time.lower);
      return Object.freeze({ head: current, execution, approval: approval.id });
    },
  };
}

type Inspected = Awaited<ReturnType<ReturnType<typeof sample1Inspector>["inspectSample1ForClaim"]>>;

const signedTime = (value: unknown) => {
  const digits = typeof value === "string" && /^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z$/.exec(value);
  const at = digits
    ? Date.parse(`${digits[1]}-${digits[2]}-${digits[3]}T${digits[4]}:${digits[5]}:${digits[6]}Z`)
    : NaN;
  if (!Number.isSafeInteger(at) || new Date(at).toISOString().replace(/[:-]|\.\d{3}/g, "") !== value)
    throw hold("The exact IAM request did not have a verified signing date.");
  return at;
};

function exactSignedRequest(request: SignedIamRequest | undefined, host: string, body: Buffer) {
  return (
    request?.method === "POST" &&
    request.hostname === host &&
    request.path === "/" &&
    (typeof request.body === "string" || request.body instanceof Uint8Array) &&
    Buffer.from(request.body).equals(body)
  );
}

export function finalizingClaims(port: Closing & { readonly untag: (keys: readonly string[]) => Promise<void> }) {
  const { journal, blobs } = port;
  return {
    async claimFinalizing(inspected: Inspected, execution: string, newEpoch: string) {
      if (inspected.execution !== execution) throw hold("The deploy window inspection belongs to another execution.");
      const { current, approval } = await live(port, inspected.head, execution);
      if (
        current.state.phase !== "sample1" ||
        current.state.owner === execution ||
        current.state.epoch === newEpoch ||
        approval.id !== inspected.approval
      )
        throw hold("The deploy window inspection does not authorize this finalizing fence.");
      const sealed = await material(port, current, approval);
      const start = await live(port, current, execution);
      const second = requireGap(sealed.sample.first, start.time.lower);
      const observed = await port.inventory(current.state.lease?.until);
      const fuse = checkedInventory(current.state, observed, sealed.pairs);
      if (fuse !== sealed.fuse) throw hold("The retained deploy fuse changed between the two observations.");
      const secondRead = await save(
        blobs,
        windowCloseBytes([
          "read2-v3",
          second,
          current.version,
          current.etag,
          observed.roleArn,
          observed.roleId,
          fuse,
          sealed.pairs,
        ]),
      );
      const end = await live(port, current, execution);
      if (end.approval.id !== approval.id || start.approval.id !== approval.id)
        throw hold("The deployment approval changed during the second inventory read.");
      let head = await journal.replace(end.current, {
        ...current.state,
        phase: "finalizing",
        owner: execution,
        epoch: newEpoch,
        sample: { ...sealed.sample, second, secondRead },
      });
      const check = async () => {
        const actual = await live(port, head, execution);
        if (
          actual.current.state.phase !== "finalizing" ||
          actual.current.state.owner !== execution ||
          actual.current.state.epoch !== newEpoch ||
          actual.approval.id !== approval.id
        )
          throw hold("The cleanup-only deploy window fence changed.");
        return actual;
      };
      await check();
      /** The complete inventory, then the fence and authority: the head it returns was read after every fact. */
      const observe = async (pairs: Pairs) => {
        const found = await port.inventory(head.state.lease?.until);
        const fuse = checkedInventory(head.state, found, pairs);
        if (fuse !== sealed.fuse) throw hold("The retained deploy fuse changed after the close was claimed.");
        const { current } = await check();
        return { fuse, current };
      };
      let running = false;
      return Object.freeze({
        async complete() {
          if (running) throw hold("The sealed cleanup already has a caller.");
          running = true;
          try {
            const before = await check();
            const request = await material(port, before.current, before.approval);
            const prior = before.current.state.pending;
            if (prior && (prior.payload !== request.payload || prior.action !== "untag"))
              throw hold("The deploy-window cleanup reservation does not bind the sealed request.");
            if (
              prior?.lastSignedAmzDate != null &&
              before.time.lower < prior.lastSignedAmzDate + CLOSE_SIGNED_HORIZON_MS
            )
              throw new WindowSettling(prior.lastSignedAmzDate + CLOSE_SIGNED_HORIZON_MS + 1000);
            // Only a reconciled attempt may skip the write, and only on a complete absence observation.
            const inventory = await port.inventory(head.state.lease?.until);
            const tags = ownedPairs(inventory.tags);
            if (prior?.lastSignedAmzDate != null && tags.length === 0) {
              checkedInventory(head.state, inventory, []);
            } else {
              checkedInventory(head.state, inventory, request.pairs);
              if ((prior?.attempts ?? 0) >= 2) throw hold("The sealed cleanup requires authorized recovery.");
              const reservation = prior ?? {
                id: randomUUID(),
                action: "untag" as const,
                payload: request.payload,
                at: Math.floor(before.time.lower),
                state: "reserved" as const,
                attempts: 0,
                lastSignedAmzDate: null,
              };
              if (!prior)
                head = await journal.replace((await check()).current, { ...head.state, pending: reservation });
              let signed = false;
              const guard = Object.assign(
                async () => {
                  await check();
                },
                {
                  async signed(value: unknown, wire?: SignedIamRequest) {
                    const { current, approval, time } = await check();
                    const pending = current.state.pending;
                    const at = signedTime(value);
                    const retained = await material(port, current, approval);
                    if (
                      signed ||
                      pending?.id !== reservation.id ||
                      retained.payload !== reservation.payload ||
                      !exactSignedRequest(wire, approval.iamHost, retained.body) ||
                      (approval.kind === "lambda-managed" &&
                        signedCloseCredential(wire?.headers) !== approval.credentialDigest) ||
                      at < time.lower - 5000 ||
                      at > time.upper + 5000 ||
                      (pending.lastSignedAmzDate !== null &&
                        time.lower < pending.lastSignedAmzDate + CLOSE_SIGNED_HORIZON_MS)
                    )
                      throw hold("The signed IAM request does not match the sealed deploy-window cleanup.");
                    head = await journal.replace((await observe(retained.pairs)).current, {
                      ...head.state,
                      pending: {
                        ...pending,
                        state: "submitting",
                        attempts: pending.attempts + 1,
                        lastSignedAmzDate: Math.max(at, pending.lastSignedAmzDate ?? 0),
                      },
                    });
                    await observe(retained.pairs);
                    signed = true;
                  },
                },
              );
              try {
                await iamReservation.run(guard, () => port.untag(request.keys));
                if (!signed) throw hold("The IAM transport did not attest the exact cleanup attempt.");
              } catch (error) {
                const actual = (await check()).current.state.pending;
                if (actual?.id === reservation.id) {
                  if (prior === null && (signed ? definiteIamRefusal(error) : actual.lastSignedAmzDate === null))
                    head = await journal.replace(head, { ...head.state, pending: null });
                  else if (actual.lastSignedAmzDate !== null)
                    head = await journal.replace(head, { ...head.state, pending: { ...actual, state: "unknown" } });
                }
                throw error;
              }
            }
            const { fuse: finalFuse } = await observe([]);
            const final = await save(
              blobs,
              windowCloseBytes([
                "released-v3",
                head.state.revision,
                head.version,
                head.etag,
                request.sample,
                head.state.pending,
                finalFuse,
              ]),
            );
            const verified = (await observe([])).current;
            const released = await journal.replace(verified, {
              ...verified.state,
              phase: "released",
              final,
              lease: null,
              pending: null,
              claims: [],
            });
            return { outcome: "released" as const, head: released };
          } finally {
            running = false;
          }
        },
      });
    },
  };
}

/** A recoverer seals its first empty read after the displaced writer and every signed request have drained. */
export async function sealRecoveryClose(
  port: ReadOnly & {
    readonly verify: (
      head: CloseHead,
      execution: string,
    ) => Promise<{
      readonly sourceEpoch: string;
      readonly terminal: Uint8Array;
      readonly settledAfter: number;
      readonly expires: number;
    }>;
  },
  expected: CloseHead,
  execution: string,
) {
  const { journal, blobs } = port;
  const head = await journal.current(expected);
  if (
    head.state.phase !== "recovery" ||
    head.state.owner !== execution ||
    head.state.sample ||
    head.state.pending ||
    head.state.scope !== serialEstateDigest(port.scope) ||
    head.state.claims.some((claim) => claim.state !== "reconciled")
  )
    throw hold("The recovery window still holds an unreconciled deployment write.");
  const proof = await port.verify(head, execution);
  const before = journal.clock(await journal.current(head));
  if (
    before.lower < Math.max(proof.settledAfter, head.state.lease?.until ?? 0) ||
    before.upper + WINDOW_CLOSE_GAP_MS >= proof.expires
  )
    throw hold("The displaced deploy writer has not settled or the recovery read window is too short.");
  const found = await port.inventory();
  const fuseRead = checkedInventory(head.state, found, []);
  const confirmation = await port.verify(head, execution);
  const current = await journal.current(head);
  const first = Math.ceil(journal.clock(current).upper);
  if (
    proof.sourceEpoch !== confirmation.sourceEpoch ||
    proof.settledAfter !== confirmation.settledAfter ||
    proof.expires !== confirmation.expires ||
    !Buffer.from(proof.terminal).equals(confirmation.terminal) ||
    first + WINDOW_CLOSE_GAP_MS >= proof.expires
  )
    throw hold("The displaced deploy writer's terminal evidence changed during recovery.");
  const terminal = await save(
    blobs,
    windowCloseBytes([
      "recovery-terminal-v3",
      proof.sourceEpoch,
      proof.settledAfter,
      decodeBlob(Buffer.from(proof.terminal)),
    ]),
  );
  const fuse = await save(blobs, windowCloseBytes(fuseRead));
  const evidence = await save(
    blobs,
    windowCloseBytes([
      "recovery-read-v3",
      head.state.revision,
      head.version,
      head.etag,
      head.state.role,
      first,
      terminal,
      fuse,
    ]),
  );
  return journal.replace(await journal.current(head), {
    ...head.state,
    lease: null,
    pending: null,
    claims: [],
    sample: {
      kind: "recovery-empty-v1",
      id: randomUUID(),
      sourceEpoch: proof.sourceEpoch,
      first,
      second: null,
      expires: proof.expires,
      settledAfter: proof.settledAfter,
      terminal,
      fuse,
      evidence,
    },
  });
}

/** A separate observer can finish a write-disabled P24 seal using only account reads and the journal CAS. */
export async function observeRecoveryClose(
  port: ReadOnly & {
    readonly verify: (head: CloseHead, execution: string, sample: RecoverySample) => Promise<void>;
    readonly page: (receipt: string) => Promise<void>;
  },
  expected: CloseHead,
  execution: string,
) {
  const { journal, blobs } = port;
  const head = await journal.current(expected);
  const sample = head.state.sample;
  if (
    head.state.phase !== "recovery" ||
    !sample ||
    !("kind" in sample) ||
    head.state.owner === execution ||
    head.state.scope !== serialEstateDigest(port.scope)
  )
    throw hold("There is no independent recovery sample to complete.");
  await port.verify(head, execution, sample);
  const [terminal, fuseBody, evidence] = await Promise.all([
    verifiedBlob(blobs, sample.terminal),
    verifiedBlob(blobs, sample.fuse),
    verifiedBlob(blobs, sample.evidence),
  ]);
  const terminalRead = decodeBlob(terminal);
  const first = readWindowCloseEvidence(
    tuple([
      literal("recovery-read-v3"),
      schema.string(),
      schema.string(),
      schema.string(),
      schema.string(),
      milliseconds,
      schema.string(),
      schema.string(),
    ]),
    decodeBlob(evidence),
  );
  const prior = await journal.readVersion(first[2]);
  if (
    !prior ||
    prior.state.phase !== "recovery" ||
    prior.state.sample !== null ||
    prior.state.pending !== null ||
    head.state.previous !== prior.state.revision ||
    prior.state.owner !== head.state.owner ||
    prior.state.epoch !== head.state.epoch ||
    prior.state.role !== head.state.role ||
    !windowCloseBytes([
      "recovery-read-v3",
      prior.state.revision,
      prior.version,
      prior.etag,
      head.state.role,
      sample.first,
      sample.terminal,
      sample.fuse,
    ]).equals(evidence) ||
    !Array.isArray(terminalRead) ||
    terminalRead.length !== 4 ||
    terminalRead[0] !== "recovery-terminal-v3" ||
    terminalRead[1] !== sample.sourceEpoch ||
    terminalRead[2] !== sample.settledAfter
  )
    throw hold("The recovery seal no longer verifies its displaced writer and first empty observation.");
  const time = journal.clock(await journal.current(head));
  const second = requireGap(sample.first, time.lower);
  if (time.lower < sample.settledAfter || time.upper >= sample.expires)
    throw hold("The recovery proof is outside its bounded read window.");
  const found = await port.inventory();
  const fuse = checkedInventory(head.state, found, []);
  if (!windowCloseBytes(fuse).equals(fuseBody)) throw hold("The retained recovery fuse changed.");
  const final = await save(
    blobs,
    windowCloseBytes(["recoveredClosed", head.version, head.etag, sample, second, found.roleArn, found.roleId, fuse]),
  );
  await port.page(final);
  await port.verify(head, execution, sample);
  const current = await journal.current(head);
  if (journal.clock(current).upper >= sample.expires)
    throw hold("The recovery proof expired before it could be recorded.");
  const released = await journal.replace(current, {
    ...current.state,
    phase: "released",
    owner: execution,
    final,
    sample: { ...sample, second },
  });
  return { outcome: "recoveredClosed" as const, head: released };
}
