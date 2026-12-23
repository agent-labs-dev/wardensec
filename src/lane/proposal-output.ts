// The verifier discovers proposals by publication hour. Recover the first successful publication by exact key.
import { z } from "zod";
import type { CasePlanRequest } from "../intel/planreq.js";
import { sha256Hex } from "../model/primitives.js";
import { ulid } from "../model/ulid.js";
import {
  casePlanProposalBody,
  casePlanProposalKey,
  type ProposalAt,
  type ProposalWriter,
} from "../run/plan-proposals.js";
import { canonicalJson } from "../state/chain.js";
import { isStateError } from "../state/errors.js";
import { CallToPlanRecord, serialiseCallToPlan } from "./latency.js";
import { cycleHourPath, cycleId } from "./receipt.js";

const HOUR = 3_600_000;
const RETENTION = 96 * HOUR;
const MAX_PROPOSAL_BYTES = 1024 * 1024;
export type LaneProposalStore = ProposalWriter & {
  getBytes(key: string, maxBytes: number): Promise<Uint8Array | null>;
};
type Call = Omit<CallToPlanRecord, "request_key"> | null;

interface Candidate {
  readonly identity: string;
  readonly members: readonly string[];
  readonly since: number;
  readonly call: Call;
  readonly canPublish: () => boolean;
  readonly onWritten: () => void;
}

const storedProposal = z.object({
  v: z.literal(1),
  kind: z.literal("case_plan"),
  instance_id: z.string(),
  request: z.object({ case_id: z.string().regex(/^[0-9a-f]{64}$/), case_sha256: z.string().regex(/^[0-9a-f]{64}$/) }),
  lane_members: z
    .array(z.string().regex(/^\d{12}:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/))
    .min(1)
    .max(10),
  lane_call: CallToPlanRecord.nullable(),
});

function fields(bytes: Uint8Array, key: string, instance: string) {
  const value = storedProposal.parse(JSON.parse(Buffer.from(bytes).toString("utf8")));
  if (value.instance_id !== instance) throw new Error("invalid stored lane proposal");
  const call = value.lane_call;
  if (call && (call.request_key !== key || call.case_id !== value.request.case_id))
    throw new Error("invalid stored call");
  return { members: new Set<string>(value.lane_members), call };
}

async function publish(store: LaneProposalStore, at: ProposalAt, request: CasePlanRequest, group: Candidate) {
  const random = Buffer.from(sha256Hex(group.identity).slice(0, 20), "hex");
  const hour = Math.floor(at.created_ms / HOUR) * HOUR;
  const first = Math.floor(Math.max(hour - RETENTION, Math.min(group.since, hour)) / HOUR) * HOUR;
  for (let t = first; t <= hour; t += HOUR) {
    if (!group.canPublish()) throw new Error("lane publication window ended");
    const id = ulid(t, random);
    const key = casePlanProposalKey(at.prefix, t, id);
    let bytes = await store.getBytes(key, MAX_PROPOSAL_BYTES);
    if (bytes === null) {
      if (t < hour) continue;
      const call = group.call === null ? null : { ...group.call, request_key: key };
      const body = {
        ...casePlanProposalBody(request, at),
        lane_members: group.members,
        lane_call: call,
      };
      bytes = Buffer.from(canonicalJson(body), "utf8");
      if (bytes.byteLength > MAX_PROPOSAL_BYTES || !group.canPublish())
        throw new Error("lane proposal cannot be published");
      try {
        if ((await store.putBytesOnce(key, bytes, "application/json")) !== "idempotent") group.onWritten();
      } catch (e) {
        if (!isStateError(e, "STATE_OVERWRITE_REFUSED") || e.key !== key) throw e;
        bytes = await store.getBytes(key, MAX_PROPOSAL_BYTES);
        if (!bytes) throw e;
      }
    }
    const { members, call } = fields(bytes, key, at.instance_id);
    if (call !== null) {
      if (!group.canPublish()) throw new Error("lane publication window ended");
      const latency = `${at.prefix}/lane/latency/${cycleHourPath(cycleId(t, "00000000"))}/${id}.json`;
      await store.putBytesOnce(latency, Buffer.from(serialiseCallToPlan(call)), "application/json");
    }
    return members;
  }
  throw new Error("unreachable publication hour");
}

/** A cohort shares its first request. Subsequent distinct members can never overwrite that request. */
export async function publishLaneGroup(
  store: LaneProposalStore,
  at: ProposalAt,
  request: CasePlanRequest,
  group: Candidate,
) {
  const first = await publish(store, at, request, group);
  for (const member of group.members) {
    if (first.has(member)) continue;
    const next = await publish(store, at, request, { ...group, identity: `event/${member}`, members: [member] });
    if (!next.has(member)) throw new Error("stored lane proposal has a different event");
  }
}
