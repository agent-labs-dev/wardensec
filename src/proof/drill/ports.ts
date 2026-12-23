import type { Json } from "../../authority/kernel/strictjson.js";
import type { FindingRec } from "../types.js";
import type { NoticeRec, Read, TrailEvent } from "./records.js";

// What the drill asks of AWS and of the install, as small ports. The AWS answers (aws.ts) and the test world
// (__fixtures__/drill-world.ts) both implement them, so the code measured offline is the code that runs.

export type Params = Readonly<Record<string, string | number>>;

export type IamAnswer =
  | { readonly ok: true; readonly request_id: string | null; readonly value: Readonly<Record<string, unknown>> }
  | { readonly ok: false; readonly request_id: string | null; readonly code: string; readonly message: string };

export interface CallerSession {
  call(op: string, params: Params): Promise<IamAnswer>;
}

/** One user, role or policy IAM lists: its name and its ARN, path included. */
export interface Listed {
  readonly name: string;
  readonly arn: string;
}

export interface StackResource {
  readonly logical: string;
  readonly type: string;
  /** The resource's physical id (a role's name, a managed policy's ARN), or null before it exists. */
  readonly physical: string | null;
}

export interface ChangeSetRow {
  readonly logical: string;
  readonly type: string;
  readonly action: string;
}

/** CloudFormation, with the person's own session. */
export interface StackPort {
  createChangeSet(stack: string, templateBody: string, token: string): Promise<{ id: string; stack_id: string }>;
  /** The change set once it has finished creating: its status and every row it would change. */
  describeChangeSet(id: string): Promise<{ status: string; rows: readonly ChangeSetRow[] }>;
  executeChangeSet(id: string, token: string): Promise<void>;
  deleteChangeSet(id: string): Promise<void>;
  /** The stack's status by its id (a deleted stack still answers by id), or null when there is none. */
  status(stackId: string): Promise<string | null>;
  resources(stackId: string): Promise<readonly StackResource[]>;
  deleteStack(stackId: string, token: string): Promise<void>;
}

/** IAM with the person's own session: the drill's read-backs, its cleanup and the cleanup's proof. */
export interface ObserverPort {
  keys(user: string): Promise<readonly { id: string; status: "Active" | "Inactive" }[] | "gone">;
  /** The managed policies attached to a decoy, and its permissions boundary. */
  policies(
    kind: "user" | "role",
    name: string,
  ): Promise<{ attached: readonly string[]; boundary: string | null } | "gone">;
  /** A role's trust policy as IAM holds it (its document, parsed), read back after the role is made. */
  trust(role: string): Promise<unknown>;
  list(kind: "users" | "roles" | "policies", path: string): Promise<readonly Listed[]>;
  deleteKey(user: string, id: string): Promise<IamAnswer>;
  deleteUser(name: string): Promise<IamAnswer>;
  deleteRole(name: string): Promise<IamAnswer>;
}

export interface DrillClock {
  now(): number;
  sleepUntil(ms: number): Promise<void>;
}

export interface RunPorts {
  readonly clock: DrillClock;
  readonly stack: StackPort;
  /** STS AssumeRole into the drill's caller with the run's source identity and this session name. */
  assume(session: string): Promise<CallerSession>;
  readonly observer: ObserverPort;
  /** One GetUser made with a decoy key: AWS's error code, or null when it answered. */
  probe(key: { readonly id: string; readonly secret: string }): Promise<string | null>;
}

export type TrailQuery =
  | { readonly key: "EventSource"; readonly value: string }
  | { readonly key: "ReadOnly"; readonly value: "false" };

/** CloudTrail's event history of one Region, every page; it throws when the read cannot be made. */
export interface TrailLookup {
  lookup(region: string, q: TrailQuery, fromMs: number, toMs: number): Promise<readonly TrailEvent[]>;
}

/** What AWS and Warden recorded, read after the run over [from, to]. */
export interface RecordPorts {
  trail(fromMs: number, toMs: number): Promise<Read<TrailEvent>>;
  findings(fromMs: number, toMs: number): Promise<Read<FindingRec>>;
  /** Defend's whole stored ledger, every entry from the first in sequence, as stored (ledger.ts checks it). */
  defend(): Promise<Read<Json>>;
  notices(fromMs: number, toMs: number): Promise<Read<NoticeRec>>;
}
