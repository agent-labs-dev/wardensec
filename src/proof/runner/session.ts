import { checkRun, PROOF_PATH } from "../names.js";

// R1 `Proof-Runner` can only assume R1b with a run source identity and read the signed order, and, as the runner
// function's role, get and put its run-state items, write its own log and invoke Proof-Stop and the attestor (R7's
// function, for a run's start and its checkpoints, runner/io/swarm.ts and meter.ts): stated as the only Allows
// and again as Denies, so a policy attached to R1 later cannot widen it. Every write to the estate goes through R1b, assumed per run
// with the order's session policy. Saved sessions live in this process's memory only.

export const RUNNER_ROLE = "Proof-Runner";
export const RUN_SESSION_ROLE = "Proof-RunSession";
export const MAX_SESSION_POLICY_CHARS = 2048;

const ACCOUNT = /^\d{12}$/;
const ORDERS = /^arn:aws:s3:::[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\/[A-Za-z0-9!_.'()/-]+\*?$/;

export interface Statement {
  readonly Sid?: string;
  readonly Effect: "Allow" | "Deny";
  readonly Action?: string | readonly string[];
  readonly NotAction?: string | readonly string[];
  readonly Resource?: string | readonly string[];
  readonly NotResource?: string | readonly string[];
  readonly Condition?: Readonly<Record<string, Readonly<Record<string, string | readonly string[]>>>>;
}
export interface PolicyDocument {
  readonly Version: "2012-10-17";
  readonly Statement: readonly Statement[];
}

const runSource = { StringLike: { "sts:SourceIdentity": "wdr-*" } } as const;
const notRunSource = { StringNotLike: { "sts:SourceIdentity": "wdr-*" } } as const;

const sessionSource = (run: string): string => `wdr-${checkRun(run)}`;

export function runSessionRoleArn(hub: string): string {
  if (!ACCOUNT.test(hub)) throw new Error("the hub is a 12-digit account id");
  return `arn:aws:iam::${hub}:role${PROOF_PATH}${RUN_SESSION_ROLE}`;
}

const TABLE_ARN = /^arn:aws:dynamodb:[a-z]{2}(-gov)?-[a-z]+-\d:\d{12}:table\/[A-Za-z0-9_.-]{3,255}$/;
const LOG_GROUP_ARN = /^arn:aws:logs:[a-z]{2}(-gov)?-[a-z]+-\d:\d{12}:log-group:\/[A-Za-z0-9_./-]{1,500}$/;

const STOP_FUNCTION_ARN = /^arn:aws:lambda:[a-z]{2}(-gov)?-[a-z]+-\d:\d{12}:function:[A-Za-z0-9_-]{1,64}$/;

/**
 * The runner's own state: the run-state table it ticks over and the log group its function writes to; and Proof-Stop,
 * which the runner invokes to stop a run (stopping is always safe, and the function decides what it fences).
 */
export interface RunnerOwn {
  readonly stateTable: string;
  readonly logGroup: string;
  readonly stopFunction: string;
  /** R7's function, which signs a run's start and checkpoints; the module template names it. */
  readonly attestorFunction?: string;
}

export function runnerPolicy(o: {
  readonly hub: string;
  readonly orders: string;
  readonly own?: RunnerOwn;
}): PolicyDocument {
  const r1b = runSessionRoleArn(o.hub);
  if (!ORDERS.test(o.orders)) throw new Error("orders is one S3 object prefix ARN with a key part");
  const assume = ["sts:AssumeRole", "sts:SetSourceIdentity"];
  const own = o.own;
  if (own !== undefined) {
    if (!TABLE_ARN.test(own.stateTable) || !own.stateTable.includes(`:${o.hub}:`))
      throw new Error("the state table is one DynamoDB table ARN in the hub");
    if (!LOG_GROUP_ARN.test(own.logGroup) || !own.logGroup.includes(`:${o.hub}:`))
      throw new Error("the log group is one log group ARN in the hub");
    if (!STOP_FUNCTION_ARN.test(own.stopFunction) || !own.stopFunction.includes(`:${o.hub}:`))
      throw new Error("the stop is one function ARN in the hub");
    const at = own.attestorFunction;
    if (at !== undefined && (!STOP_FUNCTION_ARN.test(at) || !at.includes(`:${o.hub}:`) || at === own.stopFunction))
      throw new Error("the attestor is one function ARN in the hub, not the stop's");
  }
  const table = ["dynamodb:GetItem", "dynamodb:PutItem"];
  const logs = ["logs:CreateLogStream", "logs:PutLogEvents"];
  const invoke = "lambda:InvokeFunction";
  const ownActions = own === undefined ? [] : [...table, ...logs, invoke];
  const functions =
    own === undefined ? [] : [own.stopFunction, ...(own.attestorFunction === undefined ? [] : [own.attestorFunction])];
  const fns = functions.length === 1 ? (functions[0] as string) : functions;
  return {
    Version: "2012-10-17",
    Statement: [
      { Sid: "AssumeRunSession", Effect: "Allow", Action: assume, Resource: r1b, Condition: runSource },
      { Sid: "ReadSignedOrder", Effect: "Allow", Action: "s3:GetObject", Resource: o.orders },
      ...(own === undefined
        ? []
        : [
            { Sid: "RunState", Effect: "Allow", Action: table, Resource: own.stateTable } as const,
            { Sid: "OwnLog", Effect: "Allow", Action: logs, Resource: `${own.logGroup}:*` } as const,
            { Sid: "InvokeStop", Effect: "Allow", Action: invoke, Resource: fns } as const,
          ]),
      { Sid: "NothingElse", Effect: "Deny", NotAction: [...assume, "s3:GetObject", ...ownActions], Resource: "*" },
      { Sid: "OnlyRunSession", Effect: "Deny", Action: assume, NotResource: r1b },
      { Sid: "OnlyRunSource", Effect: "Deny", Action: assume, Resource: "*", Condition: notRunSource },
      { Sid: "OnlyOrders", Effect: "Deny", Action: "s3:GetObject", NotResource: o.orders },
      ...(own === undefined
        ? []
        : [
            { Sid: "OnlyRunState", Effect: "Deny", Action: table, NotResource: own.stateTable } as const,
            { Sid: "OnlyOwnLog", Effect: "Deny", Action: logs, NotResource: `${own.logGroup}:*` } as const,
            { Sid: "OnlyStop", Effect: "Deny", Action: invoke, NotResource: fns } as const,
          ]),
    ],
  };
}

export interface RunSessionInput {
  readonly roleArn: string;
  readonly roleSessionName: string;
  readonly sourceIdentity: string;
  readonly policy: string;
  readonly durationSeconds: number;
}

export function runSessionAssume(o: { run: string; hub: string; sessionPolicy: string }): RunSessionInput {
  if (o.sessionPolicy.length > MAX_SESSION_POLICY_CHARS) {
    throw new Error(`the session policy is ${o.sessionPolicy.length} characters, over AWS's 2,048`);
  }
  const source = sessionSource(o.run);
  return {
    roleArn: runSessionRoleArn(o.hub),
    roleSessionName: source,
    sourceIdentity: source,
    policy: o.sessionPolicy,
    durationSeconds: 3600,
  };
}

export interface SessionKeys {
  readonly accessKeyId: string;
  readonly secretAccessKey: string;
  readonly sessionToken?: string | undefined;
}

/** The part of src/awslite/svc/sts.ts the runner uses (structurally the same; this layer imports no network code). */
export interface AssumeSeam {
  assumeRole(input: RunSessionInput): Promise<{
    readonly credentials: SessionKeys;
    readonly assumedRoleArn: string;
    readonly sourceIdentity: string | null;
  }>;
}

export interface Session {
  readonly credentials: SessionKeys;
  readonly arn: string;
  readonly account: string;
}

export async function assumeRunSession(sts: AssumeSeam, input: RunSessionInput, run: string, hub: string) {
  const r1b = runSessionRoleArn(hub);
  if (input.roleArn !== r1b) throw new Error("R1's credentials assume only R1b");
  if (input.sourceIdentity !== sessionSource(run)) throw new Error("the assume carries the run's source identity");
  const a = await sts.assumeRole(input);
  if (!a.assumedRoleArn.startsWith(`arn:aws:sts::${hub}:assumed-role/${RUN_SESSION_ROLE}/`)) {
    throw new Error("AWS answered with a session that is not R1b");
  }
  if (a.sourceIdentity !== sessionSource(run)) throw new Error("AWS recorded no run source identity on R1b");
  return { credentials: a.credentials, arn: a.assumedRoleArn, account: hub } satisfies Session;
}

/** Serialising the store shows names, never keys. */
export class SessionStore {
  readonly #sessions = new Map<string, Session>();

  save(name: string, s: Session): void {
    this.#sessions.set(name, Object.freeze({ ...s }));
  }
  get(name: string): Session | null {
    return this.#sessions.get(name) ?? null;
  }
  names(): string[] {
    return [...this.#sessions.keys()];
  }
  forget(name: string): void {
    this.#sessions.delete(name);
  }
  toJSON(): { sessions: string[] } {
    return { sessions: this.names() };
  }
  toString(): string {
    return `sessions: ${this.names().join(", ")}`;
  }
}
