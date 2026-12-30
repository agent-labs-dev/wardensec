import type { AwsActionPair, AwsCaller } from "../../install/aws-call.js";
import { runtimeAwsCaller } from "../../install/aws-call.js";
import type { CheckResult } from "../../install/checks/types.js";
import type { Act, Verifier } from "../act.js";
import { type Journal, type JournalContext, type JournalIo, openJournal } from "../journal.js";
import type { ActResult, ActRunner } from "../verify.js";

// Fixtures for the act engine's tests. The AWS caller here is the real one (src/install/aws-call.ts) with a fake SDK
// module behind its loader, so a test exercises the door it will meet in production: the allowlist, the zod parse and
// the error mapping are all real, and only the wire is fake.

export const ACCOUNT = "111122223333";
export const REGION = "eu-central-1";
export const STACK_ID = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-hub/3f2a0000-1111-2222-3333-444455556666`;

export const SETUP_TEST_ACTIONS = [
  ["cloudformation", "GetTemplateSummary"],
  ["cloudformation", "DescribeStacks"],
  ["cloudformation", "DescribeStackEvents"],
  ["cloudformation", "DescribeChangeSet"],
  ["cloudformation", "CreateChangeSet"],
  ["cloudformation", "ExecuteChangeSet"],
  ["cloudformation", "DescribeStackResources"],
] as const satisfies readonly AwsActionPair[];

export function hubAct(overrides: Partial<Act> = {}): Act {
  const act: Act = {
    id: "A11",
    title: "The hub",
    kind: "stack",
    stack: {
      name: "wardensec-hub",
      templateFile: "wardensec-hub.yaml",
      region: REGION,
      account: ACCOUNT,
      capabilities: ["CAPABILITY_NAMED_IAM"],
    },
    needs: ["A09", "A10"],
    optional: false,
    verifiedBy: "R6",
    disclosure: {
      creates: [
        {
          logicalId: "StateBucket",
          type: "AWS::S3::Bucket",
          name: "wardensec-state-111122223333-3f2a",
          sentence: "the state bucket — versioned, Object Lock GOVERNANCE, where every bundle and board is written",
        },
        {
          logicalId: "StateKey",
          type: "AWS::KMS::Key",
          name: "named by AWS",
          sentence: "a KMS key for the state bucket",
        },
        {
          logicalId: "LedgerGroup",
          type: "AWS::Logs::LogGroup",
          name: "/wardensec/ledger",
          sentence: "the ledger log group, 400 days",
        },
        {
          logicalId: "HubReadOnlyRole",
          type: "AWS::IAM::Role",
          name: "Wardensec-Hub-ReadOnly",
          sentence: "the only AWS identity Warden itself will ever hold, and it can only read",
        },
      ],
      modifies: [],
      retains: [
        { logicalId: "StateBucket", type: "AWS::S3::Bucket", name: "the state bucket", why: "DeletionPolicy" },
        { logicalId: "LedgerGroup", type: "AWS::Logs::LogGroup", name: "/wardensec/ledger", why: "DeletionPolicy" },
      ],
      changes: [
        { logicalId: "StateBucket", type: "AWS::S3::Bucket", action: "Add" },
        { logicalId: "StateKey", type: "AWS::KMS::Key", action: "Add" },
        { logicalId: "LedgerGroup", type: "AWS::Logs::LogGroup", action: "Add" },
        { logicalId: "HubReadOnlyRole", type: "AWS::IAM::Role", action: "Add" },
      ],
      cost: [
        { kind: "quoted", what: "KMS keys", usdPerMonth: 2, unit: "key", count: 2 },
        { kind: "quoted", what: "ledger log group", usdPerMonth: 1.1, unit: "log group", count: 1 },
        {
          kind: "measured",
          what: "Access Analyzer",
          usdPerMonth: 0,
          read: "accessanalyzer:ListAnalyzers found an analyzer in this account already",
          caveat: "an analyzer someone deletes later is billed again when this step's alarm re-creates it",
        },
      ],
      irreversible: ["the state bucket's Object Lock retention (StateRetentionDays = 400) cannot be shortened, ever"],
      onFailure: [
        "a rollback leaves the two Retain resources behind and the stack in ROLLBACK_COMPLETE.",
        "That stack name cannot be reused. Warden prints the delete command; it does not run it.",
      ],
      actions: [
        ["cloudformation", "CreateChangeSet"],
        ["cloudformation", "DescribeChangeSet"],
        ["cloudformation", "ExecuteChangeSet"],
        ["cloudformation", "DescribeStackEvents"],
        ["cloudformation", "DescribeStacks"],
      ],
      typicalMs: 360_000,
    },
  };
  return { ...act, ...overrides };
}

// ---- a fake wire behind the real door -----------------------------------------------------------------------------

export type Handler = (action: string, input: Record<string, unknown>) => unknown;

export function awsError(name: string, httpStatusCode: number | null = null): Error {
  const e = new Error(name);
  e.name = name;
  Object.assign(e, { $metadata: httpStatusCode === null ? {} : { httpStatusCode } });
  return e;
}

export interface FakeAws {
  aws: AwsCaller;
  // `region` is the region the CLIENT that made this call was built with — runtimeAwsCaller resolves it as
  // `callOpts.region ?? opts.region`, so it is the only way to see which region a call site actually asked for.
  calls: { action: string; input: Record<string, unknown>; region: string }[];
}

type Next = (args: unknown) => Promise<unknown>;

/** `serverDate`, when given, is the Date header of every answer, read through the SDK's middleware as in production. */
export function fakeAws(
  handler: Handler,
  allow: readonly AwsActionPair[] = SETUP_TEST_ACTIONS,
  serverDate?: () => string | undefined,
): FakeAws {
  const calls: { action: string; input: Record<string, unknown>; region: string }[] = [];
  class Command {
    readonly wraps: ((next: Next) => Next)[] = [];
    readonly middlewareStack =
      serverDate === undefined ? undefined : { add: (wrap: (next: Next) => Next) => void this.wraps.push(wrap) };
    constructor(
      readonly action: string,
      readonly input: Record<string, unknown>,
    ) {}
  }
  const command = (action: string) =>
    class extends Command {
      constructor(input: Record<string, unknown>) {
        super(action, input);
      }
    };
  const module: Record<string, unknown> = {
    CloudFormationClient: class {
      readonly region: string;
      constructor(config: { region?: string }) {
        this.region = config.region ?? "";
      }
      send(c: Command): Promise<unknown> {
        calls.push({ action: c.action, input: c.input, region: this.region });
        const wire: Next = () => {
          const output = handler(c.action, c.input);
          return output instanceof Error
            ? Promise.reject(output)
            : Promise.resolve({ output, response: { headers: { date: serverDate?.() } } });
        };
        return c.wraps
          .reduceRight(
            (next, wrap) => wrap(next),
            wire,
          )({ request: {} })
          .then((answer) => (answer as { output: unknown }).output);
      }
    },
  };
  for (const [, action] of allow) module[`${action}Command`] = command(action);
  return {
    calls,
    aws: runtimeAwsCaller({
      region: REGION,
      allow,
      loader: () => Promise.resolve(module),
      sleep: () => Promise.resolve(),
    }),
  };
}

// ---- a journal in memory -------------------------------------------------------------------------------------------

export function memoryIo(): JournalIo & { files: Map<string, string> } {
  const files = new Map<string, string>();
  return {
    files,
    exists: (file) => files.has(file),
    mkdir: () => undefined,
    read: (file) => files.get(file) ?? "",
    append: (file, text) => void files.set(file, (files.get(file) ?? "") + text),
    write: (file, text) => void files.set(file, text),
  };
}

export const JOURNAL_CONTEXT: JournalContext = {
  install_id: "01J0000000000000000000000A",
  actor: `arn:aws:sts::${ACCOUNT}:assumed-role/AWSReservedSSO_Admin/operator@example.com`,
  account: ACCOUNT,
  sessionExpires: "2026-09-12T14:52:00.000Z",
  release: "v0.4.1",
  capabilitiesSha256: "9f3c".padEnd(64, "a"),
  actsSha256: "41d0".padEnd(64, "7"),
};

export function memoryJournal(): {
  journal: Journal;
  io: JournalIo & { files: Map<string, string> };
  text: () => string;
} {
  const io = memoryIo();
  const open = openJournal("/journal", JOURNAL_CONTEXT, io);
  if (!open.ok) throw new Error(open.reason);
  return { journal: open.journal, io, text: () => io.files.get(open.journal.file) ?? "" };
}

// ---- checklist rows ------------------------------------------------------------------------------------------------

export function checkResult(
  id: Verifier,
  status: CheckResult["status"],
  summary = "as read from the environment",
): ActResult {
  return { id, status, summary, evidence: [], observedAt: "2026-09-12T11:00:00.000Z" };
}

export function rowSaying(status: CheckResult["status"]): ActRunner {
  return (row) => Promise.resolve(checkResult(row, status));
}
