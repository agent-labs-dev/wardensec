import { describe, expect, it } from "vitest";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { survivingCanaries, sweep } from "../redact/redact.js";
import {
  ACCOUNT,
  awsError,
  checkResult,
  fakeAws,
  hubAct,
  JOURNAL_CONTEXT,
  memoryJournal,
  REGION,
  STACK_ID,
} from "./__fixtures__/acts.js";
import type { Verifier } from "./act.js";
import { doorStackOps } from "./doors.js";
import { executeAct, preparePlan } from "./execute.js";
import { JOURNAL_HTML, JOURNAL_KEEP, JOURNAL_MD, JOURNAL_NDJSON } from "./journal.js";

// test, driven end to end. Every free-text field an estate can reach — a stack status reason, a change set's reason, a
// resource failure's reason, a checklist row's summary and evidence, and a NoEcho parameter's value — carries a planted
// credential. Then the produced files are read AS BYTES and nothing planted may survive.
//
// The keep list is named rather than assumed: the journal exists to say who acted, so the e-mail in an SSO caller ARN
// and any address read from the estate stay. Every credential-shaped detector is on.

const CANARIES = [
  "AKIAIOSFODNN7EXAMPLE",
  "ASIAEXAMPLE0SESSION1",
  "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  "xoxb-1234567890-abcdefghij",
  "sk-or-v1-0123456789abcdefghijklmnop",
  "ghp_0123456789abcdefghijklmnopqrstuvwxyzAB",
  "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjYW5hcnkifQ.c2lnbmF0dXJlLWhlcmUtbm90LXJlYWw",
  "-----BEGIN RSA PRIVATE KEY-----\nnot a real key\n-----END RSA PRIVATE KEY-----",
] as const;

// Deliberately not credential-shaped: no detector would catch it, so its absence is the engine never printing a
// parameter value rather than the sweep happening to eat it.
const NO_ECHO_VALUE = "the external id we actually used";

// ClusterName carries a canary and the template does NOT mark it NoEcho, so nothing but the sweep stands between it
// and journal.ndjson, journal.html and journal.md. The value AWS reports back is planted separately; both halves
// matter, because the submitted map must never be spread into the line unswept.
const PARAMETERS = {
  ClusterName: `wardensec-dev-${CANARIES[0]}`,
  OrgId: "o-abcdefghij",
  ExternalId: NO_ECHO_VALUE,
};

const TEMPLATE_SUMMARY = {
  Parameters: [
    { ParameterKey: "ClusterName" },
    { ParameterKey: "OrgId" },
    { ParameterKey: "ExternalId", NoEcho: true },
  ],
  Capabilities: ["CAPABILITY_NAMED_IAM"],
};

const planted = (where: string, index: number): string =>
  `${where}: the session used secret ${CANARIES[index % CANARIES.length]}`;

const declaredChanges = hubAct().disclosure.changes.map((c) => ({
  Type: "Resource",
  ResourceChange: { Action: c.action, LogicalResourceId: c.logicalId, ResourceType: c.type, Scope: [], Details: [] },
}));

function ticking(): () => Date {
  let at = Date.parse("2026-09-12T14:50:00.000Z");
  return () => {
    const now = new Date(at);
    at += 1000;
    return now;
  };
}

// The act's own words are estate-shaped too: a retained resource is named from the template, which a person edits.
const pollutedAct = () => {
  const act = hubAct();
  return {
    ...act,
    disclosure: {
      ...act.disclosure,
      retains: act.disclosure.retains.map((r, i) => ({ ...r, name: planted(`retains ${r.logicalId}`, i) })),
      onFailure: act.disclosure.onFailure.map((s, i) => `${s} ${planted("onFailure", i + 2)}`),
    },
  };
};

async function driveAnInstallThatFails(): Promise<{ files: Map<string, string>; stdout: string[] }> {
  const stdout: string[] = [];
  const { journal, io } = memoryJournal();
  let describeStacks = 0;
  const { aws } = fakeAws((action) => {
    switch (action) {
      case "GetTemplateSummary":
        return TEMPLATE_SUMMARY;
      case "DescribeStacks":
        describeStacks += 1;
        return describeStacks === 1
          ? awsError("ValidationError", 400)
          : {
              Stacks: [
                {
                  StackId: STACK_ID,
                  StackName: "wardensec-hub",
                  StackStatus: "ROLLBACK_COMPLETE",
                  StackStatusReason: planted("StackStatusReason", 4),
                  Parameters: [
                    { ParameterKey: "ClusterName", ParameterValue: planted("ClusterName", 5) },
                    { ParameterKey: "OrgId", ParameterValue: "o-abcdefghij" },
                    { ParameterKey: "ExternalId", ParameterValue: "****" },
                  ],
                },
              ],
            };
      case "CreateChangeSet":
        return {
          Id: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:changeSet/wardensec-a11-1-abc/0000`,
          StackId: STACK_ID,
        };
      case "DescribeChangeSet":
        return { Status: "CREATE_COMPLETE", StatusReason: planted("change set", 6), Changes: declaredChanges };
      case "ExecuteChangeSet":
        return {};
      case "DescribeStackEvents":
        return {
          StackEvents: [
            {
              EventId: "e1",
              Timestamp: new Date("2026-09-12T14:51:05Z"),
              LogicalResourceId: "HubReadOnlyRole",
              ResourceType: "AWS::IAM::Role",
              ResourceStatus: "CREATE_FAILED",
              ResourceStatusReason: planted("ResourceStatusReason", 0),
            },
          ],
        };
      default:
        return {};
    }
  });
  const deps = {
    aws,
    journal,
    verify: (row: Verifier) => ({
      ...checkResult(row, "problem", planted("row summary", 1)),
      evidence: [{ label: planted("evidence label", 2), value: planted("evidence value", 3) }],
    }),
    now: ticking(),
    sleep: () => Promise.resolve(),
    out: (line: string) => void stdout.push(line),
  };
  const runner = { ...deps, verify: (row: Verifier) => Promise.resolve(deps.verify(row)) };
  const prepared = await preparePlan(runner, {
    act: pollutedAct(),
    parameters: PARAMETERS,
    templateUrl: "https://wardensec-release.s3.eu-central-1.amazonaws.com/releases/v0.4.1/wardensec-hub.yaml",
    templateSha256: "a".repeat(64),
  });
  if (!prepared.ok) throw new Error(prepared.lines.join(" "));
  // The administrator door's stack writes, the engine's one production caller (retired localExecutor).
  const stackOps = doorStackOps({ aws: runner.aws, read: runner.aws, window: new WindowWorld().port() }, "A18");
  await executeAct({ ...runner, stackOps }, prepared.prepared, {
    approvedBy: "typed",
    approvedPlanSha256: prepared.prepared.planSha256,
    watchBudgetMs: 60_000,
  });
  return { files: io.files, stdout };
}

describe("nothing a credential is shaped like survives into the journal", () => {
  it("finds no credential in the ndjson, the html or the markdown, whatever the estate said", async () => {
    const { files } = await driveAnInstallThatFails();
    for (const name of [JOURNAL_NDJSON, JOURNAL_HTML, JOURNAL_MD]) {
      const bytes = [...files.entries()].find(([file]) => file.endsWith(name))?.[1] ?? "";
      expect(bytes.length, name).toBeGreaterThan(0);
      const swept = sweep(bytes, { keep: JOURNAL_KEEP });
      expect(swept.counts, `${name} carries ${JSON.stringify(swept.counts)}`).toEqual({});
      expect(swept.hits, name).toBe(0);
      expect(survivingCanaries(bytes, CANARIES), name).toEqual([]);
    }
  });

  it("keeps the operator's own name, which is the one thing the record is for", async () => {
    const { files } = await driveAnInstallThatFails();
    const ndjson = [...files.entries()].find(([file]) => file.endsWith(JOURNAL_NDJSON))?.[1] ?? "";
    expect(ndjson).toContain("operator@example.com");
    expect(ndjson).toContain(JOURNAL_CONTEXT.actor);
  });

  // The engine never prints a parameter value: the card prints sentences, the change list prints logical ids, and the
  // journal holds a NoEcho parameter as a digest. Sweeping what reaches the terminal is the terminal logger's obligation,
  // not this module's — but a value this module would have had to print to leak is this module's, and it does not.
  it("never puts a NoEcho value in the journal or on the terminal", async () => {
    const { files, stdout } = await driveAnInstallThatFails();
    for (const [, bytes] of files) expect(bytes).not.toContain(NO_ECHO_VALUE);
    expect(stdout.join("\n")).not.toContain(NO_ECHO_VALUE);
  });

  it("would notice if the sweep were removed, which is what makes the assertion above worth making", async () => {
    const { files } = await driveAnInstallThatFails();
    const ndjson = [...files.entries()].find(([file]) => file.endsWith(JOURNAL_NDJSON))?.[1] ?? "";
    expect(ndjson).toContain("[REDACTED:");
    expect(survivingCanaries(`${ndjson}${CANARIES[0]}`, CANARIES)).toEqual([CANARIES[0]]);
  });
});
