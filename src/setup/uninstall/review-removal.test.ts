import { describe, expect, it } from "vitest";
import type { AwsCaller } from "../../install/aws-call.js";
import { memoryNamesIo } from "../__fixtures__/retained-estate.js";
import { listReviewProposals } from "./remove-stack.js";
import { auditReviewDeletion, ReviewPopulated, reviewDeletionChecks } from "./review-removal.js";
import { targetsJournal, UNINSTALL_STACKS } from "./targets.js";

const scope = { install: "abcd2345", account: "111122223333", region: "us-east-1", partition: "aws" };
const prefix = `arn:aws:cloudformation:${scope.region}:${scope.account}:`;
const stack = "wardensec-cluster";
const id = `${prefix}stack/${stack}/00000000-0000-0000-0000-000000000001`;
const proposal = `${prefix}changeSet/review/00000000-0000-0000-0000-000000000002`;

describe("Q3 proposal execution status", () => {
  it.each([
    ["AVAILABLE", true],
    ["UNAVAILABLE", true],
    ["EXECUTE_IN_PROGRESS", false],
    ["EXECUTE_COMPLETE", false],
    ["EXECUTE_FAILED", false],
    ["OBSOLETE", false],
    ["FUTURE_STATUS", false],
  ] as const)("reads %s as unexecuted only when allowed", async (status, allowed) => {
    const aws: AwsCaller = {
      call(_service, _action, _input, schema) {
        return Promise.resolve(
          schema.parse({
            Summaries: [{ StackId: id, ChangeSetId: proposal, ExecutionStatus: status }],
          }),
        );
      },
    };
    const sleep = () => Promise.resolve();
    const checks = reviewDeletionChecks(aws, scope, stack, id, undefined, sleep, () =>
      listReviewProposals(aws, stack, id, scope.region, sleep),
    );
    if (allowed) await expect(checks.proposals()).resolves.toEqual([proposal]);
    else await expect(checks.proposals()).rejects.toBeInstanceOf(ReviewPopulated);
  });
});

it("Q2 records an inconclusive empty attempt without blocking a completed audit on resume", async () => {
  const files = memoryNamesIo();
  const journal = targetsJournal(files, "/journal", scope, "stopped");
  journal.approve(Object.fromEntries(UNINSTALL_STACKS.map((name) => [name, name === stack ? id : null])));
  const token = journal.activeAttempt(stack, id);
  let status = "DELETE_IN_PROGRESS";
  const aws: AwsCaller = {
    call(_service, _action, _input, schema) {
      return Promise.resolve(
        schema.parse({
          StackEvents: [
            {
              StackId: id,
              LogicalResourceId: stack,
              ResourceType: "AWS::CloudFormation::Stack",
              ResourceStatus: status,
              ClientRequestToken: token,
            },
          ],
        }),
      );
    },
  };
  const sleep = () => Promise.resolve();
  const running = await auditReviewDeletion(aws, scope, stack, id, token, sleep);
  if (!running) throw new Error("missing pending audit");
  expect(running.touched).toBe(false);
  journal.recordReviewAudit(stack, id, running);
  expect(journal.reviewFault(stack, id)).toBeNull();
  expect([...files.files.keys()].some((path) => path.endsWith("-review-observation"))).toBe(true);
  status = "DELETE_COMPLETE";
  await expect(auditReviewDeletion(aws, scope, stack, id, token, sleep)).resolves.toBeNull();
});
