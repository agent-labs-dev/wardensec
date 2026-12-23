import { expect, it } from "vitest";
import { Answers } from "./answers.js";
import type { SetupAws } from "./aws.js";
import { closingLines } from "./closing.js";
import { CONFIRM_ALERTS } from "./defend-on.js";
import type { Walk } from "./walk.js";

const address = "owner@example.test";
const answers = Answers.parse({
  v: 1,
  region: "eu-central-1",
  zone: "wardensec.example.com",
  cluster: "demo-cluster",
  whereDnsLives: "elsewhere",
  alertEmail: address,
  releaseBucket: "wardensec-releases-111122223333",
  release: "v0.4.1",
  repositoryUrl: "https://github.com/example/warden",
  firstOperatorEmail: address,
  trailLogGroupName: "/aws/cloudtrail/org",
  wardensecSourceAddressPrefix: "10.42.7.",
  stateRetentionDays: "30",
  watchScope: "this-account",
  consoleProvider: "alb-cognito",
  nodeGroupName: "wardensec",
});
const done = { lines: [], cursor: null, unverified: [], handoffs: [], monthlyUsd: 0, defendUsd: 0 } as Walk;

it("ends the walk on each alert topic's own readback, naming the one still awaiting confirmation", async () => {
  const text = (
    await closingLines(
      done,
      answers,
      {},
      {
        step: "A06",
        answers,
        at: { partition: "aws", region: "eu-central-1", account: "111122223333" },
        aws: () =>
          ({
            call: (_service: string, _action: string, input: { TopicArn: string }) =>
              Promise.resolve({
                Subscriptions: input.TopicArn.endsWith(":wardensec-notice")
                  ? [{ Protocol: "email", Endpoint: address, SubscriptionArn: "PendingConfirmation" }]
                  : [
                      {
                        Protocol: "email",
                        Endpoint: address,
                        SubscriptionArn: `${input.TopicArn}:11111111-1111-4111-8111-111111111111`,
                      },
                    ],
              }),
          }) as unknown as SetupAws,
      },
    )
  ).join("\n");
  expect(text).toContain(CONFIRM_ALERTS);
  expect(text).toContain("wardensec-notice: 0 confirmed email subscriptions, 1 awaiting confirmation.");
  expect(text).toContain("wardensec-pager: 1 confirmed email subscription, 0 awaiting confirmation.");
  expect(text).not.toContain("Check your inbox after sending a test");
});
